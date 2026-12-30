// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func startMultiProviderAdapter(t *testing.T, fail bool) (string, <-chan struct{}) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "adapter.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	calls := make(chan struct{}, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls <- struct{}{}
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(bindingLease{
			Username: "relay", Password: "temporary", URLs: []string{"turn:example.test:3478"},
			ExpiresAt: time.Now().Unix() + 120,
		})
	})}
	go server.Serve(listener)
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})
	return socket, calls
}

func multiProviderGrant(secret []byte, provider, passwordID, account string, expires int64) (string, bindingGrant) {
	digest := sha256.Sum256(secret)
	return hex.EncodeToString(digest[:]), bindingGrant{
		Provider: provider, Account: account, Peer: "vpn.test:56000",
		ExpiresAt: expires, PasswordID: passwordID,
	}
}

func TestMultiProviderModeAndLeaseFailover(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "turn-bindings.json")
	vkSocket, vkCalls := startMultiProviderAdapter(t, true)
	maxSocket, maxCalls := startMultiProviderAdapter(t, false)
	passwordID := wrapKeyID("config-password")
	oldDB := db
	db = &Database{Passwords: map[string]*PasswordEntry{"config-password": {}}}
	t.Cleanup(func() { db = oldDB })

	vkSecret, maxSecret := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	vkKey, vkGrant := multiProviderGrant(vkSecret, "vk", passwordID, "vk-account", time.Now().Add(5*time.Minute).Unix())
	maxKey, maxGrant := multiProviderGrant(maxSecret, "max", passwordID, "max-account", time.Now().Add(5*time.Minute).Unix())
	registry := bindingRegistry{
		Sockets: map[string]string{"vk": vkSocket, "max": maxSocket},
		Grants:  map[string]bindingGrant{vkKey: vkGrant, maxKey: maxGrant},
	}
	if err := writeBindingRegistry(path, registry); err != nil {
		t.Fatal(err)
	}
	if _, err := manageWorkerLimits(filepath.Join(dir, "worker-limits.json"),
		strings.NewReader(`{"op":"default","password":"config-password","provider":"both"}`)); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]string{
		"provider": "vk", "peer": "vpn.test:56000",
		"alt_provider": "max", "alt_grant": base64.RawURLEncoding.EncodeToString(maxSecret),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/turn-binding", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(vkSecret))
	reply := httptest.NewRecorder()
	turnBindingHandler(path, nil).ServeHTTP(reply, req)

	var lease bindingLease
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &lease) != nil {
		t.Fatalf("multi-provider fallback failed: status=%d body=%s", reply.Code, reply.Body.String())
	}
	if lease.Provider != "max" || lease.DefaultProvider != providerBoth ||
		!reflect.DeepEqual(lease.BoundProviders, []string{"vk", "max"}) {
		t.Fatalf("unexpected provider metadata: %+v", lease)
	}
	select {
	case <-vkCalls:
	default:
		t.Fatal("primary provider was not attempted")
	}
	select {
	case <-maxCalls:
	default:
		t.Fatal("alternate provider was not attempted")
	}
}

func TestAllModeCanFailOverToOK(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "turn-bindings.json")
	vkSocket, _ := startMultiProviderAdapter(t, true)
	maxSocket, _ := startMultiProviderAdapter(t, true)
	okSocket, okCalls := startMultiProviderAdapter(t, false)
	passwordID := wrapKeyID("all-config")
	oldDB := db
	db = &Database{Passwords: map[string]*PasswordEntry{"all-config": {}}}
	t.Cleanup(func() { db = oldDB })

	secrets := [][]byte{
		bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{6}, 32), bytes.Repeat([]byte{7}, 32),
	}
	grants := make(map[string]bindingGrant)
	for i, provider := range []string{"vk", "max", "ok"} {
		key, grant := multiProviderGrant(secrets[i], provider, passwordID, provider+"-account",
			time.Now().Add(5*time.Minute).Unix())
		grants[key] = grant
	}
	if err := writeBindingRegistry(path, bindingRegistry{
		Sockets: map[string]string{"vk": vkSocket, "max": maxSocket, "ok": okSocket},
		Grants:  grants,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := manageWorkerLimits(filepath.Join(dir, "worker-limits.json"),
		strings.NewReader(`{"op":"default","password":"all-config","provider":"all"}`)); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]string{
		"provider": "vk", "peer": "vpn.test:56000",
		"alt_provider": "max", "alt_grant": base64.RawURLEncoding.EncodeToString(secrets[1]),
		"alt2_provider": "ok", "alt2_grant": base64.RawURLEncoding.EncodeToString(secrets[2]),
	})
	req := httptest.NewRequest(http.MethodPost, "/api/turn-binding", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(secrets[0]))
	reply := httptest.NewRecorder()
	turnBindingHandler(path, nil).ServeHTTP(reply, req)

	var lease bindingLease
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &lease) != nil ||
		lease.Provider != "ok" || lease.DefaultProvider != providerAll ||
		!reflect.DeepEqual(lease.BoundProviders, []string{"vk", "max", "ok"}) {
		t.Fatalf("all-mode fallback to OK failed: status=%d body=%s", reply.Code, reply.Body.String())
	}
	select {
	case <-okCalls:
	default:
		t.Fatal("OK fallback was not attempted")
	}
}

func TestTurnBindingDoesNotMixAlternateConfigGrants(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "turn-bindings.json")
	vkSocket, _ := startMultiProviderAdapter(t, false)
	maxSocket, maxCalls := startMultiProviderAdapter(t, false)
	oldDB := db
	db = &Database{Passwords: map[string]*PasswordEntry{
		"first-config": {}, "other-config": {},
	}}
	t.Cleanup(func() { db = oldDB })

	vkSecret, maxSecret := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	vkKey, vkGrant := multiProviderGrant(vkSecret, "vk", wrapKeyID("first-config"), "vk-account", time.Now().Add(5*time.Minute).Unix())
	maxKey, maxGrant := multiProviderGrant(maxSecret, "max", wrapKeyID("other-config"), "max-account", time.Now().Add(5*time.Minute).Unix())
	if err := writeBindingRegistry(path, bindingRegistry{
		Sockets: map[string]string{"vk": vkSocket, "max": maxSocket},
		Grants:  map[string]bindingGrant{vkKey: vkGrant, maxKey: maxGrant},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := manageWorkerLimits(filepath.Join(dir, "worker-limits.json"),
		strings.NewReader(`{"op":"default","password":"first-config","provider":"both"}`)); err != nil {
		t.Fatal(err)
	}

	body := `{"provider":"vk","peer":"vpn.test:56000","alt_provider":"max","alt_grant":"` +
		base64.RawURLEncoding.EncodeToString(maxSecret) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/turn-binding", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(vkSecret))
	reply := httptest.NewRecorder()
	turnBindingHandler(path, nil).ServeHTTP(reply, req)
	var lease bindingLease
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &lease) != nil ||
		lease.Provider != "vk" || !reflect.DeepEqual(lease.BoundProviders, []string{"vk"}) {
		t.Fatalf("cross-config alternate was accepted: status=%d body=%s", reply.Code, reply.Body.String())
	}
	select {
	case <-maxCalls:
		t.Fatal("alternate account from another config was used")
	default:
	}
}

func TestProfileStatusReportsBoundProviders(t *testing.T) {
	dir := t.TempDir()
	registryPath := filepath.Join(dir, "turn-bindings.json")
	password := "profile-config"
	passwordID := wrapKeyID(password)
	oldDB, oldBindings := db, turnBindingsPath
	db = &Database{Passwords: map[string]*PasswordEntry{password: {MaxDevices: 2}}}
	turnBindingsPath = registryPath
	t.Cleanup(func() { db, turnBindingsPath = oldDB, oldBindings })

	expires := time.Now().Add(5 * time.Minute).Unix()
	registry := bindingRegistry{Grants: map[string]bindingGrant{
		"vk":  {Provider: "vk", Account: "vk-account", Peer: "vpn.test:56000", ExpiresAt: expires, PasswordID: passwordID},
		"max": {Provider: "max", Account: "max-account", Peer: "vpn.test:56000", ExpiresAt: expires, PasswordID: passwordID},
	}}
	if err := writeBindingRegistry(registryPath, registry); err != nil {
		t.Fatal(err)
	}
	if _, err := manageWorkerLimits(filepath.Join(dir, "worker-limits.json"),
		strings.NewReader(`{"op":"default","password":"profile-config","provider":"both"}`)); err != nil {
		t.Fatal(err)
	}

	nonce := "multi-provider-status"
	profileChallenges.Lock()
	profileChallenges.items[nonce] = time.Now().Add(time.Minute)
	profileChallenges.Unlock()
	t.Cleanup(func() {
		profileChallenges.Lock()
		delete(profileChallenges.items, nonce)
		profileChallenges.Unlock()
	})
	mac := hmac.New(sha256.New, []byte(password))
	_, _ = mac.Write([]byte("status\ndevice\n" + nonce))
	form := url.Values{
		"key_id": {profileKeyID(password)}, "nonce": {nonce}, "device_id": {"device"},
		"proof": {hex.EncodeToString(mac.Sum(nil))},
	}
	req := httptest.NewRequest(http.MethodPost, "/api/profile/status", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reply := httptest.NewRecorder()
	handleAPIProfileStatus(reply, req)

	var response struct {
		Provider string   `json:"provider"`
		Bound    []string `json:"bound_providers"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &response) != nil ||
		response.Provider != providerBoth || !reflect.DeepEqual(response.Bound, []string{"vk", "max"}) {
		t.Fatalf("profile status omitted provider state: status=%d body=%s", reply.Code, reply.Body.String())
	}

	watchNonce := "multi-provider-watch"
	profileChallenges.Lock()
	profileChallenges.items[watchNonce] = time.Now().Add(time.Minute)
	profileChallenges.Unlock()
	t.Cleanup(func() {
		profileChallenges.Lock()
		delete(profileChallenges.items, watchNonce)
		profileChallenges.Unlock()
	})
	watchMAC := hmac.New(sha256.New, []byte(password))
	_, _ = watchMAC.Write([]byte("watch\ndevice\n" + watchNonce))
	watchForm := url.Values{
		"key_id": {profileKeyID(password)}, "nonce": {watchNonce}, "device_id": {"device"},
		"proof": {hex.EncodeToString(watchMAC.Sum(nil))},
	}
	watchReq := httptest.NewRequest(http.MethodPost, "/api/profile/watch", strings.NewReader(watchForm.Encode()))
	watchReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	watchReply := httptest.NewRecorder()
	handleAPIProfileWatch(watchReply, watchReq)
	var watchResponse struct {
		Provider string   `json:"provider"`
		Bound    []string `json:"bound_providers"`
		State    string   `json:"state"`
	}
	if watchReply.Code != http.StatusOK || json.Unmarshal(watchReply.Body.Bytes(), &watchResponse) != nil ||
		watchResponse.Provider != providerBoth || !reflect.DeepEqual(watchResponse.Bound, []string{"vk", "max"}) ||
		watchResponse.State != "both|vk,max" {
		t.Fatalf("profile watch omitted provider state: status=%d body=%s", watchReply.Code, watchReply.Body.String())
	}
}

func TestMultiProviderIncludesOnlyModeServices(t *testing.T) {
	bound := []string{"vk", "max", "ok"}
	if !multiProviderIncludes(providerBoth, "vk", bound) ||
		!multiProviderIncludes(providerBoth, "max", bound) ||
		multiProviderIncludes(providerBoth, "ok", bound) ||
		!multiProviderIncludes(providerAll, "ok", bound) {
		t.Fatal("provider membership did not match the selected mode")
	}
	if got := multiProviderFor(providerAll, []string{"max", "ok"}); got != providerBoth {
		t.Fatalf("all mode with two bound providers should reduce to both, got %q", got)
	}
}

func TestProfileStatusWithoutBindingsStillWorks(t *testing.T) {
	oldDB, oldBindings := db, turnBindingsPath
	db = &Database{Passwords: map[string]*PasswordEntry{"no-bindings": {}}}
	turnBindingsPath = ""
	t.Cleanup(func() { db, turnBindingsPath = oldDB, oldBindings })

	nonce := "no-binding-status"
	profileChallenges.Lock()
	profileChallenges.items[nonce] = time.Now().Add(time.Minute)
	profileChallenges.Unlock()
	t.Cleanup(func() {
		profileChallenges.Lock()
		delete(profileChallenges.items, nonce)
		profileChallenges.Unlock()
	})
	mac := hmac.New(sha256.New, []byte("no-bindings"))
	_, _ = mac.Write([]byte("status\ndevice\n" + nonce))
	form := url.Values{
		"key_id": {profileKeyID("no-bindings")}, "nonce": {nonce}, "device_id": {"device"},
		"proof": {hex.EncodeToString(mac.Sum(nil))},
	}
	req := httptest.NewRequest(http.MethodPost, "/api/profile/status", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reply := httptest.NewRecorder()
	handleAPIProfileStatus(reply, req)
	if reply.Code != http.StatusOK {
		t.Fatalf("status without TURN bindings changed: %d %s", reply.Code, reply.Body.String())
	}
}

func TestProfileWatchWaitsForProviderModeChange(t *testing.T) {
	dir := t.TempDir()
	registryPath := filepath.Join(dir, "turn-bindings.json")
	password := "watch-config"
	passwordID := wrapKeyID(password)
	oldDB, oldBindings := db, turnBindingsPath
	db = &Database{Passwords: map[string]*PasswordEntry{password: {}}}
	turnBindingsPath = registryPath
	t.Cleanup(func() { db, turnBindingsPath = oldDB, oldBindings })

	expires := time.Now().Add(5 * time.Minute).Unix()
	if err := writeBindingRegistry(registryPath, bindingRegistry{Grants: map[string]bindingGrant{
		"vk":  {Provider: "vk", Account: "vk-account", Peer: "vpn.test:56000", ExpiresAt: expires, PasswordID: passwordID},
		"max": {Provider: "max", Account: "max-account", Peer: "vpn.test:56000", ExpiresAt: expires, PasswordID: passwordID},
	}}); err != nil {
		t.Fatal(err)
	}
	defaultsPath := filepath.Join(dir, "worker-limits.json")
	if _, err := manageWorkerLimits(defaultsPath,
		strings.NewReader(`{"op":"default","password":"watch-config","provider":"vk"}`)); err != nil {
		t.Fatal(err)
	}

	nonce := "provider-watch-change"
	profileChallenges.Lock()
	profileChallenges.items[nonce] = time.Now().Add(time.Minute)
	profileChallenges.Unlock()
	t.Cleanup(func() {
		profileChallenges.Lock()
		delete(profileChallenges.items, nonce)
		profileChallenges.Unlock()
	})
	mac := hmac.New(sha256.New, []byte(password))
	_, _ = mac.Write([]byte("watch\ndevice\n" + nonce))
	form := url.Values{
		"key_id": {profileKeyID(password)}, "nonce": {nonce}, "device_id": {"device"},
		"proof": {hex.EncodeToString(mac.Sum(nil))}, "known": {"vk|vk,max"},
	}
	req := httptest.NewRequest(http.MethodPost, "/api/profile/watch", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req = req.WithContext(ctx)
	reply := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handleAPIProfileWatch(reply, req)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := manageWorkerLimits(defaultsPath,
		strings.NewReader(`{"op":"default","password":"watch-config","provider":"both"}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("profile watch did not observe the provider change")
	}
	var response struct {
		Provider string   `json:"provider"`
		Bound    []string `json:"bound_providers"`
		State    string   `json:"state"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &response) != nil ||
		response.Provider != providerBoth || !reflect.DeepEqual(response.Bound, []string{"vk", "max"}) ||
		response.State != "both|vk,max" {
		t.Fatalf("profile watch returned stale state: status=%d body=%s", reply.Code, reply.Body.String())
	}
}

func TestMultiProviderDefaultRejectsUnknownMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker-limits.json")
	if err := os.WriteFile(path, []byte(`{"defaults":{"`+wrapKeyID("config")+`":"unknown"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := effectiveDefaultProvider(path, wrapKeyID("config"), []string{"vk"}, "vk"); err == nil {
		t.Fatal("invalid default provider was silently accepted")
	}
}
