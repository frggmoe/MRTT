package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type bindingGrant struct {
	Provider string `json:"provider"`
	Account  string `json:"account"`
	// Accounts lists every account when the config has several of one provider;
	// Account stays the first of them, so an older server still issues from it.
	Accounts    []string `json:"accounts,omitempty"`
	Peer        string   `json:"peer"`
	ExpiresAt   int64    `json:"expires_at"`
	PasswordID  string   `json:"password_id,omitempty"`
	callSlot    int
	callSession string
}

// sameBinding — the grant names the same binding, whatever its term.
func (g bindingGrant) sameBinding(other bindingGrant) bool {
	return g.Provider == other.Provider && g.Peer == other.Peer && g.PasswordID == other.PasswordID &&
		slices.Equal(g.accountList(), other.accountList())
}

func (g bindingGrant) accountList() []string {
	if len(g.Accounts) != 0 {
		return g.Accounts
	}
	return []string{g.Account}
}

// accountCooldowns remembers accounts that recently failed to issue a lease, so
// the next requests start with a working one instead of waiting for them again.
type accountCooldowns struct {
	mu    sync.Mutex
	until map[string]time.Time
}

const accountCooldown = time.Minute

func (c *accountCooldowns) note(account string, failed bool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !failed {
		delete(c.until, account)
		return
	}
	if c.until == nil {
		c.until = make(map[string]time.Time)
	}
	c.until[account] = now.Add(accountCooldown)
}

// order spreads the call slots of one client over the accounts and puts the
// accounts that failed lately last.
func (c *accountCooldowns) order(provider string, accounts []string, slot int, now time.Time) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ready, failed []string
	for i := range accounts {
		id := accounts[(slot+i)%len(accounts)]
		if now.Before(c.until[provider+":"+id]) {
			failed = append(failed, id)
		} else {
			ready = append(ready, id)
		}
	}
	return append(ready, failed...)
}

type bindingRegistry struct {
	Sockets map[string]string       `json:"sockets"`
	Grants  map[string]bindingGrant `json:"grants"`
}

type bindingLease struct {
	Username        string   `json:"username"`
	Password        string   `json:"password"`
	URLs            []string `json:"urls"`
	ExpiresAt       int64    `json:"expires_at"`
	Workers         int      `json:"workers,omitempty"` // the most raw sessions the config may open
	FairWorkers     int      `json:"fair_workers,omitempty"`
	VKCallSlots     int      `json:"vk_call_slots,omitempty"`
	MAXLeaseSlots   int      `json:"max_lease_slots,omitempty"`
	DNSDomain       string   `json:"dns_domain,omitempty"` // current MDTT domain: clients follow a change
	Provider        string   `json:"provider,omitempty"`
	DefaultProvider string   `json:"default_provider,omitempty"`
	BoundProviders  []string `json:"bound_providers,omitempty"`
}

// mdttDomainFile holds the MDTT domain deploy.sh configured; a client that
// still uses the previous one learns the new domain from its next lease.
var mdttDomainFile = "/etc/mdtt/current"

func currentMDTTDomain() string {
	raw, err := os.ReadFile(mdttDomainFile)
	if err != nil || len(raw) > 128 {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func readBindingRegistry(path string) (bindingRegistry, error) {
	var registry bindingRegistry
	file, err := os.Open(path)
	if err != nil {
		return registry, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return registry, errors.New("реестр привязок должен быть закрытым обычным файлом")
	}
	const maxRegistry = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(file, maxRegistry+1))
	if err != nil || len(raw) > maxRegistry || json.Unmarshal(raw, &registry) != nil ||
		registry.Grants == nil {
		return registry, errors.New("неверный реестр привязок TURN")
	}
	for provider, socket := range registry.Sockets {
		if !isValidBindingProvider(provider) || !filepath.IsAbs(socket) {
			return registry, errors.New("неверный адаптер привязки TURN")
		}
	}
	return registry, nil
}

var (
	errAccountBusy         = errors.New("account is busy")
	errInvalidLease        = errors.New("unusable TURN parameters")
	errProviderUnavailable = errors.New("provider is unavailable")
)

const (
	// leasesPerAccount bounds the provider exchanges of one account at a time.
	leasesPerAccount = 4
	// leaseWait — how long a request waits for a place. Phones that share an
	// account often start together; a refusal costs each of them three seconds.
	leaseWait = 2 * time.Second
)

func turnBindingHandler(path string, accountProvider *accountBindingProvider) http.HandlerFunc {
	requestAdmission := make(chan struct{}, 128)
	requestSlots := make(chan struct{}, 48)
	var accountMu sync.Mutex
	inFlight := make(map[string]int)
	var budgets bindingWorkerBudgets
	var cooldowns accountCooldowns
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		encoded, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		secret, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if !ok || err != nil || len(secret) != 32 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		select {
		case requestAdmission <- struct{}{}:
			defer func() { <-requestAdmission }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		registry, err := readBindingRegistry(path)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		now := time.Now().Unix()
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
		var request struct {
			Provider     string `json:"provider"`
			Peer         string `json:"peer"`
			AltProvider  string `json:"alt_provider,omitempty"`
			AltGrant     string `json:"alt_grant,omitempty"`
			Alt2Provider string `json:"alt2_provider,omitempty"`
			Alt2Grant    string `json:"alt2_grant,omitempty"`
			Alt3Provider string `json:"alt3_provider,omitempty"`
			Alt3Grant    string `json:"alt3_grant,omitempty"`
			CallSlot     int    `json:"call_slot,omitempty"`
			CallSession  string `json:"call_session,omitempty"`
			bindingWorkerReport
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		lookupGrant := func(rawSecret []byte, expectedProvider string) (bindingGrant, string, bool) {
			if len(rawSecret) != 32 {
				return bindingGrant{}, "", false
			}
			digest := sha256.Sum256(rawSecret)
			key := hex.EncodeToString(digest[:])
			candidate, exists := registry.Grants[key]
			if !exists || candidate.Account == "" || candidate.Peer == "" ||
				candidate.ExpiresAt <= now || !candidate.passwordActive() ||
				candidate.Provider != expectedProvider || candidate.Peer != request.Peer {
				return bindingGrant{}, "", false
			}
			return candidate, key, true
		}
		primaryGrant, primaryKey, primaryOK := lookupGrant(secret, request.Provider)
		var alternates []bindingCandidate
		addAlternate := func(provider, rawGrant string) {
			if rawGrant == "" || !isValidBindingProvider(provider) || provider == request.Provider {
				return
			}
			altSecret, decodeErr := base64.RawURLEncoding.Strict().DecodeString(rawGrant)
			if decodeErr != nil {
				return
			}
			grant, key, found := lookupGrant(altSecret, provider)
			if !found || primaryOK && primaryGrant.PasswordID != grant.PasswordID {
				return
			}
			for _, have := range alternates {
				if have.grant.Provider == grant.Provider ||
					have.grant.PasswordID != grant.PasswordID {
					return
				}
			}
			alternates = append(alternates, bindingCandidate{grant: grant, key: key})
		}
		addAlternate(request.AltProvider, request.AltGrant)
		addAlternate(request.Alt2Provider, request.Alt2Grant)
		addAlternate(request.Alt3Provider, request.Alt3Grant)
		if !primaryOK && len(alternates) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		grant, profile := primaryGrant, primaryKey
		if !primaryOK {
			grant, profile = alternates[0].grant, alternates[0].key
		}
		boundProviders := boundProvidersForPasswordID(registry, grant.PasswordID, now)
		workerLimitsPath := filepath.Join(filepath.Dir(path), "worker-limits.json")
		defaultProvider, err := effectiveDefaultProvider(workerLimitsPath, grant.PasswordID, boundProviders, grant.Provider)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if primaryOK && !isMultiProvider(defaultProvider) {
			for _, alternate := range alternates {
				if alternate.grant.Provider == defaultProvider {
					grant, profile = alternate.grant, alternate.key
					break
				}
			}
		}
		socket := registry.Sockets[grant.Provider]
		if request.CallSlot < 0 || request.CallSlot >= vkCallSlots ||
			request.CallSlot > 0 && grant.Provider == "max" && (socket != "" || accountProvider == nil) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		callSession := request.CallSession
		if callSession != "" {
			decoded, decodeErr := base64.RawURLEncoding.Strict().DecodeString(callSession)
			if decodeErr != nil || len(decoded) != 16 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if grant.Provider != "vk" && grant.Provider != "ok" {
				callSession = ""
			}
		}
		// Configs with the same set of accounts share their worker budget.
		account := grant.Provider + ":" + strings.Join(grant.accountList(), ",")
		report := request.bindingWorkerReport
		hasReport := report.Device != "" && len(report.Device) <= 96 && report.Demand > 0 &&
			report.Demand <= maxBindingWorkers && report.Active >= 0 && report.Active <= report.Demand
		if report.Only {
			if !hasReport {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			share := report.Demand
			if grant.Provider == "max" {
				share = budgets.update(account, profile, report, maxBindingWorkers, time.Now())
			}
			writeAdminJSON(w, http.StatusOK, map[string]any{
				"workers":          maxBindingWorkers,
				"fair_workers":     share,
				"provider":         grant.Provider,
				"default_provider": defaultProvider,
				"bound_providers":  boundProviders,
			})
			return
		}
		// Lightweight budget heartbeats must still reach the server while all
		// provider lease requests are in flight.
		select {
		case requestSlots <- struct{}{}:
			defer func() { <-requestSlots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		lease, socket, err := tryBindingGrantLease(r.Context(), grant, profile, request.CallSlot,
			callSession, registry, accountProvider, &accountMu, inFlight, &cooldowns)
		if err != nil && primaryOK && isMultiProvider(defaultProvider) {
			for _, alternate := range alternates {
				if r.Context().Err() != nil {
					break
				}
				if alternate.grant.Provider == grant.Provider ||
					!multiProviderIncludes(defaultProvider, alternate.grant.Provider, boundProviders) {
					continue
				}
				if request.CallSlot > 0 && alternate.grant.Provider == "max" &&
					(registry.Sockets["max"] != "" || accountProvider == nil) {
					continue
				}
				alternateCallSession := request.CallSession
				if alternate.grant.Provider != "vk" && alternate.grant.Provider != "ok" {
					alternateCallSession = ""
				}
				alternateLease, alternateSocket, alternateErr := tryBindingGrantLease(r.Context(),
					alternate.grant, alternate.key, request.CallSlot, alternateCallSession,
					registry, accountProvider, &accountMu, inFlight, &cooldowns)
				if alternateErr != nil {
					continue
				}
				grant, profile, lease, socket, err = alternate.grant, alternate.key,
					alternateLease, alternateSocket, nil
				account = grant.Provider + ":" + strings.Join(grant.accountList(), ",")
				break
			}
		}
		if errors.Is(err, errAccountBusy) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if errors.Is(err, errProviderUnavailable) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if errors.Is(err, errInvalidLease) {
			err = nil
		}
		if errors.Is(err, errMAXLogin) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if err != nil || !validBindingLease(lease, grant) {
			if grant.Provider == "vk" {
				stage := "turn"
				var vkErr *vkBindingError
				switch {
				case errors.Is(err, errCallsGone):
					stage = "call-missing"
				case errors.As(err, &vkErr):
					stage = vkErr.stage
				case err != nil:
					stage = "adapter"
				}
				w.Header().Set("MRTT-VK-Stage", stage)
			}
			if grant.Provider == "max" {
				stage := "turn"
				switch {
				case errors.Is(err, errMAXSocket):
					stage = "socket"
				case errors.Is(err, errMAXInit):
					stage = "init"
				case errors.Is(err, errMAXSession):
					stage = "login"
				case errors.Is(err, errMAXCallToken):
					stage = "call-token"
				case errors.Is(err, errMAXAuthorize):
					stage = "calls-login"
				case errors.Is(err, errMAXStartCall):
					stage = "call"
				case errors.Is(err, errCallsGone):
					stage = "call-missing"
				}
				w.Header().Set("MRTT-MAX-Stage", stage)
			}
			if grant.Provider == "ok" {
				stage := "turn"
				var okErr *okBindingError
				switch {
				case errors.As(err, &okErr):
					stage = okErr.stage
				case err != nil:
					stage = "adapter"
				}
				w.Header().Set("MRTT-OK-Stage", stage)
			}
			// Error text names the refused step only; tokens never enter these errors.
			fmt.Fprintf(os.Stderr, "%s binding failed: %v\n", strings.ToUpper(grant.Provider), err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		current, err := readBindingRegistry(path)
		fresh := current.Grants[profile]
		// The same binding with a new term (the admin extended or shortened the
		// config meanwhile) keeps its lease under the current term; a replaced
		// account, peer or config, a revoked grant or a moved socket does not.
		if err != nil || !fresh.sameBinding(grant) ||
			current.Sockets[grant.Provider] != socket || time.Now().Unix() >= fresh.ExpiresAt || !fresh.passwordActive() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		lease.ExpiresAt = min(lease.ExpiresAt, fresh.ExpiresAt)
		if !validBindingLease(lease, fresh) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		lease.Workers = maxBindingWorkers
		if hasReport {
			lease.FairWorkers = report.Demand
			if grant.Provider == "max" {
				lease.FairWorkers = budgets.update(account, profile, report, maxBindingWorkers, time.Now())
			}
		}
		lease.DNSDomain = currentMDTTDomain()
		lease.Provider = grant.Provider
		lease.BoundProviders = boundProvidersForPasswordID(current, fresh.PasswordID, time.Now().Unix())
		lease.DefaultProvider, err = effectiveDefaultProvider(workerLimitsPath, fresh.PasswordID,
			lease.BoundProviders, grant.Provider)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if socket == "" {
			if grant.Provider == "max" {
				lease.MAXLeaseSlots = vkCallSlots
			} else {
				lease.VKCallSlots = vkCallSlots
			}
		}
		writeAdminJSON(w, http.StatusOK, lease)
	}
}

func tryBindingGrantLease(ctx context.Context, grant bindingGrant, profile string, callSlot int,
	callSession string, registry bindingRegistry, accountProvider *accountBindingProvider,
	accountMu *sync.Mutex, inFlight map[string]int, cooldowns *accountCooldowns) (bindingLease, string, error) {
	socket := registry.Sockets[grant.Provider]
	if socket == "" && (accountProvider == nil ||
		grant.Provider != "max" && grant.Provider != "vk" && grant.Provider != "ok") {
		return bindingLease{}, socket, errProviderUnavailable
	}
	var lease bindingLease
	issue := func(id string, last bool) error {
		key := grant.Provider + ":" + id
		accountMu.Lock()
		if inFlight[key] >= leasesPerAccount {
			accountMu.Unlock()
			return errAccountBusy
		}
		inFlight[key]++
		accountMu.Unlock()
		defer func() {
			accountMu.Lock()
			if inFlight[key]--; inFlight[key] == 0 {
				delete(inFlight, key)
			}
			accountMu.Unlock()
		}()
		providerGrant := grant
		providerGrant.Account = id
		var err error
		if socket != "" {
			lease, err = requestBindingLease(ctx, socket, providerGrant)
		} else {
			if grant.Provider == "vk" || grant.Provider == "ok" {
				providerGrant.callSlot = callSlot
			}
			if callSession != "" {
				providerGrant.callSession = id + ":" + profile + ":" + callSession
			}
			issueContext := ctx
			if !last {
				var cancel context.CancelFunc
				issueContext, cancel = context.WithTimeout(ctx, 12*time.Second)
				defer cancel()
			}
			lease, err = accountProvider.lease(issueContext, providerGrant)
		}
		if err == nil && !validBindingLease(lease, grant) {
			return errInvalidLease
		}
		return err
	}
	order := cooldowns.order(grant.Provider, grant.accountList(), callSlot, time.Now())
	several := len(order) > 1
	var refusal error
	var waitUntil time.Time
	for {
		var busy []string
		var err error
		for i, id := range order {
			err = issue(id, i == len(order)-1)
			if err == nil {
				cooldowns.note(grant.Provider+":"+id, false, time.Now())
				break
			}
			if ctx.Err() != nil {
				break
			}
			if errors.Is(err, errAccountBusy) {
				busy = append(busy, id)
				continue
			}
			refusal = err
			if several {
				cooldowns.note(grant.Provider+":"+id, true, time.Now())
				fmt.Fprintf(os.Stderr, "%s account %s issued no TURN: %v\n",
					strings.ToUpper(grant.Provider), id, err)
			}
		}
		if err == nil || len(busy) == 0 {
			if err != nil && refusal != nil {
				err = refusal
			}
			return lease, socket, err
		}
		if waitUntil.IsZero() {
			waitUntil = time.Now().Add(leaseWait)
		}
		order = busy
		select {
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
		if ctx.Err() != nil || time.Now().After(waitUntil) {
			if refusal != nil {
				return lease, socket, refusal
			}
			return bindingLease{}, socket, errAccountBusy
		}
	}
}

func (grant bindingGrant) passwordActive() bool {
	if grant.PasswordID == "" {
		return true
	} // Existing grants are still revoked through the registry.
	dbMutex.Lock()
	defer dbMutex.Unlock()
	if db == nil {
		return false
	}
	if db.MainPassword != "" && wrapKeyID(db.MainPassword) == grant.PasswordID {
		return true
	}
	for password, entry := range db.Passwords {
		if wrapKeyID(password) == grant.PasswordID {
			// Subscription members keep ExpiresAt 0: their term and on/off state
			// come from the subscription and its source config.
			return entry != nil && !accessExpiredLocked(entry) && !accessDisabledLocked(entry)
		}
	}
	return false
}

func requestBindingLease(ctx context.Context, socket string, grant bindingGrant) (bindingLease, error) {
	var lease bindingLease
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}
	client := &http.Client{
		Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	body, _ := json.Marshal(map[string]string{"provider": grant.Provider, "account": grant.Account, "peer": grant.Peer})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://adapter/lease", bytes.NewReader(body))
	if err != nil {
		return lease, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return lease, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return lease, errors.New("адаптер не выдал TURN-доступ")
	}
	const maxLease = 16 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxLease+1))
	if err != nil || len(raw) > maxLease || json.Unmarshal(raw, &lease) != nil {
		return lease, errors.New("адаптер выдал некорректный TURN-доступ")
	}
	return lease, nil
}

func validBindingLease(lease bindingLease, grant bindingGrant) bool {
	now := time.Now().Unix()
	if len(lease.Username) == 0 || len(lease.Username) > 512 || len(lease.Password) == 0 ||
		len(lease.Password) > 512 || len(lease.URLs) == 0 || len(lease.URLs) > 8 ||
		lease.ExpiresAt <= now+10 || lease.ExpiresAt > now+600 || lease.ExpiresAt > grant.ExpiresAt {
		return false
	}
	for _, address := range lease.URLs {
		scheme, _, hasScheme := strings.Cut(address, ":")
		if !hasScheme || (!strings.EqualFold(scheme, "turn") && !strings.EqualFold(scheme, "turns")) || len(address) > 512 {
			return false
		}
	}
	return true
}
