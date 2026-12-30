// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const profileProviderWatchHold = 25 * time.Second

var profileProviderWatchSlots = make(chan struct{}, 1024)

var providerChanges = struct {
	sync.Mutex
	started bool
	changed chan struct{}
	waits   int
}{changed: make(chan struct{})}

func readProfileProviderState(passwordID string) (string, []string, error) {
	registry, err := readBindingRegistry(turnBindingsPath)
	if err != nil {
		return "", nil, err
	}
	return providerStateFor(registry, filepath.Join(filepath.Dir(turnBindingsPath), "worker-limits.json"), passwordID)
}

func providerFilesStamp() string {
	var stamp strings.Builder
	for _, path := range []string{
		turnBindingsPath,
		filepath.Join(filepath.Dir(turnBindingsPath), "worker-limits.json"),
	} {
		info, err := os.Stat(path)
		if err != nil {
			stamp.WriteString("-;")
			continue
		}
		fmt.Fprintf(&stamp, "%d:%d;", info.ModTime().UnixNano(), info.Size())
	}
	return stamp.String()
}

func startProviderChangeWatcherLocked() {
	if providerChanges.started {
		return
	}
	providerChanges.started = true
	go func() {
		stamp := providerFilesStamp()
		ticker := time.NewTicker(400 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			providerChanges.Lock()
			idle := providerChanges.waits == 0
			providerChanges.Unlock()
			if idle {
				continue
			}
			if current := providerFilesStamp(); current != stamp {
				stamp = current
				providerChanges.Lock()
				close(providerChanges.changed)
				providerChanges.changed = make(chan struct{})
				providerChanges.Unlock()
			}
		}
	}()
}

func waitForProviderChange(ctx context.Context, passwordID, known string) (string, []string, error) {
	providerChanges.Lock()
	startProviderChangeWatcherLocked()
	providerChanges.waits++
	providerChanges.Unlock()
	defer func() {
		providerChanges.Lock()
		providerChanges.waits--
		providerChanges.Unlock()
	}()

	timer := time.NewTimer(profileProviderWatchHold)
	defer timer.Stop()
	for {
		providerChanges.Lock()
		changed := providerChanges.changed
		providerChanges.Unlock()
		provider, bound, err := readProfileProviderState(passwordID)
		if err != nil || providerStateKey(provider, bound) != known {
			return provider, bound, err
		}
		select {
		case <-changed:
		case <-timer.C:
			return provider, bound, nil
		case <-ctx.Done():
			return provider, bound, ctx.Err()
		}
	}
}

func handleAPIProfileWatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	password, _, valid := authenticateProfileRequest(r, "watch")
	if !valid {
		http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if turnBindingsPath == "" {
		http.Error(w, `{"error":"Not found"}`, http.StatusNotFound)
		return
	}
	known := r.FormValue("known")
	if len(known) > 512 {
		http.Error(w, `{"error":"Invalid state"}`, http.StatusBadRequest)
		return
	}
	passwordID := wrapKeyID(password)
	provider, bound, err := readProfileProviderState(passwordID)
	if err != nil {
		http.Error(w, `{"error":"Unavailable"}`, http.StatusServiceUnavailable)
		return
	}
	state := providerStateKey(provider, bound)
	if known != "" && known == state {
		select {
		case profileProviderWatchSlots <- struct{}{}:
			provider, bound, err = waitForProviderChange(r.Context(), passwordID, known)
			<-profileProviderWatchSlots
			if r.Context().Err() != nil {
				return
			}
			if err != nil {
				http.Error(w, `{"error":"Unavailable"}`, http.StatusServiceUnavailable)
				return
			}
		default:
		}
	}

	dbMutex.Lock()
	entry := db.Passwords[password]
	active := entry != nil && !accessExpiredLocked(entry) && !accessDisabledLocked(entry)
	dbMutex.Unlock()
	if !active {
		http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"provider": provider, "bound_providers": append([]string{}, bound...), "state": state,
	})
}
