// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	providerBoth = "both"
	providerAll  = "all"
)

var bindingProviders = []string{"vk", "max", "ok"}

type bindingCandidate struct {
	grant bindingGrant
	key   string
}

func isMultiProvider(provider string) bool {
	return provider == providerBoth || provider == providerAll
}

func multiProviderFor(mode string, bound []string) string {
	if len(bound) == 0 {
		return mode
	}
	switch len(bound) {
	case 1:
		return bound[0]
	case 2:
		return providerBoth
	default:
		return mode
	}
}

func multiProviderIncludes(mode, provider string, bound []string) bool {
	if !slices.Contains(bound, provider) {
		return false
	}
	if mode == providerAll {
		return true
	}
	if mode == providerBoth && slices.Contains(bound, "vk") && slices.Contains(bound, "max") {
		return provider == "vk" || provider == "max"
	}
	if mode == providerBoth {
		return true
	}
	return mode == provider
}

func boundProvidersForPasswordID(registry bindingRegistry, passwordID string, now int64) []string {
	if passwordID == "" {
		return nil
	}
	have := make(map[string]bool)
	for _, grant := range registry.Grants {
		if grant.PasswordID == passwordID && len(grant.accountList()) > 0 &&
			grant.Peer != "" && grant.ExpiresAt > now {
			have[grant.Provider] = true
		}
	}
	var bound []string
	for _, provider := range bindingProviders {
		if have[provider] {
			bound = append(bound, provider)
		}
	}
	return bound
}

func readDefaultProvider(path, passwordID string) (string, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(raw) > 1<<20 {
		return "", errors.New("provider defaults file is too large")
	}
	var settings struct {
		Defaults map[string]string `json:"defaults"`
	}
	if json.Unmarshal(raw, &settings) != nil {
		return "", errors.New("invalid provider defaults file")
	}
	provider := settings.Defaults[passwordID]
	if provider != "" && !validLinkService(provider) && !isValidDefaultProvider(provider) {
		return "", errors.New("invalid default provider")
	}
	return provider, nil
}

func effectiveDefaultProvider(path, passwordID string, bound []string, fallback string) (string, error) {
	provider, err := readDefaultProvider(path, passwordID)
	if err != nil {
		return "", err
	}
	if provider != "" {
		if isMultiProvider(provider) {
			return multiProviderFor(provider, bound), nil
		}
		if slices.Contains(bound, provider) || len(bound) == 0 {
			return provider, nil
		}
	}
	if len(bound) == 1 {
		return bound[0], nil
	}
	if slices.Contains(bound, fallback) {
		return fallback, nil
	}
	if len(bound) > 0 {
		return bound[0], nil
	}
	return fallback, nil
}

func providerStateFor(registry bindingRegistry, workerLimitsPath, passwordID string) (string, []string, error) {
	bound := boundProvidersForPasswordID(registry, passwordID, time.Now().Unix())
	provider := ""
	configured, err := readDefaultProvider(workerLimitsPath, passwordID)
	if err != nil {
		return "", nil, err
	}
	if len(bound) == 1 || configured != "" {
		provider, err = effectiveDefaultProvider(workerLimitsPath, passwordID, bound, "")
	}
	return provider, bound, err
}

func providerStateKey(provider string, bound []string) string {
	return provider + "|" + strings.Join(bound, ",")
}
