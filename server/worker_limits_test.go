// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerDefaultsUpgradeIgnoresLegacyLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker-limits.json")
	legacy := `{"accounts":{"max-owner":20},"configs":{"old":{"vk":10}},"defaults":{"` + wrapKeyID("p2") + `":"max"}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := manageWorkerLimits(path, strings.NewReader(`{"op":"get","passwords":["p1","p2"]}`))
	if err != nil || got.(map[string]any)["defaults"].([]string)[1] != "max" {
		t.Fatalf("legacy default missing: %v, %v", got, err)
	}
	for _, op := range []string{"account", "config"} {
		if _, err := manageWorkerLimits(path, strings.NewReader(`{"op":"`+op+`","password":"p1","provider":"max","workers":20}`)); err == nil {
			t.Fatalf("obsolete %s limit accepted", op)
		}
	}
	for _, service := range []string{"vk", "max", "ok", "teams"} {
		if _, err := manageWorkerLimits(path, strings.NewReader(`{"op":"default","password":"p1","provider":"`+service+`"}`)); err != nil {
			t.Fatal(err)
		}
		got, err := manageWorkerLimits(path, strings.NewReader(`{"op":"get","passwords":["p1","p2"]}`))
		if err != nil || strings.Join(got.(map[string]any)["defaults"].([]string), " ") != service+" max" {
			t.Fatalf("%s is not kept: %v, %v", service, got, err)
		}
	}
	for _, mode := range []string{"both", "all"} {
		if _, err := manageWorkerLimits(path, strings.NewReader(`{"op":"default","password":"p1","provider":"`+mode+`"}`)); err != nil {
			t.Fatalf("multi-provider mode %s rejected: %v", mode, err)
		}
		got, err := manageWorkerLimits(path, strings.NewReader(`{"op":"get","passwords":["p1","p2"]}`))
		if err != nil || strings.Join(got.(map[string]any)["defaults"].([]string), " ") != mode+" max" {
			t.Fatalf("%s default is not kept: %v, %v", mode, got, err)
		}
	}
	if _, err := manageWorkerLimits(path, strings.NewReader(`{"op":"default","password":"p1","provider":""}`)); err != nil {
		t.Fatalf("default reset rejected: %v", err)
	}
	got, err = manageWorkerLimits(path, strings.NewReader(`{"op":"get","passwords":["p1","p2"]}`))
	if err != nil || strings.Join(got.(map[string]any)["defaults"].([]string), " ") != " max" {
		t.Fatalf("default reset was not persisted: %v, %v", got, err)
	}
	if _, err := manageWorkerLimits(path, strings.NewReader(`{"op":"default","password":"p1","provider":"other"}`)); err == nil {
		t.Fatal("unknown service accepted")
	}
}
