package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/A-L-L-A-H/mw-rocksoul-cli/internal/clients"
	"github.com/A-L-L-A-H/mw-rocksoul-cli/internal/risk"
)

func TestPrintRootUsageAndPendingTokenVault(t *testing.T) {
	var buf bytes.Buffer
	printRootUsage(&buf)
	out := buf.String()
	if !strings.Contains(out, "Rocksoul CLI") || !strings.Contains(out, "rocksoul doctor") {
		t.Fatalf("unexpected usage output: %s", out)
	}

	vault := newPendingTokenVault("oneshot-tok")
	vault.Put("scope-abc", "scoped-tok")

	tok, err := vault.Resolve(context.Background(), risk.Action{}, risk.Decision{ScopeHash: "scope-abc"})
	if err != nil || tok != "scoped-tok" {
		t.Fatalf("expected scoped-tok, got %q err=%v", tok, err)
	}

	tok, err = vault.Resolve(context.Background(), risk.Action{}, risk.Decision{ScopeHash: "other"})
	if err != nil || tok != "oneshot-tok" {
		t.Fatalf("expected oneshot-tok, got %q err=%v", tok, err)
	}

	tok, err = vault.Resolve(context.Background(), risk.Action{}, risk.Decision{ScopeHash: "other"})
	if err != nil || tok != "" {
		t.Fatalf("expected empty token after consumption, got %q err=%v", tok, err)
	}
}

func TestResolveDiskSweeperBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	binName := "mw-ww-cli"
	if runtime.GOOS == "windows" {
		binName = "mw-ww-cli.exe"
	}
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	candidate := filepath.Join(binDir, binName)
	if err := os.WriteFile(candidate, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := resolveDiskSweeperBinary(); got != candidate {
		t.Fatalf("resolveDiskSweeperBinary() = %q, want %q", got, candidate)
	}
}

func TestCoverageConfigAndTokenHelpers(t *testing.T) {
	if got := resolveConfigPath("  /tmp/custom.json  "); got != "/tmp/custom.json" {
		t.Fatalf("resolveConfigPath(flag) = %q", got)
	}
	if got := resolveConfigPath(""); got == "" {
		t.Fatal("resolveConfigPath(default) should use default config path")
	}

	tokenPath := filepath.Join(t.TempDir(), "token.json")
	active := clients.TokenSet{AccessToken: "active-token", ExpiresAt: time.Now().UTC().Add(time.Hour)}
	raw, err := json.Marshal(active)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSavedAccessToken(tokenPath); got != "active-token" {
		t.Fatalf("loadSavedAccessToken(active) = %q", got)
	}

	expired := clients.TokenSet{AccessToken: "expired-token", ExpiresAt: time.Now().UTC().Add(-time.Hour)}
	raw, err = json.Marshal(expired)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSavedAccessToken(tokenPath); got != "" {
		t.Fatalf("loadSavedAccessToken(expired) = %q", got)
	}
}

func TestRenderMCPToolsCoverage(t *testing.T) {
	var buf bytes.Buffer
	renderMCPTools(&buf, "http://localhost:4530", []clients.MCPTool{
		{Name: "taskos.next", Description: "Run next task", Server: "taskos"},
	})
	if !strings.Contains(buf.String(), "taskos.next") || !strings.Contains(buf.String(), "[taskos]") {
		t.Fatalf("unexpected MCP render: %s", buf.String())
	}

	buf.Reset()
	renderMCPTools(&buf, "http://localhost:4530", nil)
	if !strings.Contains(buf.String(), "no tools registered") {
		t.Fatalf("unexpected empty MCP render: %s", buf.String())
	}
}
