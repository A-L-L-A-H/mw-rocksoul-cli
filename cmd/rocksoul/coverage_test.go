package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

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
