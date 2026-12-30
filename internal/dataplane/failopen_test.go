package dataplane

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFailOpenController_StateTransitions(t *testing.T) {
	stateCh := make(chan FailOpenState, 2)
	controller := NewFailOpenController(func(state FailOpenState, reason string) {
		stateCh <- state
	})

	controller.runCommand = mockFailOpenCommands(nil)

	if controller.IsFailOpenActive() {
		t.Fatal("expected fail-open to be disabled initially")
	}

	rep := controller.GetStatusReport()
	if rep.Active || rep.CapsuleBadge != "green" {
		t.Fatalf("unexpected initial report: %+v", rep)
	}

	// 触发逃生
	err := controller.TriggerFailOpen(context.Background(), "core crashed")
	if err != nil {
		t.Fatalf("TriggerFailOpen failed: %v", err)
	}

	select {
	case st := <-stateCh:
		if st != FailOpenActive {
			t.Fatalf("expected state FailOpenActive, got %v", st)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timeout waiting for state change callback")
	}

	if !controller.IsFailOpenActive() {
		t.Fatal("expected fail-open to be active")
	}

	rep = controller.GetStatusReport()
	if !rep.Active || rep.CapsuleBadge != "amber" {
		t.Fatalf("unexpected amber report: %+v", rep)
	}

	// 恢复正常
	err = controller.RestoreNormal(context.Background(), "core recovered")
	if err != nil {
		t.Fatalf("RestoreNormal failed: %v", err)
	}

	select {
	case st := <-stateCh:
		if st != FailOpenDisabled {
			t.Fatalf("expected state FailOpenDisabled, got %v", st)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timeout waiting for state change callback")
	}

	if controller.IsFailOpenActive() {
		t.Fatal("expected fail-open to be disabled after restore")
	}
}

const ownedTableJSON = `{"nftables":[{"table":{"family":"inet","name":"cubex_failopen","comment":"cubex-owned-failopen-v1"}}]}`

const bypassRules = `[{"priority":0,"src":"all","table":"local"},{"priority":100,"src":"all","fwmark":"0x1ed4","table":"main"},{"priority":32766,"src":"all","table":"main"}]`

func mockFailOpenCommands(applyErr error) func(context.Context, string, string, ...string) ([]byte, error) {
	return func(_ context.Context, input, name string, args ...string) ([]byte, error) {
		if name == "ip" {
			return []byte(bypassRules), nil
		}
		if input != "" {
			return nil, applyErr
		}
		return []byte(ownedTableJSON), nil
	}
}

func TestFailOpenRejectsFailedApplyAndRestore(t *testing.T) {
	c := NewFailOpenController(nil)
	rejected := errors.New("nft rejected transaction")
	c.runCommand = mockFailOpenCommands(rejected)
	if err := c.TriggerFailOpen(context.Background(), "failed"); !errors.Is(err, rejected) {
		t.Fatalf("got %v", err)
	}
	if report := c.GetStatusReport(); report.Active || report.LastSwitchAt != 0 || report.LastError == "" || report.CapsuleBadge != "red" {
		t.Fatalf("failed apply report: %+v", report)
	}
	c.runCommand = mockFailOpenCommands(nil)
	if err := c.TriggerFailOpen(context.Background(), "recover backend"); err != nil {
		t.Fatal(err)
	}
	stamp := c.GetStatusReport().LastSwitchAt
	c.runCommand = mockFailOpenCommands(rejected)
	if err := c.RestoreNormal(context.Background(), "restore failed"); !errors.Is(err, rejected) {
		t.Fatalf("got %v", err)
	}
	if report := c.GetStatusReport(); !report.Active || report.LastSwitchAt != stamp || report.LastError == "" {
		t.Fatalf("failed restore changed state: %+v", report)
	}
}

func TestFailOpenRequiresRoutingAndUsesDedicatedTransaction(t *testing.T) {
	c := NewFailOpenController(nil)
	var scripts []string
	rules := `[{"priority":32766,"table":"main"}]`
	c.runCommand = func(_ context.Context, input, name string, args ...string) ([]byte, error) {
		if name == "ip" {
			return []byte(rules), nil
		}
		if input != "" {
			if name != "nft" || strings.Join(args, " ") != "-f -" {
				t.Fatalf("unexpected command %s %v", name, args)
			}
			scripts = append(scripts, input)
		}
		return []byte(ownedTableJSON), nil
	}
	if err := c.TriggerFailOpen(context.Background(), "missing routing"); err == nil || len(scripts) != 0 {
		t.Fatalf("must reject before mutation: %v %v", err, scripts)
	}
	rules = bypassRules
	if err := c.TriggerFailOpen(context.Background(), "ready"); err != nil {
		t.Fatal(err)
	}
	if err := c.TriggerFailOpen(context.Background(), "already active"); err != nil {
		t.Fatal(err)
	}
	if err := c.RestoreNormal(context.Background(), "recovered"); err != nil {
		t.Fatal(err)
	}
	if len(scripts) != 2 || !strings.Contains(scripts[0], "meta mark set 0x1ed4") || !strings.Contains(scripts[0], "ip daddr != { 198.18.0.0/15 }") || scripts[1] != "table inet cubex_failopen\ndelete table inet cubex_failopen\n" {
		t.Fatalf("unexpected transactions: %q", scripts)
	}
}

func TestMainBypassRuleValidation(t *testing.T) {
	for _, data := range []string{
		`{}`, `[]`,
		strings.Replace(bypassRules, `"0x1ed4"`, `"0x1ed4","fwmask":"0xff"`, 1),
		strings.Replace(bypassRules, `"priority":100,"src":"all"`, `"priority":100,"src":"192.0.2.0/24"`, 1),
		strings.Replace(bypassRules, `"priority":100`, `"priority":100,"iif":"eth0"`, 1),
		strings.Replace(bypassRules, `"priority":32766`, `"priority":50`, 1),
		strings.Replace(bypassRules, `"priority":32766`, `"priority":100`, 1),
	} {
		if hasMainBypassRule([]byte(data)) {
			t.Errorf("accepted unsupported route rules: %s", data)
		}
	}
	if !hasMainBypassRule([]byte(bypassRules)) {
		t.Fatal("rejected complete routing prerequisite")
	}
}

func TestFailOpenConcurrentStatus(t *testing.T) {
	c := NewFailOpenController(nil)
	c.runCommand = mockFailOpenCommands(nil)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if err := c.TriggerFailOpen(context.Background(), "fault"); err != nil {
					t.Error(err)
				}
				_ = c.GetStatusReport()
				_ = c.IsFailOpenActive()
				if err := c.RestoreNormal(context.Background(), "healthy"); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
}

func TestFailOpenRestartOwnershipAndCustomFakeIP(t *testing.T) {
	for _, tc := range []struct {
		name, inventory string
		wantError       bool
	}{
		{"owned", ownedTableJSON, false},
		{"foreign", strings.Replace(ownedTableJSON, "cubex-owned-failopen-v1", "someone-else", 1), true},
		{"absent", `{"nftables":[]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewFailOpenController(nil)
			writes := 0
			c.runCommand = func(_ context.Context, input, name string, args ...string) ([]byte, error) {
				if input != "" {
					writes++
					return nil, nil
				}
				return []byte(tc.inventory), nil
			}
			err := c.RestoreNormal(context.Background(), "healthy after restart")
			if (err != nil) != tc.wantError {
				t.Fatalf("restore: %v", err)
			}
			wantWrites := 0
			if tc.name == "owned" {
				wantWrites = 1
			}
			if writes != wantWrites {
				t.Fatalf("writes=%d want %d", writes, wantWrites)
			}
		})
	}
	c := NewFailOpenController(nil)
	base := mockFailOpenCommands(nil)
	var applied string
	c.runCommand = func(ctx context.Context, input, name string, args ...string) ([]byte, error) {
		if input != "" {
			applied = input
		}
		return base(ctx, input, name, args...)
	}
	if err := c.TriggerFailOpen(context.Background(), "custom fakeip", "198.19.0.0/16", "198.20.0.0/16"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(applied, "198.20.0.0/16") || strings.Contains(applied, "198.19.0.0/16") {
		t.Fatal("custom Fake-IP range not excluded")
	}
	c = NewFailOpenController(nil)
	c.runCommand = func(context.Context, string, string, ...string) ([]byte, error) {
		t.Fatal("invalid range must fail before commands")
		return nil, nil
	}
	if err := c.TriggerFailOpen(context.Background(), "bad range", "invalid; nft flush ruleset"); err == nil {
		t.Fatal("accepted invalid range")
	}
}

func TestFailOpenStartupWithoutNft(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var queried []string
	c := NewFailOpenController(nil)
	c.findBinary = func(name string) (string, bool) {
		queried = append(queried, name)
		return "", false
	}
	if err := c.RestoreNormal(context.Background(), "startup"); err != nil {
		t.Fatal(err)
	}
	if len(queried) == 0 || queried[0] != "nft" {
		t.Fatalf("expected findBinary to be queried for nft, got %v", queried)
	}
	if state := c.GetStatusReport(); state.Active || state.LastSwitchAt != 0 || state.LastError != "" {
		t.Fatalf("unexpected startup transition: %+v", state)
	}
	if err := c.TriggerFailOpen(context.Background(), "fault"); err == nil {
		t.Fatal("missing nft must still prevent activation")
	}
}

func TestFailOpenDefaultRunCommandUsesFindBinaryFallback(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	fallbackDir := t.TempDir()

	okNft := filepath.Join(fallbackDir, "nft-ok")
	if err := os.WriteFile(okNft, []byte("#!/bin/sh\necho '{\"nftables\":[]}'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	var okQueries []string
	cOK := NewFailOpenController(nil)
	cOK.findBinary = func(name string) (string, bool) {
		okQueries = append(okQueries, name)
		if name == "nft" {
			return okNft, true
		}
		return "", false
	}
	if err := cOK.RestoreNormal(context.Background(), "startup"); err != nil {
		t.Fatalf("expected fallback nft to succeed, got: %v", err)
	}
	if len(okQueries) == 0 || okQueries[0] != "nft" {
		t.Fatalf("expected findBinary query for nft, got %v", okQueries)
	}
	if state := cOK.GetStatusReport(); state.Active || state.LastError != "" {
		t.Fatalf("unexpected state after fallback restore: %+v", state)
	}

	failNft := filepath.Join(fallbackDir, "nft-fail")
	if err := os.WriteFile(failNft, []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	cFail := NewFailOpenController(nil)
	cFail.findBinary = func(name string) (string, bool) {
		if name == "nft" {
			return failNft, true
		}
		return "", false
	}
	err := cFail.RestoreNormal(context.Background(), "startup")
	if err == nil {
		t.Fatal("expected non-zero nft exit to return an error, not be treated as ErrNotFound")
	}
	if errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("non-zero nft exit must not match exec.ErrNotFound: %v", err)
	}
	if state := cFail.GetStatusReport(); state.Active || state.LastError == "" {
		t.Fatalf("expected error recorded in status report, got %+v", state)
	}
}
