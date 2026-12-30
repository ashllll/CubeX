package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestStateSnapshotManager(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "cubex_snapshot_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// Write mock config.ir.json
	mockIR := `{"meta":{"active_engine":"mihomo","proxy_mode":"rule"},"subscriptions":[{"name":"sub1"}],"proxies":[{"name":"proxy1"}]}`
	if err := os.WriteFile(filepath.Join(tempDir, "config.ir.json"), []byte(mockIR), 0644); err != nil {
		t.Fatalf("failed to write mock IR: %v", err)
	}

	mgr := NewStateSnapshotManager(tempDir)

	// 1. Test Create Snapshot
	snap, rawBytes, err := mgr.CreateSnapshot("Test v8.0", "MikroTik RouterOS 7.25.1")
	if err != nil {
		t.Fatalf("CreateSnapshot failed: %v", err)
	}
	if snap.Metadata.TotalSubscriptions != 1 {
		t.Fatalf("expected 1 subscription, got: %d", snap.Metadata.TotalSubscriptions)
	}
	if snap.ChecksumSHA256 == "" {
		t.Fatalf("expected non-empty checksum")
	}

	// 2. Test Atomic Restore & 0600 file mode
	reloadCalled := false
	res, err := mgr.RestoreSnapshot(rawBytes, func() error {
		reloadCalled = true
		return nil
	})
	if err != nil {
		t.Fatalf("RestoreSnapshot failed: %v", err)
	}
	if !res.Success || !reloadCalled || !res.ChecksumVerified {
		t.Fatalf("expected successful verified restore and reloadFn invoked")
	}
	if fi, err := os.Stat(filepath.Join(tempDir, "config.ir.json")); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected config.ir.json mode 0600 after restore, got err=%v mode=%v", err, fi.Mode().Perm())
	}

	// 3. Test tampered checksum rejected (P1-3)
	tampered := append([]byte(nil), rawBytes...)
	tampered = bytes.Replace(tampered, []byte(`"proxy1"`), []byte(`"proxy2"`), 1)
	if _, err := mgr.RestoreSnapshot(tampered, nil); err == nil {
		t.Fatalf("expected error on tampered snapshot checksum, got nil")
	}

	// 4. Test missing checksum rejected
	noSum := bytes.Replace(rawBytes, []byte(snap.ChecksumSHA256), []byte(""), 1)
	if _, err := mgr.RestoreSnapshot(noSum, nil); err == nil {
		t.Fatalf("expected error on missing snapshot checksum, got nil")
	}

	// 5. Test rollback on reloadFn failure leaves previous IR intact
	beforeReloadFail, _ := os.ReadFile(filepath.Join(tempDir, "config.ir.json"))
	badIR := `{"meta":{"active_engine":"singbox","proxy_mode":"rule"},"subscriptions":[],"proxies":[]}`
	if err := os.WriteFile(filepath.Join(tempDir, "config.ir.json"), []byte(badIR), 0600); err != nil {
		t.Fatal(err)
	}
	_, badSnapBytes, err := mgr.CreateSnapshot("Bad v8.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tempDir, "config.ir.json"), beforeReloadFail, 0600); err != nil {
		t.Fatal(err)
	}
	reloadCalls := 0
	if _, err := mgr.RestoreSnapshot(badSnapBytes, func() error {
		reloadCalls++
		if reloadCalls == 1 {
			return os.ErrPermission
		}
		return nil
	}); err == nil {
		t.Fatalf("expected error when reloadFn fails")
	}
	if reloadCalls != 2 {
		t.Fatalf("expected post-rollback reloadFn invocation (2 calls total), got %d", reloadCalls)
	}
	afterRollback, _ := os.ReadFile(filepath.Join(tempDir, "config.ir.json"))
	if string(afterRollback) != string(beforeReloadFail) {
		t.Fatalf("expected rollback to restore previous IR, got %s", string(afterRollback))
	}

	// 6. Test Invalid JSON
	_, err = mgr.RestoreSnapshot([]byte("invalid json"), nil)
	if err == nil {
		t.Fatalf("expected error for invalid json, got nil")
	}
}
