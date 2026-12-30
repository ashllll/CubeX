package backup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDesensitizeConfigFileFailsClosedOnInvalidJSON(t *testing.T) {
	for _, name := range []string{"config.ir.json", "host-config.json", "ros-config.json", "ai-config.json"} {
		out, err := desensitizeConfigFile(name, []byte("{not-json"))
		if err == nil {
			t.Fatalf("%s: expected error for invalid JSON, got %q", name, out)
		}
		if out != nil {
			t.Fatalf("%s: must not return raw unmasked bytes on error, got %q", name, out)
		}
	}
}

func TestDesensitizeConfigFileMasksAddedSensitiveKeys(t *testing.T) {
	raw := []byte(`{"preshared-key":"s1","preshared_key":"s2","authorization":"Bearer s3","proxy-authorization":"Basic s4","keep":"visible"}`)
	out, err := desensitizeConfigFile("host-config.json", raw)
	if err != nil {
		t.Fatalf("desensitize failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"preshared-key", "preshared_key", "authorization", "proxy-authorization"} {
		if parsed[key] != "******" {
			t.Fatalf("expected %s masked, got %v", key, parsed[key])
		}
	}
	if parsed["keep"] != "visible" {
		t.Fatalf("non-sensitive field altered: %v", parsed["keep"])
	}
}

func TestCreateSnapshotRequiresNonEmptyIR(t *testing.T) {
	sm := NewStateSnapshotManager(t.TempDir())
	if _, _, err := sm.CreateSnapshot("v1", "test"); err == nil {
		t.Fatal("expected CreateSnapshot to fail when config.ir.json is missing")
	}
	if err := os.WriteFile(filepath.Join(t.TempDir(), "config.ir.json"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	emptyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(emptyDir, "config.ir.json"), []byte("  \n"), 0600); err != nil {
		t.Fatal(err)
	}
	sm2 := NewStateSnapshotManager(emptyDir)
	if _, _, err := sm2.CreateSnapshot("v1", "test"); err == nil {
		t.Fatal("expected CreateSnapshot to fail for empty IR file")
	}
}

func sealTestSnapshot(t *testing.T, sm *StateSnapshotManager, snap StateSnapshot) []byte {
	t.Helper()
	snap.ChecksumSHA256 = ""
	raw, err := json.Marshal(&snap)
	if err != nil {
		t.Fatal(err)
	}
	snap.ChecksumSHA256 = sm.GenerateChecksum(raw)
	out, err := json.MarshalIndent(&snap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRestoreSnapshotIgnoresNullSidecarsAndRejectsMaskedSentinels(t *testing.T) {
	dataDir := t.TempDir()
	sm := NewStateSnapshotManager(dataDir)
	validIR := json.RawMessage(`{"meta":{"active_engine":"mihomo","proxy_mode":"rule"},"subscriptions":[],"proxies":[]}`)
	snap := StateSnapshot{
		Version:        "v1",
		Timestamp:      1,
		CreatedAt:      "2026-01-01 00:00:00",
		HostPlatform:   "test",
		IRData:         validIR,
		HostConfig:     json.RawMessage("null"),
		ROSConfig:      json.RawMessage("  null  "),
		DevicePolicies: json.RawMessage("null"),
	}
	raw := sealTestSnapshot(t, sm, snap)
	res, err := sm.RestoreSnapshot(raw, nil)
	if err != nil || res == nil || !res.Success {
		t.Fatalf("null sidecars should be ignored: res=%+v err=%v", res, err)
	}
	for _, sidecar := range []string{"host-config.json", "ros-config.json", "devices.json"} {
		if _, err := os.Stat(filepath.Join(dataDir, sidecar)); !os.IsNotExist(err) {
			t.Fatalf("null sidecar %s must not be written, stat err=%v", sidecar, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, "config.ir.json")); err != nil {
		t.Fatalf("IR must be restored: %v", err)
	}

	maskedSidecar := snap
	maskedSidecar.HostConfig = json.RawMessage(`{"password":"******"}`)
	rawMasked := sealTestSnapshot(t, sm, maskedSidecar)
	if _, err := sm.RestoreSnapshot(rawMasked, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "masked") {
		t.Fatalf("expected masked sidecar rejection, got %v", err)
	}

	maskedIR := snap
	maskedIR.HostConfig = json.RawMessage("null")
	maskedIR.IRData = json.RawMessage(`{"meta":{"active_engine":"******"}}`)
	rawMaskedIR := sealTestSnapshot(t, sm, maskedIR)
	if _, err := sm.RestoreSnapshot(rawMaskedIR, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "masked") {
		t.Fatalf("expected masked IR rejection, got %v", err)
	}
}
