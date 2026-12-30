package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRollbackMigrationSnapshotPreservesPermissionsAndDataDir0700(t *testing.T) {
	snapDir := t.TempDir()
	workDir := t.TempDir()
	snapData := filepath.Join(snapDir, "data")
	snapEtc := filepath.Join(snapDir, "etc")
	if err := os.MkdirAll(filepath.Join(snapData, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(snapEtc, 0755); err != nil {
		t.Fatal(err)
	}
	dataFile := filepath.Join(snapData, "config.ir.json")
	if err := os.WriteFile(dataFile, []byte(`{"meta":{}}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dataFile, 0640); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(snapData, "sub", "secret.json")
	if err := os.WriteFile(secretFile, []byte(`{"k":"v"}`), 0600); err != nil {
		t.Fatal(err)
	}
	etcFile := filepath.Join(snapEtc, "app.conf")
	if err := os.WriteFile(etcFile, []byte("key=value\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := RollbackMigrationSnapshot(snapDir, workDir); err != nil {
		t.Fatalf("RollbackMigrationSnapshot failed: %v", err)
	}
	if info, err := os.Stat(filepath.Join(workDir, "data")); err != nil {
		t.Fatal(err)
	} else if info.Mode().Perm() != 0700 {
		t.Fatalf("restored data dir mode=%o, want 700", info.Mode().Perm())
	}
	checks := []struct {
		rel  string
		want os.FileMode
	}{
		{"data/config.ir.json", 0640},
		{"data/sub/secret.json", 0600},
		{"etc/app.conf", 0644},
	}
	for _, chk := range checks {
		info, err := os.Stat(filepath.Join(workDir, chk.rel))
		if err != nil {
			t.Fatalf("stat %s: %v", chk.rel, err)
		}
		if info.Mode().Perm() != chk.want {
			t.Fatalf("%s mode=%o, want %o", chk.rel, info.Mode().Perm(), chk.want)
		}
	}
}
