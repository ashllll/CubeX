package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/config"
)

func TestRejectInvalidCoreHandoff(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CUBEX_STORAGE_MODE", "single_store")
	t.Setenv("CUBEX_STORE_DIR", filepath.Join(dir, "store"))
	layout, err := config.EnsureStoreLayout(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(layout.DataDir, "config.ir.json")
	for _, data := range []string{"{", "{}", `{"meta":{"active_engine":"mihomo"}}`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := InheritMihomo(dir, os.Getpid()); err == nil {
			t.Fatal("unexpected process accepted")
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, []byte(data)) {
			t.Fatalf("refused handoff changed configuration: %v", err)
		}
	}
}
