package netenv

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

// extraDirs 显式目录优先于标准 sbin/bin 兜底目录，且不受 PATH 影响。
func TestPropertyFindHostBinaryPrefersExtraDirs(t *testing.T) {
	rng := rand.New(rand.NewSource(20261218))
	t.Setenv("PATH", t.TempDir())
	for iter := 0; iter < 10; iter++ {
		dir := t.TempDir()
		name := fmt.Sprintf("cubex-fake-bin-%d-%d", iter, rng.Intn(1_000_000))
		want := filepath.Join(dir, name)
		if err := os.WriteFile(want, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		got, ok := FindHostBinary(name, dir)
		if !ok || got != want {
			t.Fatalf("iter=%d expected %q, got ok=%v path=%q", iter, want, ok, got)
		}
	}
}
