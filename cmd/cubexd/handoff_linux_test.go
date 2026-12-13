package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestHandoffReadiness(t *testing.T) {
	s := &Server{}
	h := DataplaneHealthSnapshot{Healthy: true, CoreAlive: true, ClashAPI: true, TunReady: true, DNSSentinel: true, DNSService: true}
	s.dataplaneSnapshot.Store(&h)
	if s.handoffReady() {
		t.Fatal("accepted optimistic boot state")
	}
	h.SuccessStreak = 3
	if !s.handoffReady() {
		t.Fatal("failed three passing probes")
	}
	h.DNSSentinel = false
	if s.handoffReady() {
		t.Fatal("accepted failed DNS sentinel")
	}
}

func TestHandoffBinaryPolicy(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned deployment staging")
	}
	file := filepath.Join(t.TempDir(), "candidate")
	body := []byte("binary")
	if err := os.WriteFile(file, body, 0755); err != nil {
		t.Fatal(err)
	}
	if verifyCandidate(file) == nil {
		t.Fatal("missing digest accepted")
	}
	if err := os.WriteFile(file+".sha256", []byte(fmt.Sprintf("%x", sha256.Sum256(body))), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyCandidate(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0777); err != nil {
		t.Fatal(err)
	}
	if verifyCandidate(file) == nil {
		t.Fatal("writable candidate accepted")
	}
	if err := os.Chmod(file, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("changed"), 0755); err != nil {
		t.Fatal(err)
	}
	if verifyCandidate(file) == nil {
		t.Fatal("wrong digest accepted")
	}
}
