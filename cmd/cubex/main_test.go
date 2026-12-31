package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeSwitchEngine(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"mihomo", "mihomo", true},
		{"CLASH-META", "mihomo", true},
		{"sing", "singbox", true},
		{"sing-box", "singbox", true},
		{"sb", "singbox", true},
		{"typo-engine", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, err := normalizeSwitchEngine(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("normalizeSwitchEngine(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("normalizeSwitchEngine(%q) expected error, got %q", tc.in, got)
		}
	}
}

func TestValidateCLIPassword(t *testing.T) {
	if _, err := validateCLIPassword("  a "); err == nil {
		t.Fatal("expected whitespace-padded short password to fail")
	}
	if _, err := validateCLIPassword("    "); err == nil {
		t.Fatal("expected blank password to fail")
	}
	got, err := validateCLIPassword("  secret123  ")
	if err != nil || got != "secret123" {
		t.Fatalf("validateCLIPassword got (%q, %v), want (\"secret123\", nil)", got, err)
	}
}

func TestDoJSONRequestUsesSlowClientAndBearerToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	t.Setenv("CUBEX_API", srv.URL)
	t.Setenv("CUBEX_TOKEN", "unit-test-token")
	body, code, err := doJSONGetSlow("/health/full-audit")
	if err != nil || code != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("unexpected response: code=%d err=%v body=%q", code, err, string(body))
	}
	if gotAuth != "Bearer unit-test-token" {
		t.Fatalf("Authorization = %q, want Bearer unit-test-token", gotAuth)
	}
}
