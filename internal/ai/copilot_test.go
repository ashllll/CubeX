package ai

import (
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCopilotConfigRoundTripAndMask(t *testing.T) {
	dir := t.TempDir()
	c := NewCopilot(dir)
	cfg := c.GetConfig()
	if cfg["provider"] != "qwen" || cfg["has_api_key"] != false {
		t.Fatalf("unexpected default config: %+v", cfg)
	}
	if err := c.SaveConfig(map[string]any{
		"provider": "openai", "api_key": "sk-secret-token-1234", "model": "gpt-test",
		"base_url": "https://example.invalid/v1", "max_tokens": 1024, "temperature": 0.2,
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	reloaded := NewCopilot(dir).GetConfig()
	if reloaded["provider"] != "openai" || reloaded["model"] != "gpt-test" || reloaded["has_api_key"] != true {
		t.Fatalf("reloaded config mismatch: %+v", reloaded)
	}
	key, _ := reloaded["api_key"].(string)
	if strings.Contains(key, "secret-token") || key != "sk-s****1234" {
		t.Fatalf("api key was not masked safely: %q", key)
	}
	if _, err := os.Stat(filepath.Join(dir, "store", "data", "ai-config.json")); err != nil {
		// Storage layout may resolve to a legacy path on non-store deployments.
		if _, err2 := os.Stat(filepath.Join(dir, "data", "ai-config.json")); err2 != nil {
			t.Fatalf("config file missing: %v / %v", err, err2)
		}
	}
}

func TestPropertyCopilotPartialSavePreservesAndMasks(t *testing.T) {
	rng := rand.New(rand.NewSource(20261215))
	for i := 0; i < 80; i++ {
		dir := t.TempDir()
		c := NewCopilot(dir)
		key := strings.Repeat("k", 4+rng.Intn(12)) + "tail"
		if err := c.SaveConfig(map[string]any{"api_key": key, "provider": "openai"}); err != nil {
			t.Fatal(err)
		}
		// Empty fields must not erase existing values.
		if err := c.SaveConfig(map[string]any{"model": "m-" + strings.Repeat("x", 1+rng.Intn(6))}); err != nil {
			t.Fatal(err)
		}
		got := NewCopilot(dir).GetConfig()
		if got["provider"] != "openai" || got["has_api_key"] != true {
			t.Fatalf("partial save lost existing fields: %+v", got)
		}
		masked, _ := got["api_key"].(string)
		if masked == key || !strings.Contains(masked, "****") {
			t.Fatalf("masking failed: %q from %q", masked, key)
		}
		if len(key) <= 8 && masked != "****" {
			t.Fatalf("short key should be fully masked: %q", masked)
		}
		raw, err := json.Marshal(got)
		if err != nil || strings.Contains(string(raw), `"api_key":"`+key+`"`) {
			t.Fatalf("serialized config leaked key: %s %v", raw, err)
		}
	}
}
