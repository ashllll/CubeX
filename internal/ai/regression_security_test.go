package ai

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/config"
)

func TestSaveConfigPreservesAPIKeyOnMaskedValuesAndUses0600(t *testing.T) {
	dir := t.TempDir()
	c := NewCopilot(dir)
	if err := c.SaveConfig(map[string]any{"api_key": "sk-secret-token-9876", "provider": "openai"}); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(config.ResolveStorageLayout(dir).DataDir, "ai-config.json")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat ai-config.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("ai-config.json permissions = %o, want 600", perm)
	}
	for _, masked := range []string{"****", "sk-s****9876", "prefix****suffix"} {
		if err := c.SaveConfig(map[string]any{"api_key": masked, "model": "gpt-test"}); err != nil {
			t.Fatal(err)
		}
		if c.config.APIKey != "sk-secret-token-9876" {
			t.Fatalf("masked API key %q overwrote stored key: %q", masked, c.config.APIKey)
		}
	}
	if reloaded := NewCopilot(dir); reloaded.config.APIKey != "sk-secret-token-9876" {
		t.Fatalf("reloaded API key mismatch: %q", reloaded.config.APIKey)
	}
}
