package ai

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

// Copilot stores and persists the AI provider configuration used by the settings UI.
type Copilot struct {
	rootDir    string
	configFile string
	mu         sync.RWMutex
	config     CopilotConfig
}

// CopilotConfig stores the AI provider settings.
type CopilotConfig struct {
	Provider    string  `json:"provider"` // "qwen", "openai", "gemini"
	APIKey      string  `json:"api_key"`
	Model       string  `json:"model"`
	BaseURL     string  `json:"base_url"` // Custom endpoint (OpenAI-compatible)
	MaxTokens   int     `json:"max_tokens"`
	Temperature float64 `json:"temperature"`
}

// NewCopilot creates a new Copilot config store.
func NewCopilot(rootDir string) *Copilot {
	c := &Copilot{
		rootDir:    rootDir,
		configFile: filepath.Join(config.ResolveStorageLayout(rootDir).DataDir, "ai-config.json"),
		config: CopilotConfig{
			Provider:    "qwen",
			Model:       "qwen-plus",
			BaseURL:     "https://dashscope.aliyuncs.com/compatible-mode/v1",
			MaxTokens:   2048,
			Temperature: 0.7,
		},
	}
	c.loadConfig()
	return c
}

// GetConfig returns the current AI configuration (API key masked).
func (c *Copilot) GetConfig() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	maskedKey := ""
	if c.config.APIKey != "" {
		if len(c.config.APIKey) > 8 {
			maskedKey = c.config.APIKey[:4] + "****" + c.config.APIKey[len(c.config.APIKey)-4:]
		} else {
			maskedKey = "****"
		}
	}
	return map[string]any{
		"provider":    c.config.Provider,
		"api_key":     maskedKey,
		"has_api_key": c.config.APIKey != "",
		"model":       c.config.Model,
		"base_url":    c.config.BaseURL,
		"max_tokens":  c.config.MaxTokens,
		"temperature": c.config.Temperature,
	}
}

// SaveConfig updates and persists the AI configuration.
// Masked secret placeholders are ignored so UI round-trips never corrupt stored keys.
// Set "clear_api_key": true to explicitly remove the stored API key.
func (c *Copilot) SaveConfig(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var incoming struct {
		CopilotConfig
		ClearAPIKey bool `json:"clear_api_key"`
	}
	if err := json.Unmarshal(data, &incoming); err != nil {
		return err
	}
	if incoming.Provider != "" {
		c.config.Provider = incoming.Provider
	}
	if incoming.ClearAPIKey {
		c.config.APIKey = ""
	} else if trimmedKey := strings.TrimSpace(incoming.APIKey); trimmedKey != "" &&
		trimmedKey != "****" &&
		!strings.Contains(trimmedKey, "****") &&
		!schema.IsMaskedSecret(trimmedKey) {
		c.config.APIKey = incoming.APIKey
	}
	if incoming.Model != "" {
		c.config.Model = incoming.Model
	}
	if incoming.BaseURL != "" {
		c.config.BaseURL = incoming.BaseURL
	}
	if incoming.MaxTokens > 0 {
		c.config.MaxTokens = incoming.MaxTokens
	}
	if incoming.Temperature > 0 {
		c.config.Temperature = incoming.Temperature
	}
	return c.saveConfigLocked()
}

func (c *Copilot) loadConfig() {
	data, err := os.ReadFile(c.configFile)
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &c.config)
}

func (c *Copilot) saveConfigLocked() error {
	data, err := json.MarshalIndent(c.config, "", "  ")
	if err != nil {
		return err
	}
	if err := schema.WriteFileAtomicSecure(c.configFile, data); err != nil {
		log.Printf("[AI] Failed to save config: %v", err)
		return err
	}
	return nil
}
