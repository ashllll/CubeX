package backup

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

// BackupData represents a full snapshot of CubeX system configuration.
type BackupData struct {
	Version    string          `json:"version"`
	Timestamp  int64           `json:"timestamp"`
	CreatedAt  string          `json:"created_at"`
	State      json.RawMessage `json:"state,omitempty"`
	IR         json.RawMessage `json:"ir,omitempty"`
	HostConfig json.RawMessage `json:"host_config,omitempty"`
	ROSConfig  json.RawMessage `json:"ros_config,omitempty"`
	Devices    json.RawMessage `json:"devices,omitempty"`
}

// Manager handles exporting and importing full system configuration.
type Manager struct {
	rootDir string
}

// NewManager creates a new backup Manager instance.
func NewManager(rootDir string) *Manager {
	return &Manager{rootDir: rootDir}
}

// ExportBackup packs all configuration states into a single BackupData struct.
func (m *Manager) ExportBackup(version string) (*BackupData, error) {
	dataDir := config.ResolveStorageLayout(m.rootDir).DataDir
	b := &BackupData{
		Version:   version,
		Timestamp: time.Now().Unix(),
		CreatedAt: time.Now().Format("2006-01-02 15:04:05"),
	}
	// 1. Export IR & State
	for _, fn := range []string{"config.ir.json", "cubex-state.json", "state.json"} {
		stateFile := filepath.Join(dataDir, fn)
		if d, err := os.ReadFile(stateFile); err == nil && len(d) > 0 {
			b.IR = json.RawMessage(d)
			b.State = json.RawMessage(d)
			break
		}
	}
	// 2. Export Host Config
	hostFile := filepath.Join(dataDir, "host-config.json")
	if d, err := os.ReadFile(hostFile); err == nil {
		b.HostConfig = json.RawMessage(d)
	}
	// 3. Export ROS Config
	rosFile := filepath.Join(dataDir, "ros-config.json")
	if d, err := os.ReadFile(rosFile); err == nil {
		b.ROSConfig = json.RawMessage(d)
	}
	// 5. Export Devices
	devFile := filepath.Join(dataDir, "devices.json")
	if d, err := os.ReadFile(devFile); err == nil {
		b.Devices = json.RawMessage(d)
	}
	return b, nil
}

// ExportDesensitizedBackup exports the configuration with credentials, tokens, and private keys masked.
func (m *Manager) ExportDesensitizedBackup(version string) (*BackupData, error) {
	b, err := m.ExportBackup(version)
	if err != nil {
		return nil, err
	}
	if len(b.IR) > 0 {
		masked, mErr := desensitizeConfigFile("config.ir.json", b.IR)
		if mErr != nil {
			return nil, mErr
		}
		b.IR = json.RawMessage(masked)
		b.State = json.RawMessage(masked)
	}
	if len(b.ROSConfig) > 0 {
		masked, mErr := desensitizeConfigFile("ros-config.json", b.ROSConfig)
		if mErr != nil {
			return nil, mErr
		}
		b.ROSConfig = json.RawMessage(masked)
	}
	if len(b.HostConfig) > 0 {
		masked, mErr := desensitizeConfigFile("host-config.json", b.HostConfig)
		if mErr != nil {
			return nil, mErr
		}
		b.HostConfig = json.RawMessage(masked)
	}
	return b, nil
}

// DecodeBackupIR rejects empty or unrelated JSON before any live files are replaced.
func DecodeBackupIR(payload []byte) (*schema.ConfigIR, error) {
	var ir schema.ConfigIR
	if err := json.Unmarshal(payload, &ir); err != nil {
		return nil, err
	}
	if reflect.ValueOf(ir).IsZero() {
		return nil, fmt.Errorf("empty backup configuration")
	}
	return &ir, nil
}

// ImportBackup parses and restores configuration states from a BackupData struct.
func (m *Manager) ImportBackup(b *BackupData) error {
	if b == nil || (len(b.IR) == 0 && len(b.State) == 0) {
		return fmt.Errorf("无效的备份文件：缺失核心配置状态")
	}
	dataDir := config.ResolveStorageLayout(m.rootDir).DataDir
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return fmt.Errorf("无法创建数据目录: %w", err)
	}
	// 1. Validate core payload schema and refuse desensitized masked sentinels before any disk writes.
	corePayload := b.IR
	if len(corePayload) == 0 {
		corePayload = b.State
	}
	if _, err := DecodeBackupIR(corePayload); err != nil {
		return fmt.Errorf("无效的备份配置结构: %w", err)
	}
	for label, raw := range map[string]json.RawMessage{
		"config.ir.json":   corePayload,
		"host-config.json": b.HostConfig,
		"ros-config.json":  b.ROSConfig,
		"devices.json":     b.Devices,
	} {
		if len(raw) == 0 {
			continue
		}
		if fieldPath, masked := containsMaskedSentinel(raw); masked {
			return fmt.Errorf("拒绝导入脱敏备份 %s: 检测到掩码占位符 (%s)", label, fieldPath)
		}
	}
	if len(corePayload) > 0 {
		for _, fn := range []string{"config.ir.json", "cubex-state.json", "state.json"} {
			stateFile := filepath.Join(dataDir, fn)
			if err := schema.WriteFileAtomicSecure(stateFile, corePayload); err != nil {
				return fmt.Errorf("恢复 %s 失败: %w", fn, err)
			}
		}
	}
	// 2. Restore host-config.json if present
	if len(b.HostConfig) > 0 {
		hostFile := filepath.Join(dataDir, "host-config.json")
		if err := schema.WriteFileAtomicSecure(hostFile, b.HostConfig); err != nil {
			return fmt.Errorf("恢复 host-config.json 失败: %w", err)
		}
	}
	// 3. Restore ros-config.json if present
	if len(b.ROSConfig) > 0 {
		rosFile := filepath.Join(dataDir, "ros-config.json")
		if err := schema.WriteFileAtomicSecure(rosFile, b.ROSConfig); err != nil {
			return fmt.Errorf("恢复 ros-config.json 失败: %w", err)
		}
	}
	// 5. Restore devices.json if present
	if len(b.Devices) > 0 {
		devFile := filepath.Join(dataDir, "devices.json")
		if err := schema.WriteFileAtomicSecure(devFile, b.Devices); err != nil {
			return fmt.Errorf("恢复 devices.json 失败: %w", err)
		}
	}
	return nil
}
