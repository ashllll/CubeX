package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

// StateSnapshot represents a complete, cryptographically verified backup archive for CubeX.
type StateSnapshot struct {
	Version        string          `json:"version"`
	Timestamp      int64           `json:"timestamp"`
	CreatedAt      string          `json:"created_at"`
	HostPlatform   string          `json:"host_platform"`
	ChecksumSHA256 string          `json:"checksum_sha256"`
	IRData         json.RawMessage `json:"ir_data"`
	HostConfig     json.RawMessage `json:"host_config,omitempty"`
	ROSConfig      json.RawMessage `json:"ros_config,omitempty"`
	DevicePolicies json.RawMessage `json:"device_policies,omitempty"`
	Metadata       SnapshotMeta    `json:"metadata"`
}

// SnapshotMeta summarizes key contents for rapid inspection without full deserialization.
type SnapshotMeta struct {
	TotalSubscriptions int    `json:"total_subscriptions"`
	TotalProxies       int    `json:"total_proxies"`
	TotalDevices       int    `json:"total_devices"`
	ActiveEngine       string `json:"active_engine"`
	ProxyMode          string `json:"proxy_mode"`
}

// SnapshotRestoreResult details the outcome of an instant state restore.
type SnapshotRestoreResult struct {
	Success            bool   `json:"success"`
	Version            string `json:"version"`
	RestoredAt         string `json:"restored_at"`
	ElapsedMs          int64  `json:"elapsed_ms"`
	TotalSubscriptions int    `json:"total_subscriptions"`
	TotalProxies       int    `json:"total_proxies"`
	TotalDevices       int    `json:"total_devices"`
	ChecksumVerified   bool   `json:"checksum_verified"`
	Message            string `json:"message"`
}

// StateSnapshotManager coordinates instant state archiving and zero-downtime atomic restoration.
type StateSnapshotManager struct {
	mu      sync.RWMutex
	dataDir string
}

// NewStateSnapshotManager initializes a state snapshot manager.
func NewStateSnapshotManager(dataDir string) *StateSnapshotManager {
	return &StateSnapshotManager{
		dataDir: dataDir,
	}
}

// GenerateChecksum computes standard SHA-256 for snapshot byte content excluding the checksum field.
func (sm *StateSnapshotManager) GenerateChecksum(data []byte) string {
	h := sha256.New()
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// CreateSnapshot captures the full state and returns a sealed, tamper-evident StateSnapshot.
func (sm *StateSnapshotManager) CreateSnapshot(version, platform string) (*StateSnapshot, []byte, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	snap := &StateSnapshot{
		Version:      version,
		Timestamp:    time.Now().Unix(),
		CreatedAt:    time.Now().Format("2006-01-02 15:04:05"),
		HostPlatform: platform,
	}
	// 1. Read IR
	irPath := filepath.Join(sm.dataDir, "config.ir.json")
	if d, err := os.ReadFile(irPath); err == nil && len(d) > 0 {
		snap.IRData = json.RawMessage(d)
		var irMap map[string]any
		if json.Unmarshal(d, &irMap) == nil {
			if meta, ok := irMap["meta"].(map[string]any); ok {
				if eng, ok := meta["active_engine"].(string); ok {
					snap.Metadata.ActiveEngine = eng
				}
				if mode, ok := meta["proxy_mode"].(string); ok {
					snap.Metadata.ProxyMode = mode
				}
			}
			if subs, ok := irMap["subscriptions"].([]any); ok {
				snap.Metadata.TotalSubscriptions = len(subs)
			}
			if proxies, ok := irMap["proxies"].([]any); ok {
				snap.Metadata.TotalProxies = len(proxies)
			}
		}
	}
	if len(snap.IRData) == 0 {
		return nil, nil, fmt.Errorf("gateway IR configuration is missing or empty: %s", irPath)
	}
	// 2. Read Host Config
	hostPath := filepath.Join(sm.dataDir, "host-config.json")
	if d, err := os.ReadFile(hostPath); err == nil && len(d) > 0 {
		snap.HostConfig = json.RawMessage(d)
	}
	// 3. Read ROS Config
	rosPath := filepath.Join(sm.dataDir, "ros-config.json")
	if d, err := os.ReadFile(rosPath); err == nil && len(d) > 0 {
		snap.ROSConfig = json.RawMessage(d)
	}
	// 4. Read Device Policies
	devPath := filepath.Join(sm.dataDir, "devices.json")
	if d, err := os.ReadFile(devPath); err == nil && len(d) > 0 {
		snap.DevicePolicies = json.RawMessage(d)
		var devList []any
		if json.Unmarshal(d, &devList) == nil {
			snap.Metadata.TotalDevices = len(devList)
		}
	}
	// Compute checksum on payload
	rawBytes, err := json.Marshal(snap)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal snapshot: %w", err)
	}
	snap.ChecksumSHA256 = sm.GenerateChecksum(rawBytes)
	// Re-marshal with final checksum included
	finalBytes, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to format final snapshot: %w", err)
	}
	return snap, finalBytes, nil
}

// RestoreSnapshot atomically validates and applies a StateSnapshot to disk.
func (sm *StateSnapshotManager) RestoreSnapshot(rawBytes []byte, reloadFn func() error) (*SnapshotRestoreResult, error) {
	start := time.Now()
	sm.mu.Lock()
	defer sm.mu.Unlock()
	var snap StateSnapshot
	if err := json.Unmarshal(rawBytes, &snap); err != nil {
		return nil, fmt.Errorf("invalid snapshot format: %w", err)
	}
	if len(snap.IRData) == 0 {
		return nil, fmt.Errorf("snapshot does not contain valid gateway IR configuration")
	}
	// Verify SHA-256 checksum with ChecksumSHA256 zeroed before hashing (fail closed on missing/mismatch).
	expectedChecksum := strings.TrimSpace(snap.ChecksumSHA256)
	if expectedChecksum == "" {
		return nil, fmt.Errorf("snapshot checksum is missing")
	}
	verifySnap := snap
	verifySnap.ChecksumSHA256 = ""
	verifyBytes, err := json.Marshal(&verifySnap)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize snapshot for checksum verification: %w", err)
	}
	actualChecksum := sm.GenerateChecksum(verifyBytes)
	if !strings.EqualFold(actualChecksum, expectedChecksum) {
		return nil, fmt.Errorf("snapshot checksum mismatch: got %s, want %s", actualChecksum, expectedChecksum)
	}
	// Validate IR schema strictly (reject empty or unrelated JSON).
	if _, err := DecodeBackupIR(snap.IRData); err != nil {
		return nil, fmt.Errorf("corrupt or invalid IR payload in snapshot: %w", err)
	}
	isNullSidecar := func(raw json.RawMessage) bool {
		return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
	}
	if fieldPath, masked := containsMaskedSentinel(snap.IRData); masked {
		return nil, fmt.Errorf("snapshot IR contains masked credential sentinel at %s", fieldPath)
	}
	for label, raw := range map[string]json.RawMessage{
		"host_config":     snap.HostConfig,
		"ros_config":      snap.ROSConfig,
		"device_policies": snap.DevicePolicies,
	} {
		if len(raw) == 0 || isNullSidecar(raw) {
			continue
		}
		if fieldPath, masked := containsMaskedSentinel(raw); masked {
			return nil, fmt.Errorf("snapshot sidecar %s contains masked credential sentinel at %s", label, fieldPath)
		}
	}
	if err := os.MkdirAll(sm.dataDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to prepare data directory: %w", err)
	}
	type restoreEntry struct {
		path    string
		payload []byte
	}
	entries := []restoreEntry{
		{path: filepath.Join(sm.dataDir, "config.ir.json"), payload: snap.IRData},
	}
	if len(snap.HostConfig) > 0 && !isNullSidecar(snap.HostConfig) {
		entries = append(entries, restoreEntry{path: filepath.Join(sm.dataDir, "host-config.json"), payload: snap.HostConfig})
	}
	if len(snap.ROSConfig) > 0 && !isNullSidecar(snap.ROSConfig) {
		entries = append(entries, restoreEntry{path: filepath.Join(sm.dataDir, "ros-config.json"), payload: snap.ROSConfig})
	}
	if len(snap.DevicePolicies) > 0 && !isNullSidecar(snap.DevicePolicies) {
		entries = append(entries, restoreEntry{path: filepath.Join(sm.dataDir, "devices.json"), payload: snap.DevicePolicies})
	}
	// Capture prior file state for all-or-nothing rollback (including reloadFn failures).
	type priorFile struct {
		path    string
		data    []byte
		existed bool
	}
	priors := make([]priorFile, 0, len(entries))
	rollbackAll := func() {
		for i := len(priors) - 1; i >= 0; i-- {
			p := priors[i]
			if p.existed {
				_ = schema.WriteFileAtomicSecure(p.path, p.data)
			} else {
				_ = os.Remove(p.path)
			}
		}
	}
	for _, entry := range entries {
		prev, readErr := os.ReadFile(entry.path)
		if readErr == nil {
			priors = append(priors, priorFile{path: entry.path, data: prev, existed: true})
		} else if os.IsNotExist(readErr) {
			priors = append(priors, priorFile{path: entry.path, existed: false})
		} else {
			rollbackAll()
			return nil, fmt.Errorf("failed to back up existing %s: %w", filepath.Base(entry.path), readErr)
		}
		if err := schema.WriteFileAtomicSecure(entry.path, entry.payload); err != nil {
			rollbackAll()
			return nil, fmt.Errorf("failed to restore %s: %w", filepath.Base(entry.path), err)
		}
	}
	// Trigger live daemon re-indexing; roll back all files and re-invoke reloadFn if reload fails.
	if reloadFn != nil {
		if err := reloadFn(); err != nil {
			rollbackAll()
			if rbErr := reloadFn(); rbErr != nil {
				log.Printf("[Backup] WARNING: post-rollback reloadFn failed after snapshot restore error: %v", rbErr)
			}
			return nil, fmt.Errorf("snapshot restore rolled back because daemon re-indexing failed: %w", err)
		}
	}
	// Remove any legacy .restore.bak leftover if present.
	_ = os.Remove(filepath.Join(sm.dataDir, "config.ir.json.restore.bak"))
	return &SnapshotRestoreResult{
		Success:            true,
		Version:            snap.Version,
		RestoredAt:         time.Now().Format("2006-01-02 15:04:05"),
		ElapsedMs:          time.Since(start).Milliseconds(),
		TotalSubscriptions: snap.Metadata.TotalSubscriptions,
		TotalProxies:       snap.Metadata.TotalProxies,
		TotalDevices:       snap.Metadata.TotalDevices,
		ChecksumVerified:   true,
		Message:            fmt.Sprintf("整机灾备配置已秒级无损还原 (含 %d 条订阅与 %d 个终端策略)", snap.Metadata.TotalSubscriptions, snap.Metadata.TotalDevices),
	}, nil
}
