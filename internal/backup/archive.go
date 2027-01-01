package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

const (
	// MaxBackupUploadBytes caps incoming compressed .tar.gz backup uploads at 16 MiB.
	MaxBackupUploadBytes = 16 << 20
	// maxBackupEntryBytes caps each individual JSON file inside the backup archive at 8 MiB.
	maxBackupEntryBytes = 8 << 20
	// maxBackupTotalUncompressedBytes caps total extracted payload size at 24 MiB to defeat gzip bombs.
	maxBackupTotalUncompressedBytes = 24 << 20
	// maxBackupEntries caps the total number of tar entries processed during import.
	maxBackupEntries = 64
)

// allowlistedConfigFiles enumerates core configuration files included in lightweight migration packages.
// Runtime databases (*.db, *.sqlite), logs (*.log), auth credentials, and volatile runtime caches are excluded.
var allowlistedConfigFiles = []string{
	"config.ir.json",
	"user_overrides.json",
	"dns_rewrite.json",
	"domain_filter.json",
	"ui_state.json",
	"qos-config.json",
	"devices.json",
	"gateway_mode.json",
	"host-config.json",
	"ros-config.json",
	"ai-config.json",
	"webhook.json",
}

var allowlistedConfigSet = func() map[string]bool {
	m := make(map[string]bool, len(allowlistedConfigFiles))
	for _, f := range allowlistedConfigFiles {
		m[f] = true
	}
	return m
}()

// ExportConfigTarGz packs desensitized core configuration files from the active data directory into a .tar.gz stream.
func ExportConfigTarGz(rootDir string, w io.Writer) error {
	return ExportConfigTarGzWithOptions(rootDir, w, true)
}

// ExportConfigTarGzWithOptions packs allowlisted core configuration files from the active data directory
// into a .tar.gz stream. When desensitize is false, full migration credentials are preserved so the
// resulting archive can be losslessly restored by ImportConfigTarGz; when desensitize is true, credentials
// are masked for safe diagnostic sharing and blocked from overwriting live state on import.
func ExportConfigTarGzWithOptions(rootDir string, w io.Writer, desensitize bool) error {
	if w == nil {
		return fmt.Errorf("output writer is nil")
	}
	dataDir := config.ResolveStorageLayout(rootDir).DataDir
	gw, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if err != nil {
		return fmt.Errorf("init gzip writer: %w", err)
	}
	tw := tar.NewWriter(gw)
	now := time.Now()
	for _, name := range allowlistedConfigFiles {
		srcPath := filepath.Join(dataDir, name)
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			_ = tw.Close()
			_ = gw.Close()
			return fmt.Errorf("read %s: %w", name, err)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		payload := raw
		if desensitize {
			var dErr error
			payload, dErr = desensitizeConfigFile(name, raw)
			if dErr != nil {
				_ = tw.Close()
				_ = gw.Close()
				return fmt.Errorf("desensitize %s: %w", name, dErr)
			}
		}
		hdr := &tar.Header{
			Name:     name,
			Mode:     0600,
			Size:     int64(len(payload)),
			ModTime:  now,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return fmt.Errorf("write tar header %s: %w", name, err)
		}
		if _, err := tw.Write(payload); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return fmt.Errorf("write tar body %s: %w", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		return fmt.Errorf("close tar writer: %w", err)
	}
	if err := gw.Close(); err != nil {
		return fmt.Errorf("close gzip writer: %w", err)
	}
	return nil
}

var sensitiveMaskKeys = map[string]bool{
	"password":            true,
	"uuid":                true,
	"private_key":         true,
	"private-key":         true,
	"public_key":          true,
	"public-key":          true,
	"short_id":            true,
	"short-id":            true,
	"psk":                 true,
	"token":               true,
	"auth":                true,
	"auth_str":            true,
	"auth-str":            true,
	"obfs_password":       true,
	"obfs-password":       true,
	"obfs":                true,
	"passwd":              true,
	"pre-shared-key":      true,
	"pre_shared_key":      true,
	"preshared-key":       true,
	"preshared_key":       true,
	"authorization":       true,
	"proxy-authorization": true,
	"secret":              true,
	"api_key":             true,
	"apikey":              true,
	"clash_secret":        true,
	"spider_x":            true,
	"spider-x":            true,
}

func desensitizeConfigFile(name string, raw []byte) ([]byte, error) {
	switch name {
	case "config.ir.json":
		var irMap map[string]any
		if err := json.Unmarshal(raw, &irMap); err != nil {
			return nil, fmt.Errorf("config.ir.json invalid JSON: %w", err)
		}
		if netMap, ok := irMap["network"].(map[string]any); ok {
			if sec, exists := netMap["clash_secret"].(string); exists && sec != "" {
				netMap["clash_secret"] = "******"
			}
		}
		if subs, ok := irMap["subscriptions"].([]any); ok {
			for _, item := range subs {
				if sm, ok := item.(map[string]any); ok {
					if u, ok := sm["url"].(string); ok && len(u) > 12 {
						sm["url"] = u[:8] + "****************" + u[len(u)-4:]
					} else if ok && u != "" {
						sm["url"] = "******"
					}
				}
			}
		}
		if proxies, ok := irMap["proxies"].([]any); ok {
			for _, item := range proxies {
				pm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				maskSensitiveRecursive(pm)
			}
		}
		out, err := json.MarshalIndent(irMap, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("config.ir.json marshal failed: %w", err)
		}
		return out, nil
	case "host-config.json", "ros-config.json", "ai-config.json":
		var cfgMap map[string]any
		if err := json.Unmarshal(raw, &cfgMap); err != nil {
			return nil, fmt.Errorf("%s invalid JSON: %w", name, err)
		}
		maskSensitiveRecursive(cfgMap)
		out, err := json.MarshalIndent(cfgMap, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("%s marshal failed: %w", name, err)
		}
		return out, nil
	case "webhook.json":
		var cfgMap map[string]any
		if err := json.Unmarshal(raw, &cfgMap); err != nil {
			return nil, err
		}
		// Completely wipe Webhook secret on desensitized export so sharing never leaks signing keys.
		delete(cfgMap, "secret")
		return json.MarshalIndent(cfgMap, "", "  ")
	}
	return raw, nil
}

func isKnownObfsProtocolType(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "none", "salamander", "tls", "http", "websocket", "quic":
		return true
	default:
		return false
	}
}

func maskSensitiveRecursive(v any) {
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			lowKey := strings.ToLower(strings.TrimSpace(k))
			if sensitiveMaskKeys[lowKey] {
				if s, ok := val.(string); ok && s != "" {
					if lowKey == "obfs" && isKnownObfsProtocolType(s) {
						continue
					}
					node[k] = "******"
					continue
				}
			}
			maskSensitiveRecursive(val)
		}
	case []any:
		for _, item := range node {
			maskSensitiveRecursive(item)
		}
	}
}

func isMaskedSentinelString(s string) bool {
	if s == "******" || s == "********-****-****-****-************" || strings.Contains(s, "****************") {
		return true
	}
	return false
}

// containsMaskedSentinel recursively checks a JSON payload for desensitization mask sentinels
// so a redacted share-export can never overwrite live credentials on import.
func containsMaskedSentinel(payload []byte) (string, bool) {
	var root any
	if err := json.Unmarshal(payload, &root); err != nil {
		return "", false
	}
	return findMaskedSentinel(root, "")
}

func findMaskedSentinel(v any, curPath string) (string, bool) {
	switch node := v.(type) {
	case string:
		if isMaskedSentinelString(node) {
			return curPath, true
		}
	case map[string]any:
		for k, val := range node {
			next := k
			if curPath != "" {
				next = curPath + "." + k
			}
			if p, found := findMaskedSentinel(val, next); found {
				return p, true
			}
		}
	case []any:
		for i, item := range node {
			next := fmt.Sprintf("%s[%d]", curPath, i)
			if p, found := findMaskedSentinel(item, next); found {
				return p, true
			}
		}
	}
	return "", false
}

// validateArchiveEntryName ensures the tar header name is strictly safe against path traversal,
// absolute paths, backslashes, and forbidden runtime/database file types.
func validateArchiveEntryName(rawName string, isDir bool) (string, error) {
	if rawName == "" {
		return "", fmt.Errorf("empty archive entry name")
	}
	if strings.ContainsRune(rawName, '\x00') {
		return "", fmt.Errorf("archive entry %q contains null byte", rawName)
	}
	if strings.ContainsRune(rawName, '\\') {
		return "", fmt.Errorf("archive entry %q contains forbidden backslash", rawName)
	}
	if strings.HasPrefix(rawName, "/") {
		return "", fmt.Errorf("archive entry %q uses forbidden absolute path", rawName)
	}
	if len(rawName) >= 2 && rawName[1] == ':' {
		return "", fmt.Errorf("archive entry %q uses forbidden drive prefix", rawName)
	}
	trimmed := strings.TrimPrefix(rawName, "./")
	if isDir {
		trimmed = strings.TrimSuffix(trimmed, "/")
		if trimmed == "" || trimmed == "." || trimmed == "data" {
			return "", nil
		}
		return "", fmt.Errorf("unexpected directory %q in backup archive", rawName)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("archive entry %q contains path traversal", rawName)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("archive entry %q resolves outside root", rawName)
	}
	cleaned = strings.TrimPrefix(cleaned, "data/")
	if strings.Contains(cleaned, "/") {
		return "", fmt.Errorf("archive entry %q has forbidden nested path", rawName)
	}
	lower := strings.ToLower(cleaned)
	if strings.HasSuffix(lower, ".db") || strings.HasSuffix(lower, ".sqlite") || strings.HasSuffix(lower, ".sqlite3") || strings.HasSuffix(lower, ".log") {
		return "", fmt.Errorf("archive entry %q is a forbidden runtime/database file", rawName)
	}
	if !allowlistedConfigSet[cleaned] {
		return "", fmt.Errorf("archive entry %q is not an allowlisted configuration file", rawName)
	}
	return cleaned, nil
}

// ImportConfigTarGz strictly validates a .tar.gz backup stream in memory (rejecting path traversal,
// symlinks, oversized payloads, and invalid JSON) and atomically writes restored config files to the active data directory.
func ImportConfigTarGz(rootDir string, r io.Reader, maxCompressedBytes int64) ([]string, error) {
	if r == nil {
		return nil, fmt.Errorf("empty backup stream")
	}
	if maxCompressedBytes <= 0 {
		maxCompressedBytes = MaxBackupUploadBytes
	}
	limited := io.LimitReader(r, maxCompressedBytes+1)
	head := make([]byte, 4096)
	n, _ := io.ReadFull(limited, head)
	prefix := head[:n]
	if IsPrivacyDiagnosticBundle(prefix) || (bytes.Contains(bytes.TrimSpace(prefix), []byte(`"`+PrivacyBundleType+`"`))) {
		return nil, fmt.Errorf("该文件为零隐私社区诊断包（restorable=false），仅用于排障反馈，禁止作为配置备份恢复")
	}
	combined := io.MultiReader(bytes.NewReader(prefix), limited)
	gz, err := gzip.NewReader(combined)
	if err != nil {
		return nil, fmt.Errorf("invalid gzip stream: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	staged := make(map[string][]byte)
	var totalBytes int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid tar stream: %w", err)
		}
		entries++
		if entries > maxBackupEntries {
			return nil, fmt.Errorf("backup archive exceeds max entries limit (%d)", maxBackupEntries)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if _, err := validateArchiveEntryName(hdr.Name, true); err != nil {
				return nil, err
			}
			continue
		case tar.TypeReg, tar.TypeRegA:
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		case tar.TypeSymlink, tar.TypeLink:
			return nil, fmt.Errorf("forbidden symlink or hardlink entry %q in backup archive", hdr.Name)
		default:
			return nil, fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
		targetName, err := validateArchiveEntryName(hdr.Name, false)
		if err != nil {
			return nil, err
		}
		if hdr.Size < 0 || hdr.Size > maxBackupEntryBytes {
			return nil, fmt.Errorf("archive entry %q exceeds size limit", hdr.Name)
		}
		payload, err := io.ReadAll(io.LimitReader(tr, maxBackupEntryBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read entry %q: %w", hdr.Name, err)
		}
		if int64(len(payload)) > maxBackupEntryBytes {
			return nil, fmt.Errorf("archive entry %q exceeds uncompressed limit", hdr.Name)
		}
		totalBytes += int64(len(payload))
		if totalBytes > maxBackupTotalUncompressedBytes {
			return nil, fmt.Errorf("backup archive exceeds total uncompressed limit")
		}
		if !json.Valid(payload) {
			return nil, fmt.Errorf("archive entry %q contains invalid JSON", targetName)
		}
		if targetName == "config.ir.json" {
			if _, err := DecodeBackupIR(payload); err != nil {
				return nil, fmt.Errorf("invalid config.ir.json schema: %w", err)
			}
		}
		if fieldPath, masked := containsMaskedSentinel(payload); masked {
			return nil, fmt.Errorf("refusing to import desensitized backup %s: masked credential sentinel detected at %s", targetName, fieldPath)
		}
		staged[targetName] = payload
	}
	if len(staged) == 0 {
		return nil, fmt.Errorf("backup archive contains no restorable configuration files")
	}
	dataDir := config.ResolveStorageLayout(rootDir).DataDir
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	restored := make([]string, 0, len(staged))
	for name := range staged {
		restored = append(restored, name)
	}
	sort.Strings(restored)
	for _, name := range restored {
		dest := filepath.Join(dataDir, name)
		if err := schema.WriteFileAtomicSecure(dest, staged[name]); err != nil {
			return nil, fmt.Errorf("write %s: %w", name, err)
		}
	}
	return restored, nil
}
