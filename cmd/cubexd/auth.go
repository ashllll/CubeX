package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

const (
	consoleAuthCookieName = "cubex_session"
	sessionTTL            = 7 * 24 * time.Hour
	maxActiveSessions     = 64
	consolePBKDF2Iters    = 100000
	consolePBKDF2KeyLen   = 32
	consolePBKDF2Prefix   = "pbkdf2-sha256$"
	authMaxFailedAttempts = 5
	authLockoutWindow     = 10 * time.Minute
)

type authAttemptRecord struct {
	count   int
	resetAt time.Time
}

type consoleAuthConfig struct {
	Enabled      bool   `json:"enabled"`
	Salt         string `json:"salt"`
	PasswordHash string `json:"password_hash"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

type consoleSessionStore struct {
	Sessions map[string]time.Time `json:"sessions"`
}

// ConsoleAuthManager manages optional Web console access password and session tokens.
type ConsoleAuthManager struct {
	mu              sync.RWMutex
	filePath        string
	sessionFilePath string
	cfg             consoleAuthConfig
	sessions        map[string]time.Time
	loginAttempts   map[string]*authAttemptRecord
}

// NewConsoleAuthManager initializes or loads persisted console lock state.
func NewConsoleAuthManager(workDir string) *ConsoleAuthManager {
	dataDir := config.ResolveStorageLayout(workDir).DataDir
	mgr := &ConsoleAuthManager{
		filePath:        filepath.Join(dataDir, "console-auth.json"),
		sessionFilePath: filepath.Join(dataDir, "console-sessions.json"),
		sessions:        make(map[string]time.Time),
		loginAttempts:   make(map[string]*authAttemptRecord),
	}
	mgr.load()
	mgr.loadSessions()
	return mgr
}

func (m *ConsoleAuthManager) loadSessions() {
	if strings.TrimSpace(m.sessionFilePath) == "" {
		return
	}
	data, err := os.ReadFile(m.sessionFilePath)
	if err != nil {
		return
	}
	var store consoleSessionStore
	if err := json.Unmarshal(data, &store); err != nil || store.Sessions == nil {
		return
	}
	now := time.Now()
	for tok, exp := range store.Sessions {
		if tok != "" && exp.After(now) {
			m.sessions[tok] = exp
		}
	}
}

func (m *ConsoleAuthManager) saveSessionsLocked() error {
	if strings.TrimSpace(m.sessionFilePath) == "" {
		return nil
	}
	now := time.Now()
	active := make(map[string]time.Time, len(m.sessions))
	for tok, exp := range m.sessions {
		if tok != "" && exp.After(now) {
			active[tok] = exp
		}
	}
	m.sessions = active
	data, err := json.MarshalIndent(consoleSessionStore{Sessions: active}, "", "  ")
	if err != nil {
		return err
	}
	return schema.WriteFileAtomicSecure(m.sessionFilePath, data)
}

func (m *ConsoleAuthManager) load() {
	data, err := os.ReadFile(m.filePath)
	if err != nil {
		if !os.IsNotExist(err) {
			m.cfg = consoleAuthConfig{Enabled: true}
		}
		return
	}
	var cfg consoleAuthConfig
	if err := json.Unmarshal(data, &cfg); err == nil {
		m.cfg = cfg
	} else {
		// Fail-closed: corrupt auth file must lock access until repaired instead of silently disabling auth
		m.cfg = consoleAuthConfig{Enabled: true}
	}
}

func (m *ConsoleAuthManager) saveLocked() error {
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	return schema.WriteFileAtomicSecure(m.filePath, data)
}

func hashConsolePassword(salt, password string) string {
	saltBytes, err := hex.DecodeString(salt)
	if err != nil || len(saltBytes) == 0 {
		saltBytes = []byte(salt)
	}
	dk, err := pbkdf2.Key(sha256.New, password, saltBytes, consolePBKDF2Iters, consolePBKDF2KeyLen)
	if err != nil {
		// Fallback should never happen with fixed SHA-256 params.
		sum := sha256.Sum256([]byte(salt + ":" + password))
		return hex.EncodeToString(sum[:])
	}
	return fmt.Sprintf("%s%d$%s", consolePBKDF2Prefix, consolePBKDF2Iters, hex.EncodeToString(dk))
}

func hashLegacySHA256Password(salt, password string) string {
	sum := sha256.Sum256([]byte(salt + ":" + password))
	return hex.EncodeToString(sum[:])
}

func verifyPasswordHash(salt, password, storedHash string) (ok bool, legacy bool) {
	if storedHash == "" {
		return false, false
	}
	if strings.HasPrefix(storedHash, consolePBKDF2Prefix) {
		parts := strings.Split(storedHash, "$")
		if len(parts) != 3 {
			return false, false
		}
		var iters int
		if _, err := fmt.Sscanf(parts[1], "%d", &iters); err != nil || iters < 1000 {
			return false, false
		}
		saltBytes, err := hex.DecodeString(salt)
		if err != nil || len(saltBytes) == 0 {
			saltBytes = []byte(salt)
		}
		dk, err := pbkdf2.Key(sha256.New, password, saltBytes, iters, consolePBKDF2KeyLen)
		if err != nil {
			return false, false
		}
		candidate := hex.EncodeToString(dk)
		return subtle.ConstantTimeCompare([]byte(candidate), []byte(parts[2])) == 1, false
	}
	// Backward-compatible verification for existing single-round SHA-256 hex hashes.
	legacyCandidate := hashLegacySHA256Password(salt, password)
	return subtle.ConstantTimeCompare([]byte(legacyCandidate), []byte(storedHash)) == 1, true
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// IsEnabled returns whether Web console password protection is currently active.
func (m *ConsoleAuthManager) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Enabled
}

// VerifyPassword checks password in constant time (supports PBKDF2-SHA256 and legacy SHA-256).
func (m *ConsoleAuthManager) VerifyPassword(password string) bool {
	password = strings.TrimSpace(password)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.cfg.Enabled {
		return true
	}
	ok, _ := verifyPasswordHash(m.cfg.Salt, password, m.cfg.PasswordHash)
	return ok
}

// VerifyPasswordAndUpgrade verifies the password and transparently upgrades legacy single-round
// SHA-256 hashes to PBKDF2-SHA256 on successful login.
func (m *ConsoleAuthManager) VerifyPasswordAndUpgrade(password string) bool {
	password = strings.TrimSpace(password)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.cfg.Enabled {
		return true
	}
	ok, isLegacy := verifyPasswordHash(m.cfg.Salt, password, m.cfg.PasswordHash)
	if ok && isLegacy {
		if salt, err := randomHex(16); err == nil {
			m.cfg.Salt = salt
			m.cfg.PasswordHash = hashConsolePassword(salt, password)
			m.cfg.UpdatedAt = time.Now().Format(time.RFC3339)
			_ = m.saveLocked()
		}
	}
	return ok
}

func (m *ConsoleAuthManager) checkLoginRateLimit(ip string) (allowed bool, retryAfterSec int) {
	if ip == "" {
		ip = "unknown"
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loginAttempts == nil {
		m.loginAttempts = make(map[string]*authAttemptRecord)
	}
	if len(m.loginAttempts) > 1024 {
		for k, rec := range m.loginAttempts {
			if now.After(rec.resetAt) {
				delete(m.loginAttempts, k)
			}
		}
	}
	rec, ok := m.loginAttempts[ip]
	if !ok || now.After(rec.resetAt) {
		return true, 0
	}
	if rec.count >= authMaxFailedAttempts {
		rem := int(time.Until(rec.resetAt).Seconds())
		if rem < 1 {
			rem = 1
		}
		return false, rem
	}
	return true, 0
}

func (m *ConsoleAuthManager) recordLoginFailure(ip string) {
	if ip == "" {
		ip = "unknown"
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loginAttempts == nil {
		m.loginAttempts = make(map[string]*authAttemptRecord)
	}
	rec, ok := m.loginAttempts[ip]
	if !ok || now.After(rec.resetAt) {
		m.loginAttempts[ip] = &authAttemptRecord{count: 1, resetAt: now.Add(authLockoutWindow)}
		return
	}
	rec.count++
}

func (m *ConsoleAuthManager) clearLoginFailures(ip string) {
	m.mu.Lock()
	delete(m.loginAttempts, ip)
	m.mu.Unlock()
}

// SetPassword enables, updates, or disables console lock.
// If currently enabled, currentPassword must match before modifying or disabling.
func (m *ConsoleAuthManager) SetPassword(currentPassword, newPassword string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg.Enabled && m.cfg.PasswordHash != "" {
		if ok, _ := verifyPasswordHash(m.cfg.Salt, currentPassword, m.cfg.PasswordHash); !ok {
			return fmt.Errorf("当前控制台密码不正确")
		}
	}
	newPassword = strings.TrimSpace(newPassword)
	if newPassword == "" {
		m.cfg = consoleAuthConfig{
			Enabled:   false,
			UpdatedAt: time.Now().Format(time.RFC3339),
		}
		m.sessions = make(map[string]time.Time)
		_ = m.saveSessionsLocked()
		return m.saveLocked()
	}
	if len(newPassword) < 4 {
		return fmt.Errorf("控制台访问密码长度至少为 4 位")
	}
	salt, err := randomHex(16)
	if err != nil {
		return err
	}
	m.cfg = consoleAuthConfig{
		Enabled:      true,
		Salt:         salt,
		PasswordHash: hashConsolePassword(salt, newPassword),
		UpdatedAt:    time.Now().Format(time.RFC3339),
	}
	m.sessions = make(map[string]time.Time)
	_ = m.saveSessionsLocked()
	return m.saveLocked()
}

// CreateSession issues a new cryptographic session token.
func (m *ConsoleAuthManager) CreateSession() (string, error) {
	token, err := randomHex(32)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k, exp := range m.sessions {
		if now.After(exp) {
			delete(m.sessions, k)
		}
	}
	if len(m.sessions) >= maxActiveSessions {
		for k := range m.sessions {
			delete(m.sessions, k)
			if len(m.sessions) < maxActiveSessions {
				break
			}
		}
	}
	m.sessions[token] = now.Add(sessionTTL)
	_ = m.saveSessionsLocked()
	return token, nil
}

func extractSessionToken(r *http.Request) string {
	if c, err := r.Cookie(consoleAuthCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

// ValidateRequest checks if the HTTP request is authorized when lock is enabled.
func (m *ConsoleAuthManager) ValidateRequest(r *http.Request) bool {
	if !m.IsEnabled() {
		return true
	}
	token := extractSessionToken(r)
	if token == "" {
		return false
	}
	m.mu.RLock()
	exp, ok := m.sessions[token]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		m.mu.Lock()
		delete(m.sessions, token)
		_ = m.saveSessionsLocked()
		m.mu.Unlock()
		return false
	}
	return true
}

// RevokeRequest invalidates the session token carried on the request.
func (m *ConsoleAuthManager) RevokeRequest(r *http.Request) {
	token := extractSessionToken(r)
	if token == "" {
		return
	}
	m.mu.Lock()
	delete(m.sessions, token)
	_ = m.saveSessionsLocked()
	m.mu.Unlock()
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func authRemoteIP(r *http.Request) string {
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		return h
	}
	return host
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if isLoopbackRemoteAddr(r.RemoteAddr) {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	}
	return false
}

// isTrustedOrigin checks whether an Origin header belongs to localhost, a private RFC1918 LAN IP,
// .lan/.local, or an explicitly configured allowlist (CUBEX_ALLOWED_ORIGINS). It does NOT blindly
// trust an arbitrary Origin that merely echoes an attacker-controlled Host header.
func isTrustedOrigin(origin, reqHost string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	originNorm := strings.ToLower(u.Scheme + "://" + u.Host)
	if raw := strings.TrimSpace(os.Getenv("CUBEX_ALLOWED_ORIGINS")); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			cand := strings.ToLower(strings.TrimRight(strings.TrimSpace(item), "/"))
			if cand == "" {
				continue
			}
			if cand == originNorm || cand == host {
				return true
			}
		}
	}
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	if strings.HasSuffix(host, ".lan") || strings.HasSuffix(host, ".local") {
		return true
	}
	_ = reqHost
	return false
}

func authMiddleware(authMgr *ConsoleAuthManager, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authMgr == nil || !authMgr.IsEnabled() {
			next.ServeHTTP(w, r)
			return
		}
		path := r.URL.Path
		if !strings.HasPrefix(path, "/api/") ||
			path == "/api/health" ||
			path == "/api/v1/health/dataplane" ||
			path == "/api/v1/auth/status" ||
			path == "/api/v1/auth/login" {
			next.ServeHTTP(w, r)
			return
		}
		if !authMgr.ValidateRequest(r) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":         "控制台访问已锁定，请先登录验证",
				"auth_required": true,
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	if s.authMgr == nil {
		sendJSON(w, map[string]any{"enabled": false, "authenticated": true})
		return
	}
	enabled := s.authMgr.IsEnabled()
	authenticated := !enabled || s.authMgr.ValidateRequest(r)
	sendJSON(w, map[string]any{
		"enabled":       enabled,
		"authenticated": authenticated,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.authMgr == nil || !s.authMgr.IsEnabled() {
		sendJSON(w, map[string]any{"ok": true, "enabled": false})
		return
	}
	clientIP := authRemoteIP(r)
	if allowed, retrySec := s.authMgr.checkLoginRateLimit(clientIP); !allowed {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retrySec))
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("登录尝试过多，请 %d 秒后再试", retrySec),
		})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.authMgr.VerifyPasswordAndUpgrade(req.Password) {
		s.authMgr.recordLoginFailure(clientIP)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "控制台访问密码错误"})
		return
	}
	s.authMgr.clearLoginFailures(clientIP)
	token, err := s.authMgr.CreateSession()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     consoleAuthCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	sendJSON(w, map[string]any{"ok": true, "token": token})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.authMgr != nil {
		s.authMgr.RevokeRequest(r)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     consoleAuthCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	sendJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.authMgr == nil {
		http.Error(w, "auth manager unavailable", http.StatusInternalServerError)
		return
	}
	// Disallow unauthenticated remote LAN password bootstrap when auth is disabled.
	if !s.authMgr.IsEnabled() && !isLoopbackRemoteAddr(r.RemoteAddr) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":    false,
			"error": "首次设置控制台密码仅允许本机回环地址 (127.0.0.1 / ::1) 操作",
		})
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.authMgr.SetPassword(req.CurrentPassword, req.NewPassword); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if s.authMgr.IsEnabled() {
		if token, err := s.authMgr.CreateSession(); err == nil {
			http.SetCookie(w, &http.Cookie{
				Name:     consoleAuthCookieName,
				Value:    token,
				Path:     "/",
				HttpOnly: true,
				Secure:   isHTTPSRequest(r),
				SameSite: http.SameSiteLaxMode,
				MaxAge:   int(sessionTTL.Seconds()),
			})
		}
	}
	sendJSON(w, map[string]any{
		"ok":      true,
		"enabled": s.authMgr.IsEnabled(),
	})
}
