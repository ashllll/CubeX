package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
)

const (
	defaultSmallJSONBodyBytes = 64 << 10 // 64 KiB for auth/flag/action payloads
	defaultJSONBodyBytes      = 2 << 20  // 2 MiB for rules/config/batch payloads
)

// decodeJSONBody enforces http.MaxBytesReader before decoding JSON so low-RAM hosts
// cannot be OOM-killed by oversized request bodies. Returns true on success.
// When allowEmpty is true, an empty body (io.EOF) succeeds leaving dst untouched.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any, allowEmpty bool) error {
	if r == nil || r.Body == nil {
		if allowEmpty {
			return nil
		}
		return io.EOF
	}
	if maxBytes <= 0 {
		maxBytes = defaultJSONBodyBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	err := json.NewDecoder(r.Body).Decode(dst)
	if allowEmpty && errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func isMaxBytesErr(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func writeDecodeJSONError(w http.ResponseWriter, err error) {
	if isMaxBytesErr(err) {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	sendJSONError(w, http.StatusBadRequest, "invalid request payload: "+err.Error())
}

var (
	diagURLRegex    = regexp.MustCompile(`https?://[^\s"'<>)]+`)
	diagBearerRegex = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	diagSecretRegex = regexp.MustCompile(`(?i)((?:token|password|passwd|secret|api[_-]?key|auth)\s*[:=]\s*["']?)[^\s"',;]{4,}`)
	diagIPv4Regex   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

func scrubDiagnosticLogText(msg string) string {
	if msg == "" {
		return msg
	}
	out := diagURLRegex.ReplaceAllString(msg, "***URL_REDACTED***")
	out = diagBearerRegex.ReplaceAllString(out, "${1}***REDACTED***")
	out = diagSecretRegex.ReplaceAllString(out, "${1}***REDACTED***")
	out = diagIPv4Regex.ReplaceAllStringFunc(out, func(ip string) string {
		if ip == "127.0.0.1" || ip == "0.0.0.0" || ip == "127.0.20.26" || ip == "223.5.5.5" || ip == "119.29.29.29" {
			return ip
		}
		return "***.***.***.***"
	})
	return out
}
