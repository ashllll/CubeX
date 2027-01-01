package ros

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// deviceRESTSession is the narrow transport seam consumed by the device runtime.
type deviceRESTSession interface {
	Get(path string, errorLimit int64) ([]byte, error)
	Patch(path string, body any) error
	Put(path string, body any) ([]byte, error)
	Delete(path string) error
	Post(path string, body any) ([]byte, error)
}

type restTransport struct {
	config         func() ROSConfig
	client         *http.Client
	mu             sync.Mutex
	rememberScheme func(host, port, scheme string, persist bool)
}

func newRESTTransport(config func() ROSConfig, client *http.Client) *restTransport {
	return &restTransport{config: config, client: client}
}

func (t *restTransport) getHTTPClient() *http.Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.client == nil {
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			conn, err := d.DialContext(ctx, "udp", "223.5.5.5:53")
			if err != nil {
				conn, err = d.DialContext(ctx, "udp", "119.29.29.29:53")
			}
			if err != nil {
				conn, err = d.DialContext(ctx, "udp", "114.114.114.114:53")
			}
			return conn, err
		}}}
		t.client = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, MaxIdleConns: 10, MaxIdleConnsPerHost: 5, IdleConnTimeout: 30 * time.Second}, Timeout: 15 * time.Second}
	}
	return t.client
}

func (t *restTransport) request(method, apiPath string, body any, readSuccess bool, errorLimit int64) ([]byte, error) {
	return t.requestWithContext(context.Background(), method, apiPath, body, readSuccess, errorLimit, 0)
}

func (t *restTransport) requestWithTimeout(method, apiPath string, body any, readSuccess bool, errorLimit int64, timeoutOverride time.Duration) ([]byte, error) {
	return t.requestWithContext(context.Background(), method, apiPath, body, readSuccess, errorLimit, timeoutOverride)
}

func (t *restTransport) requestWithContext(
	baseCtx context.Context,
	method, apiPath string,
	body any,
	readSuccess bool,
	errorLimit int64,
	timeoutOverride time.Duration,
) ([]byte, error) {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if err := baseCtx.Err(); err != nil {
		return nil, err
	}
	cfg := t.config()
	schemes := ResolveROSSchemeCandidates(cfg.Port, cfg.Scheme)
	var payload []byte
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		payload = data
	}
	client := t.getHTTPClient()
	var lastErr error
	for i, sch := range schemes {
		if err := baseCtx.Err(); err != nil {
			return nil, err
		}
		url, err := BuildROSURLWithScheme(cfg.Host, cfg.Port, sch, apiPath)
		if err != nil {
			return nil, err
		}
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(baseCtx, method, url, reader)
		if err != nil {
			return nil, err
		}
		if method != http.MethodGet && method != http.MethodDelete {
			req.Header.Set("Content-Type", "application/json")
		}
		req.SetBasicAuth(cfg.User, cfg.Password)
		doTimeout := timeoutOverride
		if len(schemes) > 1 && i == 0 && NormalizeROSScheme(cfg.Scheme) == "" {
			if doTimeout == 0 || doTimeout > 3*time.Second {
				doTimeout = 3 * time.Second
			}
		}
		var cancel context.CancelFunc
		if doTimeout > 0 {
			var ctx context.Context
			ctx, cancel = context.WithTimeout(req.Context(), doTimeout)
			req = req.WithContext(ctx)
		}
		resp, err := client.Do(req)
		if err != nil {
			if cancel != nil {
				cancel()
			}
			lastErr = err
			if i+1 < len(schemes) && IsROSProtocolMismatchErr(err) {
				continue
			}
			return nil, err
		}
		const maxROSSuccessBodyBytes = 16 << 20
		var respBody []byte
		var readErr error
		if resp.StatusCode >= 400 {
			if errorLimit > 0 {
				respBody, readErr = io.ReadAll(io.LimitReader(resp.Body, errorLimit))
			} else {
				respBody, readErr = io.ReadAll(io.LimitReader(resp.Body, maxROSSuccessBodyBytes))
			}
		} else if readSuccess {
			respBody, readErr = io.ReadAll(io.LimitReader(resp.Body, maxROSSuccessBodyBytes))
		}
		_ = resp.Body.Close()
		if cancel != nil {
			cancel()
		}
		if readErr != nil && resp.StatusCode < 400 && readSuccess {
			return nil, fmt.Errorf("read RouterOS response body failed: %w", readErr)
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			t.remember(cfg, sch, false)
			return nil, formatROSHTTPError(resp.StatusCode, string(respBody))
		}
		if resp.StatusCode >= 400 {
			if i+1 < len(schemes) && IsROSHTTPMismatchResponse(resp.StatusCode, respBody) {
				lastErr = formatROSHTTPError(resp.StatusCode, string(respBody))
				continue
			}
			t.remember(cfg, sch, false)
			return nil, formatROSHTTPError(resp.StatusCode, string(respBody))
		}
		t.remember(cfg, sch, true)
		if !readSuccess {
			return nil, nil
		}
		return respBody, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, io.EOF
}

func (t *restTransport) remember(cfg ROSConfig, scheme string, persist bool) {
	if t.rememberScheme != nil {
		t.rememberScheme(cfg.Host, cfg.Port, scheme, persist)
	}
}

func (t *restTransport) GetWithTimeout(path string, errorLimit int64, timeout time.Duration) ([]byte, error) {
	return t.requestWithTimeout(http.MethodGet, path, nil, true, errorLimit, timeout)
}

func (t *restTransport) PostWithTimeout(path string, body any, timeout time.Duration) ([]byte, error) {
	return t.requestWithTimeout(http.MethodPost, path, body, true, 0, timeout)
}

func (t *restTransport) Get(path string, errorLimit int64) ([]byte, error) {
	return t.request(http.MethodGet, path, nil, true, errorLimit)
}
func (t *restTransport) GetContext(ctx context.Context, path string, errorLimit int64) ([]byte, error) {
	return t.requestWithContext(ctx, http.MethodGet, path, nil, true, errorLimit, 0)
}
func (t *restTransport) Patch(path string, body any) error {
	if body == nil {
		body = json.RawMessage("null")
	}
	_, err := t.request(http.MethodPatch, path, body, false, 1024)
	return err
}
func (t *restTransport) Put(path string, body any) ([]byte, error) {
	return t.request(http.MethodPut, path, body, true, 0)
}
func (t *restTransport) Delete(path string) error {
	_, err := t.request(http.MethodDelete, path, nil, false, 1024)
	return err
}
func (t *restTransport) DeleteContext(ctx context.Context, path string) error {
	_, err := t.requestWithContext(ctx, http.MethodDelete, path, nil, false, 1024, 0)
	return err
}
func (t *restTransport) Post(path string, body any) ([]byte, error) {
	return t.request(http.MethodPost, path, body, true, 0)
}
