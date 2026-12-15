package ros

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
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
	config func() ROSConfig
	client *http.Client
	mu     sync.Mutex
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
	cfg := t.config()
	url, err := buildROSURLFrom(cfg.Host, cfg.Port, apiPath)
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return nil, err
	}
	if method != http.MethodGet && method != http.MethodDelete {
		req.Header.Set("Content-Type", "application/json")
	}
	req.SetBasicAuth(cfg.User, cfg.Password)
	resp, err := t.getHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		var detail []byte
		if errorLimit > 0 {
			detail, _ = io.ReadAll(io.LimitReader(resp.Body, errorLimit))
		} else {
			detail, _ = io.ReadAll(resp.Body)
		}
		return nil, formatROSHTTPError(resp.StatusCode, string(detail))
	}
	if !readSuccess {
		return nil, nil
	}
	return io.ReadAll(resp.Body)
}

func (t *restTransport) Get(path string, errorLimit int64) ([]byte, error) {
	return t.request(http.MethodGet, path, nil, true, errorLimit)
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
func (t *restTransport) Post(path string, body any) ([]byte, error) {
	return t.request(http.MethodPost, path, body, true, 0)
}
