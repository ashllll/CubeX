package clashapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/netutil"
)

// ProxyEntry 描述 Clash REST API `/proxies` 返回的单个节点或策略组条目。
type ProxyEntry struct {
	Name    string        `json:"name"`
	Type    string        `json:"type"`
	Now     string        `json:"now"`
	Fixed   string        `json:"fixed,omitempty"`
	All     []string      `json:"all"`
	Alive   *bool         `json:"alive,omitempty"`
	TestURL string        `json:"testUrl"`
	History []DelaySample `json:"history"`
	Extra   map[string]struct {
		History []DelaySample `json:"history"`
	} `json:"extra"`
}

type DelaySample struct {
	Delay int `json:"delay"`
}

// ConnectionEntry 描述 Clash REST API `/connections` 中的单条活跃连接。
type ConnectionEntry struct {
	ID       string    `json:"id"`
	Upload   int64     `json:"upload"`
	Download int64     `json:"download"`
	Start    time.Time `json:"start,omitempty"`
	Chains   []string  `json:"chains"`
	Rule     string    `json:"rule"`
	Metadata struct {
		Network       string `json:"network"`
		SourceIP      string `json:"sourceIP"`
		DestinationIP string `json:"destinationIP"`
		Host          string `json:"host"`
	} `json:"metadata"`
}

// ConnectionsResponse 为 `/connections` 响应体。
type ConnectionsResponse struct {
	Connections []ConnectionEntry `json:"connections"`
}

// ProxiesResponse 为 `/proxies` 响应体。
type ProxiesResponse struct {
	Proxies map[string]ProxyEntry `json:"proxies"`
}

// VersionResponse 为 `/version` 响应体。
type VersionResponse struct {
	Meta    bool   `json:"meta"`
	Premium bool   `json:"premium"`
	Version string `json:"version"`
}

// Client 统一封装 Mihomo / sing-box Clash REST API 访问，强制规范化 BaseURL 并统一超时与鉴权。
type Client struct {
	BaseURL          string
	Secret           string
	SecretProvider   func() string
	EndpointProvider func() (baseURL, secret string)
	HTTPClient       *http.Client
}

// NewClient 创建规范化的 Clash API 客户端（自动补全缺少的 http:// scheme 并截断尾部斜杠）。
func NewClient(baseURL, secret string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = netutil.NewBoundedHTTPClient(3 * time.Second)
	}
	return &Client{
		BaseURL:    config.NormalizeBaseURL(baseURL),
		Secret:     secret,
		HTTPClient: httpClient,
	}
}

// NewOneShotClient 创建禁用 Keep-Alive 复用的独立探针客户端，防止双槽切换/排空探测误复用旧槽长连接。
func NewOneShotClient(baseURL, secret string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return NewClient(baseURL, secret, &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{DisableKeepAlives: true},
	})
}

func (c *Client) resolveEndpoint() (baseURL, secret string) {
	if c == nil {
		return "", ""
	}
	if c.EndpointProvider != nil {
		base, sec := c.EndpointProvider()
		return config.NormalizeBaseURL(base), sec
	}
	base := config.NormalizeBaseURL(c.BaseURL)
	sec := c.Secret
	if c.SecretProvider != nil {
		sec = c.SecretProvider()
	}
	return base, sec
}

// HasEndpoint reports whether the client has either a static BaseURL or a dynamic EndpointProvider.
func (c *Client) HasEndpoint() bool {
	if c == nil {
		return false
	}
	return c.EndpointProvider != nil || strings.TrimSpace(c.BaseURL) != ""
}

func (c *Client) newRequest(ctx context.Context, method, path string, body []byte) (*http.Request, error) {
	baseURL, secret := c.resolveEndpoint()
	if baseURL == "" {
		return nil, fmt.Errorf("clash api base url is empty")
	}
	var bodyReader *bytes.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	var req *http.Request
	var err error
	if bodyReader != nil {
		req, err = http.NewRequestWithContext(ctx, method, baseURL+path, bodyReader)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, baseURL+path, nil)
	}
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	return req, nil
}

// GetConnections 获取当前内核全部活跃连接。
func (c *Client) GetConnections(ctx context.Context) (*ConnectionsResponse, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/connections", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer netutil.DrainAndCloseBody(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d fetching connections", resp.StatusCode)
	}
	const maxConnectionsPayloadBytes = 32 << 20
	lr := &io.LimitedReader{R: resp.Body, N: maxConnectionsPayloadBytes + 1}
	var out ConnectionsResponse
	if err := json.NewDecoder(lr).Decode(&out); err != nil {
		return nil, err
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("connections response exceeded %d bytes", maxConnectionsPayloadBytes)
	}
	return &out, nil
}

// GetVersion 查询当前内核版本标识（GET /version）。
func (c *Client) GetVersion(ctx context.Context) (*VersionResponse, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/version", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer netutil.DrainAndCloseBody(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d fetching version", resp.StatusCode)
	}
	var out VersionResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReloadConfig 请求运行中的 Mihomo 内核进程内热重载指定配置文件（PUT /configs?force=...）。
func (c *Client) ReloadConfig(ctx context.Context, configPath string, force bool) error {
	if strings.TrimSpace(configPath) == "" {
		return fmt.Errorf("reload config path is empty")
	}
	payload, err := json.Marshal(map[string]string{"path": configPath})
	if err != nil {
		return err
	}
	path := "/configs?force=false"
	if force {
		path = "/configs?force=true"
	}
	req, err := c.newRequest(ctx, http.MethodPut, path, payload)
	if err != nil {
		return err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer netutil.DrainAndCloseBody(resp)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("clash api reload config status %d: %s", resp.StatusCode, strings.TrimSpace(string(rawErr)))
	}
	return nil
}

// DeleteConnection 关闭指定 ID 的活跃连接。
func (c *Client) DeleteConnection(ctx context.Context, connID string) error {
	if strings.TrimSpace(connID) == "" {
		return nil
	}
	req, err := c.newRequest(ctx, http.MethodDelete, "/connections/"+url.PathEscape(connID), nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer netutil.DrainAndCloseBody(resp)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %d deleting connection", resp.StatusCode)
	}
	return nil
}

// DeleteAllConnections 冲刷全部活跃连接（DELETE /connections）。
func (c *Client) DeleteAllConnections(ctx context.Context) error {
	req, err := c.newRequest(ctx, http.MethodDelete, "/connections", nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer netutil.DrainAndCloseBody(resp)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %d flushing connections", resp.StatusCode)
	}
	return nil
}

// FlushFakeIPCache 冲刷 Mihomo 内核 Fake-IP 映射缓存（POST /cache/fakeip/flush）。
func (c *Client) FlushFakeIPCache(ctx context.Context) error {
	req, err := c.newRequest(ctx, http.MethodPost, "/cache/fakeip/flush", nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer netutil.DrainAndCloseBody(resp)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %d flushing fakeip cache", resp.StatusCode)
	}
	return nil
}

// GetProxies 拉取全部策略组与节点快照。
func (c *Client) GetProxies(ctx context.Context) (map[string]ProxyEntry, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/proxies", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer netutil.DrainAndCloseBody(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d fetching proxies", resp.StatusCode)
	}
	var parsed ProxiesResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	return parsed.Proxies, nil
}

// SwitchProxy 切换指定策略组的当前出站节点。
func (c *Client) SwitchProxy(ctx context.Context, groupName, targetNode string) error {
	payload, err := json.Marshal(map[string]string{"name": targetNode})
	if err != nil {
		return err
	}
	req, err := c.newRequest(ctx, http.MethodPut, "/proxies/"+url.PathEscape(groupName), payload)
	if err != nil {
		return err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer netutil.DrainAndCloseBody(resp)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("clash api switch group %s returned status %d", groupName, resp.StatusCode)
	}
	return nil
}

// ProbeNodeDelay 通过 Clash API 对单个节点发起延迟测速。
func (c *Client) ProbeNodeDelay(ctx context.Context, nodeName, probeURL string, timeout time.Duration) (int, bool) {
	if !c.HasEndpoint() {
		return 0, false
	}
	u := fmt.Sprintf("/proxies/%s/delay?url=%s&timeout=%d",
		url.PathEscape(nodeName),
		url.QueryEscape(probeURL),
		timeout.Milliseconds(),
	)
	req, err := c.newRequest(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, false
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return 0, false
	}
	defer netutil.DrainAndCloseBody(resp)
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	var data struct {
		Delay int `json:"delay"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil || data.Delay <= 0 {
		return 0, false
	}
	return data.Delay, true
}
