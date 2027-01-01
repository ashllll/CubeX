package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"gopkg.in/yaml.v3"
)

// ParseSubscription automatically identifies and extracts ProxyNodes from Clash YAML, sing-box JSON, or base64 links.
func ParseSubscription(raw []byte) ([]schema.ProxyNode, error) {
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty subscription data")
	}
	// 1. Try Clash YAML (look for 'proxies:')
	if strings.Contains(trimmed, "proxies:") {
		var clashCfg struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal(raw, &clashCfg); err == nil && len(clashCfg.Proxies) > 0 {
			nodes := make([]schema.ProxyNode, 0, len(clashCfg.Proxies))
			for _, p := range clashCfg.Proxies {
				node := parseClashNode(p)
				if node.Name != "" && node.Server != "" && !schema.IsInformationalOrInvalidNode(node.Name) {
					nodes = append(nodes, node)
				}
			}
			if clean := sanitizeSubscriptionNodes(nodes); len(clean) > 0 {
				return clean, nil
			}
		}
	}
	// 2. Try sing-box JSON (look for 'outbounds')
	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, "outbounds") {
		var sbCfg struct {
			Outbounds []map[string]any `json:"outbounds"`
		}
		if err := json.Unmarshal(raw, &sbCfg); err == nil && len(sbCfg.Outbounds) > 0 {
			nodes := make([]schema.ProxyNode, 0, len(sbCfg.Outbounds))
			for _, ob := range sbCfg.Outbounds {
				node := parseSingboxNode(ob)
				if node.Name != "" && node.Server != "" && !schema.IsInformationalOrInvalidNode(node.Name) {
					nodes = append(nodes, node)
				}
			}
			if clean := sanitizeSubscriptionNodes(nodes); len(clean) > 0 {
				return clean, nil
			}
		}
	}
	// 3. Try base64 decoded plain-text links
	var textToParse = trimmed
	if !strings.Contains(trimmed, "://") {
		// Attempt base64 decode
		cleanB64 := strings.ReplaceAll(trimmed, "\r\n", "")
		cleanB64 = strings.ReplaceAll(cleanB64, "\n", "")
		decoded, err := base64.StdEncoding.DecodeString(cleanB64)
		if err == nil {
			textToParse = string(decoded)
		} else {
			// Try URL-safe base64 decode
			decoded, err = base64.RawURLEncoding.DecodeString(cleanB64)
			if err == nil {
				textToParse = string(decoded)
			}
		}
	}
	// 4. Parse URI lines (ss://, vmess://, vless://, trojan://, hysteria2://, tuic://)
	lines := strings.Split(textToParse, "\n")
	nodes := make([]schema.ProxyNode, 0)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		node, err := ParseURILink(line)
		if err == nil && node.Name != "" && node.Server != "" && !schema.IsInformationalOrInvalidNode(node.Name) {
			nodes = append(nodes, node)
		}
	}
	if clean := sanitizeSubscriptionNodes(nodes); len(clean) > 0 {
		return clean, nil
	}
	return nil, fmt.Errorf("unrecognized subscription format or no valid nodes found")
}

// sanitizeSubscriptionNodes reuses the compiler sanitizer so structurally invalid or
// notice entries are dropped before they reach the IR, node counts, or strategy groups.
func sanitizeSubscriptionNodes(nodes []schema.ProxyNode) []schema.ProxyNode {
	if len(nodes) == 0 {
		return nil
	}
	return compiler.SanitizeAndDeduplicateNodes(nodes)
}

// UniversalSmartParse strips markdown formatting, HTML entities, and carriage returns,
// then automatically identifies and parses single/multi-line proxy links, base64 blobs, Clash YAML, or sing-box JSON.
func UniversalSmartParse(rawInput string) ([]schema.ProxyNode, error) {
	trimmed := strings.TrimSpace(rawInput)
	if trimmed == "" {
		return nil, fmt.Errorf("empty input")
	}
	// 1. Strip markdown fences (```yaml ... ``` or ```json ... ``` or ``` ...)
	if strings.HasPrefix(trimmed, "```") {
		lines := strings.Split(trimmed, "\n")
		if len(lines) >= 2 {
			lines = lines[1:]
			if len(lines) > 0 && strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "```") {
				lines = lines[:len(lines)-1]
			}
			trimmed = strings.TrimSpace(strings.Join(lines, "\n"))
		}
	}
	// 2. Unescape common HTML encoded entities
	trimmed = strings.ReplaceAll(trimmed, "&amp;", "&")
	trimmed = strings.ReplaceAll(trimmed, "&lt;", "<")
	trimmed = strings.ReplaceAll(trimmed, "&gt;", ">")
	trimmed = strings.ReplaceAll(trimmed, "&quot;", "\"")
	trimmed = strings.ReplaceAll(trimmed, "&#39;", "'")
	return ParseSubscription([]byte(trimmed))
}

func parseClashNode(p map[string]any) schema.ProxyNode {
	getString := func(key string) string {
		if v, ok := p[key]; ok && v != nil {
			return fmt.Sprintf("%v", v)
		}
		return ""
	}
	getInt := func(key string) int {
		if v, ok := p[key]; ok && v != nil {
			switch n := v.(type) {
			case int:
				return n
			case float64:
				return int(n)
			case string:
				val, _ := strconv.Atoi(n)
				return val
			}
		}
		return 0
	}
	getBool := func(key string) bool {
		if v, ok := p[key]; ok && v != nil {
			b, _ := strconv.ParseBool(fmt.Sprintf("%v", v))
			return b
		}
		return false
	}
	cipher := getString("cipher")
	if cipher == "" {
		cipher = getString("method")
	}
	ports := getString("ports")
	if ports == "" {
		ports = getString("mport")
	}
	if ports == "" {
		ports = getString("server_ports")
	}
	_, ports = compiler.SanitizePortRange(ports, "-")

	node := schema.ProxyNode{
		Name:           getString("name"),
		Type:           strings.ToLower(getString("type")),
		Server:         getString("server"),
		Port:           getInt("port"),
		Ports:          ports,
		UUID:           getString("uuid"),
		Password:       getString("password"),
		Cipher:         cipher,
		TLS:            getBool("tls"),
		SNI:            getString("servername"),
		SkipCertVerify: getBool("skip-cert-verify"),
		Network:        getString("network"),
		Flow:           getString("flow"),
	}
	if node.Password == "" {
		node.Password = getString("psk")
	}
	if node.SNI == "" {
		node.SNI = getString("sni")
	}
	if rawAlpn, ok := p["alpn"].([]any); ok {
		for _, a := range rawAlpn {
			if as, ok := a.(string); ok && as != "" {
				node.ALPN = append(node.ALPN, as)
			}
		}
	} else if rawAlpnStr, ok := p["alpn"].([]string); ok {
		node.ALPN = rawAlpnStr
	}
	// Auto-enable TLS for protocols that inherently require TLS
	if node.Type == "hysteria2" || node.Type == "hy2" || node.Type == "tuic" || node.Type == "trojan" || node.Type == "anytls" {
		node.TLS = true
	}
	if node.Flow != "" {
		node.TLS = true
	}
	p = compiler.SanitizeNodeRawConfig(p)
	if node.Ports != "" {
		p["ports"] = node.Ports
		p["mport"] = node.Ports
	} else {
		delete(p, "ports")
		delete(p, "mport")
		delete(p, "server_ports")
	}

	if wsOpts, ok := p["ws-opts"].(map[string]any); ok {
		if path := compiler.UnwrapScalarString(wsOpts["path"]); path != "" {
			node.Path = path
		}
	} else if grpcOpts, ok := p["grpc-opts"].(map[string]any); ok {
		if sn := compiler.UnwrapScalarString(grpcOpts["grpc-service-name"]); sn != "" {
			node.Path = sn
		}
	} else if huOpts, ok := p["httpupgrade-opts"].(map[string]any); ok {
		if path := compiler.UnwrapScalarString(huOpts["path"]); path != "" {
			node.Path = path
		}
	} else if xhOpts, ok := p["xhttp-opts"].(map[string]any); ok {
		if path := compiler.UnwrapScalarString(xhOpts["path"]); path != "" {
			node.Path = path
		}
	}
	node.RawConfig = p
	return node
}

func parseSingboxNode(ob map[string]any) schema.ProxyNode {
	getString := func(key string) string {
		if v, ok := ob[key]; ok && v != nil {
			return fmt.Sprintf("%v", v)
		}
		return ""
	}
	getInt := func(key string) int {
		if v, ok := ob[key]; ok && v != nil {
			switch n := v.(type) {
			case int:
				return n
			case float64:
				return int(n)
			case string:
				val, _ := strconv.Atoi(n)
				return val
			}
		}
		return 0
	}
	pType := strings.ToLower(getString("type"))
	if pType == "direct" || pType == "block" || pType == "dns" || pType == "selector" || pType == "urltest" {
		return schema.ProxyNode{}
	}
	cipher := getString("method")
	if cipher == "" {
		cipher = getString("cipher")
	}
	node := schema.ProxyNode{
		Name:     getString("tag"),
		Type:     pType,
		Server:   getString("server"),
		Port:     getInt("server_port"),
		UUID:     getString("uuid"),
		Password: getString("password"),
		Cipher:   cipher,
		Flow:     getString("flow"),
	}
	switch sp := ob["server_ports"].(type) {
	case []any:
		var parts []string
		for _, item := range sp {
			if s := strings.TrimSpace(fmt.Sprintf("%v", item)); s != "" {
				parts = append(parts, strings.ReplaceAll(s, ":", "-"))
			}
		}
		_, node.Ports = compiler.SanitizePortRange(strings.Join(parts, ","), "-")
	case []string:
		var parts []string
		for _, item := range sp {
			if s := strings.TrimSpace(item); s != "" {
				parts = append(parts, strings.ReplaceAll(s, ":", "-"))
			}
		}
		_, node.Ports = compiler.SanitizePortRange(strings.Join(parts, ","), "-")
	case string:
		_, node.Ports = compiler.SanitizePortRange(sp, "-")
	}
	raw := make(map[string]any)
	for k, v := range ob {
		raw[k] = v
	}
	if cipher != "" {
		raw["cipher"] = cipher
		raw["method"] = cipher
	}
	if node.Ports != "" {
		raw["ports"] = node.Ports
		raw["mport"] = node.Ports
	} else {
		delete(raw, "ports")
		delete(raw, "mport")
		delete(raw, "server_ports")
	}
	if tlsMap, ok := ob["tls"].(map[string]any); ok {
		node.TLS = true
		if sni, ok := tlsMap["server_name"].(string); ok {
			node.SNI = sni
		}
		if insecure, ok := tlsMap["insecure"].(bool); ok {
			node.SkipCertVerify = insecure
		}
		if rawAlpn, ok := tlsMap["alpn"].([]any); ok {
			for _, a := range rawAlpn {
				if as, ok := a.(string); ok && as != "" {
					node.ALPN = append(node.ALPN, as)
				}
			}
		} else if rawAlpnStr, ok := tlsMap["alpn"].([]string); ok {
			node.ALPN = rawAlpnStr
		}
		if realityMap, ok := tlsMap["reality"].(map[string]any); ok {
			realityOpts := make(map[string]any)
			if pk, ok := realityMap["public_key"].(string); ok {
				realityOpts["public-key"] = pk
			}
			if sid, ok := realityMap["short_id"].(string); ok {
				realityOpts["short-id"] = sid
			}
			if spx, ok := realityMap["spider_x"].(string); ok && spx != "" {
				realityOpts["spider-x"] = spx
			} else if spx, ok := realityMap["spider-x"].(string); ok && spx != "" {
				realityOpts["spider-x"] = spx
			}
			raw["reality-opts"] = realityOpts
		}
		if utlsMap, ok := tlsMap["utls"].(map[string]any); ok {
			if fp, ok := utlsMap["fingerprint"].(string); ok {
				raw["client-fingerprint"] = fp
			}
		}
	}
	if transMap, ok := ob["transport"].(map[string]any); ok {
		node.Network = compiler.UnwrapScalarString(transMap["type"])
		if path := compiler.UnwrapScalarString(transMap["path"]); path != "" {
			node.Path = path
		} else if sn := compiler.UnwrapScalarString(transMap["service_name"]); sn != "" {
			node.Path = sn
		}
	}
	node.RawConfig = compiler.SanitizeNodeRawConfig(raw)
	return node
}

// ParseURILink parses a single node URI (ss, vmess, vless, trojan, hysteria2, tuic).
func ParseURILink(link string) (schema.ProxyNode, error) {
	node := schema.ProxyNode{}
	if strings.HasPrefix(link, "vmess://") {
		// vmess is base64 encoded JSON
		b64 := strings.TrimPrefix(link, "vmess://")
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			decoded, err = base64.RawURLEncoding.DecodeString(b64)
			if err != nil {
				return node, err
			}
		}
		var v struct {
			V    any    `json:"v"`
			PS   string `json:"ps"`
			Add  string `json:"add"`
			Port any    `json:"port"`
			ID   string `json:"id"`
			Net  string `json:"net"`
			TLS  string `json:"tls"`
			Path string `json:"path"`
			Host string `json:"host"`
			SNI  string `json:"sni"`
		}
		if err := json.Unmarshal(decoded, &v); err != nil {
			return node, err
		}
		node.Name = v.PS
		node.Type = "vmess"
		node.Server = v.Add
		node.Port = toInt(v.Port)
		node.UUID = v.ID
		node.Network = v.Net
		node.Path = v.Path
		node.TLS = v.TLS == "tls"
		node.SNI = v.SNI
		if node.SNI == "" {
			node.SNI = v.Host
		}
		raw := map[string]any{
			"name":    node.Name,
			"type":    "vmess",
			"server":  node.Server,
			"port":    node.Port,
			"uuid":    node.UUID,
			"alterId": 0,
			"cipher":  "auto",
			"udp":     true,
		}
		if node.TLS {
			raw["tls"] = true
			if node.SNI != "" {
				raw["servername"] = node.SNI
			}
		}
		applyURITransport(&node, raw, node.Network, node.Path, v.Host, node.Path, "", "")
		node.RawConfig = raw
		return node, nil
	}
	u, err := url.Parse(link)
	if err != nil {
		return node, err
	}
	if u.Fragment != "" {
		if unescaped, err := url.QueryUnescape(u.Fragment); err == nil && unescaped != "" {
			node.Name = unescaped
		} else {
			node.Name = u.Fragment
		}
	}
	if node.Name == "" {
		node.Name = u.Host
	}
	node.Server = u.Hostname()
	node.Port, _ = strconv.Atoi(u.Port())
	if node.Server == "" && u.Host != "" {
		hostStr := u.Host
		if idx := strings.LastIndex(hostStr, ":"); idx != -1 {
			node.Server = hostStr[:idx]
			portPart := hostStr[idx+1:]
			if p, err := strconv.Atoi(portPart); err == nil {
				node.Port = p
			} else if strings.Contains(portPart, "-") || strings.Contains(portPart, ":") {
				node.Ports = portPart
			}
		} else {
			node.Server = hostStr
		}
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "vless":
		node.Type = "vless"
		node.UUID = u.User.Username()
		q := u.Query()
		node.Flow = q.Get("flow")
		node.Network = q.Get("type")
		node.Path = q.Get("path")
		node.SNI = q.Get("sni")
		if node.SNI == "" {
			node.SNI = q.Get("servername")
		}
		security := strings.ToLower(q.Get("security"))
		if security == "tls" || security == "reality" || node.Flow != "" {
			node.TLS = true
		}
		if hasTruthyQueryFlag(q, "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify") {
			node.SkipCertVerify = true
		}
		raw := map[string]any{
			"name":   node.Name,
			"type":   "vless",
			"server": node.Server,
			"port":   node.Port,
			"uuid":   node.UUID,
			"udp":    true,
		}
		if node.Flow != "" {
			raw["flow"] = node.Flow
		}
		if node.TLS {
			raw["tls"] = true
			if node.SNI != "" {
				raw["servername"] = node.SNI
			}
			if node.SkipCertVerify {
				raw["skip-cert-verify"] = true
			}
		}
		if fp := q.Get("fp"); fp != "" {
			raw["client-fingerprint"] = fp
		}
		if security == "reality" || q.Get("pbk") != "" {
			realityOpts := map[string]any{
				"public-key": q.Get("pbk"),
			}
			if sid := q.Get("sid"); sid != "" {
				realityOpts["short-id"] = sid
			}
			if spx := q.Get("spx"); spx != "" {
				realityOpts["spider-x"] = spx
			} else if spiderX := q.Get("spider_x"); spiderX != "" {
				realityOpts["spider-x"] = spiderX
			}
			raw["reality-opts"] = realityOpts
		}
		applyURITransport(&node, raw, node.Network, node.Path, q.Get("host"), q.Get("serviceName"), q.Get("mode"), q.Get("extra"))
		node.RawConfig = raw
	case "anytls":
		q := u.Query()
		node.Type = "anytls"
		node.Password = u.User.Username()
		node.SNI = q.Get("sni")
		node.SkipCertVerify = hasTruthyQueryFlag(q, "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify")
		node.TLS = true
		if alpnRaw := strings.TrimSpace(q.Get("alpn")); alpnRaw != "" {
			for _, part := range strings.Split(alpnRaw, ",") {
				if pTrim := strings.TrimSpace(part); pTrim != "" {
					node.ALPN = append(node.ALPN, pTrim)
				}
			}
		}
		raw := map[string]any{
			"name":             node.Name,
			"type":             "anytls",
			"server":           node.Server,
			"port":             node.Port,
			"password":         node.Password,
			"sni":              node.SNI,
			"skip-cert-verify": node.SkipCertVerify,
			"tls":              true,
		}
		if len(node.ALPN) > 0 {
			raw["alpn"] = node.ALPN
		}
		if fp := strings.TrimSpace(q.Get("fp")); fp != "" {
			raw["client-fingerprint"] = fp
		}
		node.RawConfig = raw
	case "trojan":
		q := u.Query()
		node.Type = "trojan"
		node.Password = u.User.Username()
		node.SNI = q.Get("sni")
		node.TLS = true
		if hasTruthyQueryFlag(q, "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify") {
			node.SkipCertVerify = true
		}
		if netType := q.Get("type"); netType != "" {
			node.Network = netType
		}
		if p := q.Get("path"); p != "" {
			node.Path = p
		}
		raw := map[string]any{
			"name":             node.Name,
			"type":             "trojan",
			"server":           node.Server,
			"port":             node.Port,
			"password":         node.Password,
			"servername":       node.SNI,
			"tls":              true,
			"skip-cert-verify": node.SkipCertVerify,
			"udp":              true,
		}
		applyURITransport(&node, raw, node.Network, node.Path, q.Get("host"), q.Get("serviceName"), q.Get("mode"), q.Get("extra"))
		node.RawConfig = raw
	case "hysteria2", "hy2":
		q := u.Query()
		node.Type = "hysteria2"
		node.Password = u.User.Username()
		node.SNI = q.Get("sni")
		if node.SNI == "" {
			node.SNI = q.Get("peer")
		}
		node.TLS = true
		if hasTruthyQueryFlag(q, "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify") {
			node.SkipCertVerify = true
		}
		if node.Ports == "" {
			ports := q.Get("mport")
			if ports == "" {
				ports = q.Get("ports")
			}
			_, node.Ports = compiler.SanitizePortRange(ports, "-")
		}
		raw := map[string]any{
			"name":             node.Name,
			"type":             "hysteria2",
			"server":           node.Server,
			"port":             node.Port,
			"password":         node.Password,
			"sni":              node.SNI,
			"skip-cert-verify": node.SkipCertVerify,
			"udp":              true,
		}
		if node.Ports != "" {
			raw["ports"] = node.Ports
			raw["mport"] = node.Ports
		}
		if obfs := strings.TrimSpace(q.Get("obfs")); obfs != "" {
			raw["obfs"] = obfs
		}
		if obfsPass := q.Get("obfs-password"); obfsPass != "" {
			raw["obfs-password"] = obfsPass
		}
		if alpnRaw := strings.TrimSpace(q.Get("alpn")); alpnRaw != "" {
			var alpnList []string
			for _, item := range strings.Split(alpnRaw, ",") {
				if trimmed := strings.TrimSpace(item); trimmed != "" {
					alpnList = append(alpnList, trimmed)
				}
			}
			if len(alpnList) > 0 {
				node.ALPN = alpnList
				raw["alpn"] = alpnList
			}
		}
		pin := strings.TrimSpace(q.Get("pinSHA256"))
		if pin == "" {
			pin = strings.TrimSpace(q.Get("pinsha256"))
		}
		if pin != "" {
			raw["fingerprint"] = pin
		}
		node.RawConfig = raw
	case "tuic":
		node.Type = "tuic"
		node.UUID = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			node.Password = pass
		}
		node.SNI = u.Query().Get("sni")
		node.TLS = true
		raw := map[string]any{
			"name":                  node.Name,
			"type":                  "tuic",
			"server":                node.Server,
			"port":                  node.Port,
			"uuid":                  node.UUID,
			"password":              node.Password,
			"sni":                   node.SNI,
			"tls":                   true,
			"udp":                   true,
			"congestion-controller": "bbr",
			"reduce-rtt":            true,
		}
		if cc := u.Query().Get("congestion_control"); cc != "" {
			raw["congestion-controller"] = cc
		}
		if urm := u.Query().Get("udp_relay_mode"); urm != "" {
			raw["udp-relay-mode"] = urm
		}
		if alpn := u.Query().Get("alpn"); alpn != "" {
			node.ALPN = strings.Split(alpn, ",")
			raw["alpn"] = node.ALPN
		}
		if hasTruthyQueryFlag(u.Query(), "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify") {
			node.SkipCertVerify = true
			raw["skip-cert-verify"] = true
		}
		node.RawConfig = raw
	case "ss":
		node.Type = "shadowsocks"
		q := u.Query()
		// New format: ss://base64(method:password)@server:port or ss://method:password@server:port
		if u.User != nil {
			rawUser := u.User.Username()
			if pass, ok := u.User.Password(); ok {
				node.Cipher = rawUser
				node.Password = pass
			} else if decoded, err := decodeBase64Flexible(rawUser); err == nil {
				parts := strings.SplitN(decoded, ":", 2)
				if len(parts) == 2 {
					node.Cipher = parts[0]
					node.Password = parts[1]
				}
			}
		}
		// Legacy format: ss://BASE64(method:password@server:port)#tag
		if node.Cipher == "" || node.Password == "" || node.Server == "" || node.Port <= 0 {
			body := strings.TrimPrefix(link, "ss://")
			if idx := strings.IndexAny(body, "#?"); idx >= 0 {
				body = body[:idx]
			}
			if decoded, dErr := decodeBase64Flexible(strings.TrimSpace(body)); dErr == nil {
				if cipher, password, server, port, ok := parseSSLegacyPayload(decoded); ok {
					node.Cipher = cipher
					node.Password = password
					node.Server = server
					node.Port = port
				}
			}
		}
		node.SkipCertVerify = hasTruthyQueryFlag(q, "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify")
		raw := map[string]any{
			"name":     node.Name,
			"type":     "shadowsocks",
			"server":   node.Server,
			"port":     node.Port,
			"cipher":   node.Cipher,
			"password": node.Password,
			"udp":      true,
		}
		if node.SkipCertVerify {
			raw["skip-cert-verify"] = true
		}
		node.RawConfig = raw
	case "snell":
		q := u.Query()
		node.Type = "snell"
		if u.User != nil {
			node.Password = u.User.Username()
		}
		if node.Password == "" {
			node.Password = q.Get("psk")
		}
		ver := 6
		if vStr := q.Get("version"); vStr != "" {
			if v, err := strconv.Atoi(vStr); err == nil && v > 0 {
				ver = v
			}
		} else if vStr := q.Get("ver"); vStr != "" {
			if v, err := strconv.Atoi(vStr); err == nil && v > 0 {
				ver = v
			}
		}
		raw := map[string]any{
			"name":    node.Name,
			"type":    "snell",
			"server":  node.Server,
			"port":    node.Port,
			"psk":     node.Password,
			"version": ver,
			"udp":     true,
		}
		if obfs := q.Get("obfs"); obfs != "" {
			obfsOpts := map[string]any{"mode": obfs}
			if h := q.Get("obfs-host"); h != "" {
				obfsOpts["host"] = h
			} else if h := q.Get("host"); h != "" {
				obfsOpts["host"] = h
			}
			raw["obfs-opts"] = obfsOpts
		}
		node.RawConfig = raw
	case "socks", "socks5", "socks5h":
		if node.Port <= 0 || node.Port > 65535 || strings.TrimSpace(node.Server) == "" {
			return node, fmt.Errorf("missing or invalid server/port for %s proxy", scheme)
		}
		node.Type = "socks5"
		username := ""
		password := ""
		if u.User != nil {
			username = u.User.Username()
			if p, hasPass := u.User.Password(); hasPass {
				password = p
			} else if username != "" && !strings.Contains(u.User.String(), ":") {
				// Compatibility for base64-encoded user:pass@host:port exported by v2rayN/Shadowrocket
				if dec, dErr := decodeBase64Flexible(username); dErr == nil {
					if parts := strings.SplitN(dec, ":", 2); len(parts) == 2 {
						username = parts[0]
						password = parts[1]
					}
				}
			}
		}
		node.Password = password
		raw := map[string]any{
			"name":   node.Name,
			"type":   "socks5",
			"server": node.Server,
			"port":   node.Port,
			"udp":    true,
		}
		if username != "" {
			raw["username"] = username
		}
		if password != "" {
			raw["password"] = password
		}
		node.RawConfig = raw
	case "http", "https":
		if !LooksLikeHTTPProxyNodeURI(u) {
			return node, fmt.Errorf("url looks like web/subscription URL rather than an HTTP proxy node")
		}
		node.Type = "http"
		q := u.Query()
		username := ""
		password := ""
		if u.User != nil {
			username = u.User.Username()
			if p, hasPass := u.User.Password(); hasPass {
				password = p
			} else if username != "" && !strings.Contains(u.User.String(), ":") {
				if dec, dErr := decodeBase64Flexible(username); dErr == nil {
					if parts := strings.SplitN(dec, ":", 2); len(parts) == 2 {
						username = parts[0]
						password = parts[1]
					}
				}
			}
		}
		node.Password = password
		useTLS := scheme == "https" || strings.EqualFold(q.Get("tls"), "1") || strings.EqualFold(q.Get("tls"), "true")
		node.TLS = useTLS
		node.SNI = q.Get("sni")
		if node.SNI == "" {
			node.SNI = q.Get("servername")
		}
		node.SkipCertVerify = hasTruthyQueryFlag(q, "insecure", "skip-cert-verify", "allowInsecure", "allow_insecure")
		raw := map[string]any{
			"name":   node.Name,
			"type":   "http",
			"server": node.Server,
			"port":   node.Port,
		}
		if username != "" {
			raw["username"] = username
		}
		if password != "" {
			raw["password"] = password
		}
		if useTLS {
			raw["tls"] = true
			if node.SNI != "" {
				raw["sni"] = node.SNI
			}
			if node.SkipCertVerify {
				raw["skip-cert-verify"] = true
			}
		}
		node.RawConfig = raw
	}
	return node, nil
}

// LooksLikeHTTPProxyNodeURI enforces a strict boundary between HTTP/HTTPS proxy node URIs
// (e.g. http://127.0.0.1:35230 or http://user:pass@proxy.host:8080#Tag) and subscription/web URLs
// (e.g. https://example.com/api/v1/client/subscribe?token=...).
func LooksLikeHTTPProxyNodeURI(u *url.URL) bool {
	if u == nil {
		return false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return false
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return false
	}
	portNum, err := strconv.Atoi(u.Port())
	if err != nil || portNum < 1 || portNum > 65535 {
		return false
	}
	pathTrim := strings.TrimSpace(u.Path)
	if pathTrim != "" && pathTrim != "/" {
		return false
	}
	if strings.TrimSpace(u.RawQuery) != "" {
		allowedKeys := map[string]bool{
			"tls": true, "sni": true, "servername": true,
			"insecure": true, "skip-cert-verify": true, "allowinsecure": true, "allow_insecure": true,
		}
		for k := range u.Query() {
			if !allowedKeys[strings.ToLower(strings.TrimSpace(k))] {
				return false
			}
		}
	}
	return true
}

func hasTruthyQueryFlag(q url.Values, keys ...string) bool {
	wanted := make(map[string]bool, len(keys))
	for _, k := range keys {
		wanted[strings.ToLower(strings.TrimSpace(k))] = true
	}
	for k, vals := range q {
		if !wanted[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		for _, v := range vals {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "1", "true", "yes":
				return true
			}
		}
	}
	return false
}

func parseSSLegacyPayload(decoded string) (cipher, password, server string, port int, ok bool) {
	at := strings.LastIndex(decoded, "@")
	if at <= 0 || at >= len(decoded)-1 {
		return "", "", "", 0, false
	}
	cred := decoded[:at]
	hostPort := decoded[at+1:]
	credParts := strings.SplitN(cred, ":", 2)
	if len(credParts) != 2 || credParts[0] == "" {
		return "", "", "", 0, false
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		idx := strings.LastIndex(hostPort, ":")
		if idx <= 0 || idx >= len(hostPort)-1 {
			return "", "", "", 0, false
		}
		host = hostPort[:idx]
		portStr = hostPort[idx+1:]
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 || host == "" {
		return "", "", "", 0, false
	}
	return credParts[0], credParts[1], host, p, true
}

func decodeBase64Flexible(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("empty")
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("invalid base64")
}

// applyURITransport normalizes ws, grpc, httpupgrade, and xhttp transports into IR + Mihomo RawConfig.
func applyURITransport(node *schema.ProxyNode, raw map[string]any, netType, path, host, serviceName, mode, extra string) {
	norm := strings.ToLower(strings.TrimSpace(netType))
	if norm == "splithttp" {
		norm = "xhttp"
	}
	node.Network = norm
	switch norm {
	case "grpc":
		sn := serviceName
		if sn == "" {
			sn = path
		}
		node.Path = sn
		raw["network"] = "grpc"
		raw["grpc-opts"] = map[string]any{
			"grpc-service-name": sn,
		}
	case "ws":
		node.Path = path
		raw["network"] = "ws"
		wsOpts := map[string]any{
			"path": path,
		}
		if host != "" {
			wsOpts["headers"] = map[string]any{"Host": host}
		}
		raw["ws-opts"] = wsOpts
	case "httpupgrade":
		node.Path = path
		raw["network"] = "httpupgrade"
		huOpts := map[string]any{}
		if path != "" {
			huOpts["path"] = path
		}
		if host != "" {
			huOpts["host"] = host
		}
		raw["httpupgrade-opts"] = huOpts
	case "xhttp":
		node.Path = path
		raw["network"] = "xhttp"
		xhOpts := map[string]any{}
		if path != "" {
			xhOpts["path"] = path
		}
		if host != "" {
			xhOpts["host"] = host
		}
		if mode != "" {
			xhOpts["mode"] = mode
		}
		if extra != "" {
			xhOpts["extra"] = extra
		}
		raw["xhttp-opts"] = xhOpts
	}
}

func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case float64:
		return int(n)
	case string:
		val, _ := strconv.Atoi(n)
		return val
	}
	return 0
}
