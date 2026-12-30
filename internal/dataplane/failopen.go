package dataplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zyeyefyass/CubeX/internal/netenv"
	"github.com/zyeyefyass/CubeX/internal/netutil"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// FailOpenState reports whether the configured IPv4 bypass was applied.
type FailOpenState int32

const (
	FailOpenDisabled FailOpenState = 0
	FailOpenActive   FailOpenState = 1
)

// FailOpenController only enables bypass when the host already routes the bypass
// mark to main. It cannot replace core DNS or recover cached Fake-IP addresses.
type FailOpenController struct {
	mu              sync.Mutex
	state           FailOpenState
	lastSwitchAt    int64
	recoveryChecked bool
	lastError       string
	onStateChange   func(state FailOpenState, reason string)
	findBinary      func(string) (string, bool)
	runCommand      func(context.Context, string, string, ...string) ([]byte, error)
}

func NewFailOpenController(onStateChange func(state FailOpenState, reason string)) *FailOpenController {
	c := &FailOpenController{
		onStateChange: onStateChange,
		findBinary: func(name string) (string, bool) {
			return netenv.FindHostBinary(name)
		},
	}
	c.runCommand = func(ctx context.Context, input, name string, args ...string) ([]byte, error) {
		bin := name
		if (name == "nft" || name == "ip") && c.findBinary != nil {
			if resolved, ok := c.findBinary(name); ok {
				bin = resolved
			}
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Stdin = strings.NewReader(input)
		return cmd.CombinedOutput()
	}
	return c
}

func (c *FailOpenController) IsFailOpenActive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state == FailOpenActive
}

func (c *FailOpenController) TriggerFailOpen(ctx context.Context, reason string, fakeIPRanges ...string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == FailOpenActive {
		return nil
	}
	if err := c.execNftFailOpen(ctx, true, fakeIPRanges...); err != nil {
		c.lastError = err.Error()
		return err
	}
	c.recoveryChecked = true
	c.state = FailOpenActive
	c.lastSwitchAt = time.Now().UnixMilli()
	c.lastError = ""
	if c.onStateChange != nil {
		netutil.SafeGo("TriggerFailOpen_67", func() { c.onStateChange(FailOpenActive, reason) })
	}
	return nil
}

func (c *FailOpenController) RestoreNormal(ctx context.Context, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == FailOpenDisabled && c.recoveryChecked {
		c.lastError = ""
		return nil
	}
	wasActive := c.state == FailOpenActive
	if err := c.execNftFailOpen(ctx, false); err != nil {
		if !wasActive && errors.Is(err, exec.ErrNotFound) {
			c.recoveryChecked = true
			c.lastError = ""
			return nil
		}
		c.lastError = err.Error()
		return err
	}
	c.recoveryChecked = true
	c.state = FailOpenDisabled
	if wasActive {
		c.lastSwitchAt = time.Now().UnixMilli()
	}
	c.lastError = ""
	if c.onStateChange != nil && wasActive {
		netutil.SafeGo("RestoreNormal_96", func() { c.onStateChange(FailOpenDisabled, reason) })
	}
	return nil
}

// hasMainBypassRule requires an unrestricted exact-mark lookup before every
// non-local policy rule; marking packets alone does not change their route.
func hasMainBypassRule(data []byte) bool {
	var rules []map[string]json.RawMessage
	if json.Unmarshal(data, &rules) != nil {
		return false
	}
	priority := int(^uint(0) >> 1)
	for _, rule := range rules {
		var mark, mask, src, dst string
		var p int
		_ = json.Unmarshal(rule["fwmark"], &mark)
		_ = json.Unmarshal(rule["fwmask"], &mask)
		_ = json.Unmarshal(rule["src"], &src)
		_ = json.Unmarshal(rule["dst"], &dst)
		if json.Unmarshal(rule["priority"], &p) != nil || p <= 0 || mark != "0x1ed4" || (mask != "" && mask != "0xffffffff") || (src != "" && src != "all") || (dst != "" && dst != "all") {
			continue
		}
		table := string(rule["table"])
		if table != `"main"` && table != "254" {
			continue
		}
		unrestricted := true
		for key := range rule {
			switch key {
			case "priority", "fwmark", "fwmask", "src", "dst", "table", "protocol":
			default:
				unrestricted = false
			}
		}
		if unrestricted && p < priority {
			priority = p
		}
	}
	if priority == int(^uint(0)>>1) {
		return false
	}
	matchingPriority := 0
	for _, rule := range rules {
		var p int
		if json.Unmarshal(rule["priority"], &p) != nil {
			return false
		}
		if p == priority {
			matchingPriority++
		}
		if p < priority && !(p == 0 && (string(rule["table"]) == `"local"` || string(rule["table"]) == "255")) {
			return false
		}
	}
	return matchingPriority == 1
}

// Ownership is checked before replacement or deletion, including after restart.
func (c *FailOpenController) ownedFailOpenTable(ctx context.Context) (bool, error) {
	out, err := c.runCommand(ctx, "", "nft", "-j", "list", "tables")
	if err != nil {
		return false, fmt.Errorf("inspect fail-open tables: %w", err)
	}
	var result struct {
		NFTables []struct {
			Table struct{ Family, Name, Comment string } `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &result); err != nil || result.NFTables == nil {
		return false, errors.New("invalid nft table inventory")
	}
	exists := false
	for _, item := range result.NFTables {
		if item.Table.Family == "inet" && item.Table.Name == "cubex_failopen" {
			exists = true
		}
	}
	if !exists {
		return false, nil
	}
	out, err = c.runCommand(ctx, "", "nft", "-j", "list", "table", "inet", "cubex_failopen")
	if err != nil {
		return false, fmt.Errorf("inspect fail-open ownership: %w", err)
	}
	result.NFTables = nil
	if err := json.Unmarshal(out, &result); err != nil {
		return false, err
	}
	for _, item := range result.NFTables {
		if item.Table.Family == "inet" && item.Table.Name == "cubex_failopen" && item.Table.Comment == "cubex-owned-failopen-v1" {
			return true, nil
		}
	}
	return false, errors.New("refusing to modify cubex_failopen table without CubeX ownership marker")
}

func (c *FailOpenController) execNftFailOpen(ctx context.Context, enable bool, fakeIPRanges ...string) error {
	excluded := []string{"198.18.0.0/15"}
	for _, raw := range fakeIPRanges {
		if raw == "" || raw == "198.18.0.0/15" {
			continue
		}
		subnet, err := netip.ParsePrefix(raw)
		if err != nil || !subnet.Addr().Is4() {
			return fmt.Errorf("unsupported Fake-IP range %q", raw)
		}
		subnet = subnet.Masked()
		covered := false
		for _, existing := range excluded {
			prefix, _ := netip.ParsePrefix(existing)
			if prefix.Bits() <= subnet.Bits() && prefix.Contains(subnet.Addr()) {
				covered = true
			}
		}
		if covered {
			continue
		}
		kept := excluded[:0]
		for _, existing := range excluded {
			prefix, _ := netip.ParsePrefix(existing)
			if subnet.Bits() > prefix.Bits() || !subnet.Contains(prefix.Addr()) {
				kept = append(kept, existing)
			}
		}
		excluded = append(kept, subnet.String())
	}
	exists, err := c.ownedFailOpenTable(ctx)
	if err != nil {
		return err
	}
	if !enable && !exists {
		return nil
	}
	if enable {
		if out, err := c.runCommand(ctx, "", "nft", "list", "chain", "inet", "cubex_symbiotic", "prerouting_fastpath"); err != nil {
			return fmt.Errorf("fail-open fastpath unavailable: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		out, err := c.runCommand(ctx, "", "ip", "-j", "-4", "rule", "show")
		if err != nil {
			return fmt.Errorf("inspect fail-open routing: %w", err)
		}
		if !hasMainBypassRule(out) {
			return errors.New("fail-open unavailable: no unrestricted priority rule routes mark 0x1ed4 to main")
		}
	}
	// The dedicated table gives restoration a stable identity without deleting
	// rules by expression or changing the host's policy routes.
	script := "table inet cubex_failopen\ndelete table inet cubex_failopen\n"
	if enable {
		script += fmt.Sprintf(`table inet cubex_failopen {
    comment "cubex-owned-failopen-v1";
    chain bypass {
        type filter hook prerouting priority mangle - 6; policy accept;
        meta l4proto { tcp, udp } th dport { 53, 853 } return
        udp dport 443 return
        meta mark 0 ip daddr != { %s } meta mark set 0x1ed4
    }
}
`, strings.Join(excluded, ", "))
	}
	out, err := c.runCommand(ctx, script, "nft", "-f", "-")
	if err != nil {
		return fmt.Errorf("apply fail-open=%t: %w (%s)", enable, err, strings.TrimSpace(string(out)))
	}
	return nil
}

type FailOpenStatusReport struct {
	Active       bool   `json:"active"`
	StatusText   string `json:"status_text"`
	CapsuleBadge string `json:"capsule_badge"`
	LastSwitchAt int64  `json:"last_switch_at"`
	LastError    string `json:"last_error,omitempty"`
}

func (c *FailOpenController) GetStatusReport() FailOpenStatusReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	report := FailOpenStatusReport{
		Active: c.state == FailOpenActive, StatusText: "未启用故障旁路",
		CapsuleBadge: "green", LastSwitchAt: c.lastSwitchAt, LastError: c.lastError,
	}
	if report.Active {
		report.StatusText = "已启用 IPv4 标记旁路；DNS 与缓存 Fake-IP 的可用性未保证"
		report.CapsuleBadge = "amber"
	}
	if c.lastError != "" {
		report.StatusText = "故障旁路切换失败：" + c.lastError
		report.CapsuleBadge = "red"
	}
	return report
}
