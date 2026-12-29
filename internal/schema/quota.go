package schema

import "fmt"

// OverQuotaSubscription describes an enabled subscription whose used traffic has reached its quota.
// Over-quota is advisory only: the subscription and all its nodes remain loaded.
type OverQuotaSubscription struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	UsedBytes  int64  `json:"used_bytes"`
	TotalBytes int64  `json:"total_bytes"`
	UsedHuman  string `json:"used_human"`
	TotalHuman string `json:"total_human"`
	Message    string `json:"message"`
}

// IsOverQuota reports whether an enabled subscription has reached or exceeded its traffic quota.
func (s Subscription) IsOverQuota() bool {
	return s.Enabled && s.TotalBytes > 0 && s.UsedBytes >= s.TotalBytes
}

// FormatQuotaBytes formats a byte count in IEC units for human-readable quota warnings.
func FormatQuotaBytes(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	const unit = int64(1024)
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := unit, 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// FormatOverQuotaWarning renders a non-blocking reminder listing subscription name, used and total bytes.
func FormatOverQuotaWarning(s Subscription) string {
	percent := float64(s.UsedBytes) * 100 / float64(s.TotalBytes)
	return fmt.Sprintf("订阅「%s」流量已超额（已用 %s / 总量 %s，%.1f%%），节点继续保留并正常加载，仅提醒不剔除",
		s.Name, FormatQuotaBytes(s.UsedBytes), FormatQuotaBytes(s.TotalBytes), percent)
}

// OverQuotaSubscriptions returns advisory warnings for enabled subscriptions whose quota is exhausted.
func OverQuotaSubscriptions(subs []Subscription) []OverQuotaSubscription {
	out := make([]OverQuotaSubscription, 0)
	for _, s := range subs {
		if !s.IsOverQuota() {
			continue
		}
		out = append(out, OverQuotaSubscription{
			ID:         s.ID,
			Name:       s.Name,
			UsedBytes:  s.UsedBytes,
			TotalBytes: s.TotalBytes,
			UsedHuman:  FormatQuotaBytes(s.UsedBytes),
			TotalHuman: FormatQuotaBytes(s.TotalBytes),
			Message:    FormatOverQuotaWarning(s),
		})
	}
	return out
}
