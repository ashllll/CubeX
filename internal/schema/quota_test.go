package schema

import (
	"math/rand"
	"strings"
	"testing"
)

func TestOverQuotaSubscriptionsPredicateAndMessage(t *testing.T) {
	cases := []struct {
		name     string
		sub      Subscription
		wantWarn bool
	}{
		{"over quota enabled", Subscription{ID: "a", Name: "Glados", Enabled: true, UsedBytes: 506 << 30, TotalBytes: 500 << 30}, true},
		{"exact boundary enabled", Subscription{ID: "b", Name: "Exact", Enabled: true, UsedBytes: 500, TotalBytes: 500}, true},
		{"under quota enabled", Subscription{ID: "c", Name: "Under", Enabled: true, UsedBytes: 499, TotalBytes: 500}, false},
		{"unlimited enabled", Subscription{ID: "d", Name: "Inf", Enabled: true, UsedBytes: 999999, TotalBytes: 0}, false},
		{"over quota disabled", Subscription{ID: "e", Name: "Off", Enabled: false, UsedBytes: 600, TotalBytes: 500}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := OverQuotaSubscriptions([]Subscription{tc.sub})
			if tc.wantWarn {
				if len(got) != 1 {
					t.Fatalf("expected warning, got %v", got)
				}
				w := got[0]
				if w.Name != tc.sub.Name || w.UsedBytes != tc.sub.UsedBytes || w.TotalBytes != tc.sub.TotalBytes {
					t.Fatalf("warning mismatch: %+v", w)
				}
				if !strings.Contains(w.Message, tc.sub.Name) || !strings.Contains(w.Message, w.UsedHuman) || !strings.Contains(w.Message, w.TotalHuman) {
					t.Fatalf("message must list name/used/total, got %q", w.Message)
				}
			} else if len(got) != 0 {
				t.Fatalf("unexpected warning: %v", got)
			}
		})
	}
}

func TestPropertyOverQuotaDetectionAndFormattingInvariants(t *testing.T) {
	rng := rand.New(rand.NewSource(20261225))
	for i := 0; i < 200; i++ {
		n := rng.Intn(12)
		subs := make([]Subscription, 0, n)
		want := make([]OverQuotaSubscription, 0, n)
		for j := 0; j < n; j++ {
			enabled := rng.Intn(2) == 0
			total := int64(0)
			if rng.Intn(4) != 0 {
				total = 1 + rng.Int63n(1<<40)
			}
			used := rng.Int63n(1 << 41)
			s := Subscription{
				ID:         string(rune('a' + j)),
				Name:       "Sub-" + string(rune('A'+j)),
				Enabled:    enabled,
				UsedBytes:  used,
				TotalBytes: total,
			}
			subs = append(subs, s)
			if s.IsOverQuota() {
				want = append(want, OverQuotaSubscription{
					ID:         s.ID,
					Name:       s.Name,
					UsedBytes:  s.UsedBytes,
					TotalBytes: s.TotalBytes,
					UsedHuman:  FormatQuotaBytes(s.UsedBytes),
					TotalHuman: FormatQuotaBytes(s.TotalBytes),
					Message:    FormatOverQuotaWarning(s),
				})
			}
		}
		got := OverQuotaSubscriptions(subs)
		if len(got) != len(want) {
			t.Fatalf("iter %d: warning count got %d want %d", i, len(got), len(want))
		}
		for k := range want {
			if got[k] != want[k] {
				t.Fatalf("iter %d: warning[%d] got %+v want %+v", i, k, got[k], want[k])
			}
			if !strings.Contains(got[k].Message, want[k].Name) ||
				!strings.Contains(got[k].Message, want[k].UsedHuman) ||
				!strings.Contains(got[k].Message, want[k].TotalHuman) {
				t.Fatalf("iter %d: warning message missing fields: %q", i, got[k].Message)
			}
		}
		// Warning generation is pure and idempotent.
		gotAgain := OverQuotaSubscriptions(subs)
		if len(gotAgain) != len(got) {
			t.Fatalf("iter %d: non-deterministic warning count", i)
		}
		for k := range got {
			if gotAgain[k] != got[k] {
				t.Fatalf("iter %d: non-deterministic warning", i)
			}
		}
	}
}
