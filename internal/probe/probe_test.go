package probe

import (
	"context"
	"testing"
	"time"
)

func TestWatchdogPoolExecution(t *testing.T) {
	pool := NewWatchdogPool(4, 500*time.Millisecond)

	// Test normal execution
	err := pool.Execute(context.Background(), func(ctx context.Context) error {
		return nil
	})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	// Test panic recovery
	err = pool.Execute(context.Background(), func(ctx context.Context) error {
		panic("simulated worker crash")
	})
	if err == nil {
		t.Fatalf("expected error from panic, got nil")
	}

	// Test timeout
	err = pool.Execute(context.Background(), func(ctx context.Context) error {
		time.Sleep(1 * time.Second)
		return nil
	})
	if err == nil {
		t.Fatalf("expected timeout error, got nil")
	}
}

func TestBandwidthQuotaManager(t *testing.T) {
	cfg := QuotaConfig{
		MaxChunkBytes:   100,
		DailyQuotaBytes: 250,
		CacheTTL:        1 * time.Hour,
	}
	p := NewBandwidthProber(cfg)

	used, limit := p.GetDailyUsage()
	if used != 0 || limit != 250 {
		t.Fatalf("initial usage mismatch: got %d, %d", used, limit)
	}
}
