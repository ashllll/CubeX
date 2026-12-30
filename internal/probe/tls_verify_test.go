package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbers_EnforceTLSCertificateVerificationByDefault(t *testing.T) {
	t.Setenv("CUBEX_INSECURE_TLS", "")

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"198.51.100.1","country":"US","asn":13335}`))
	}))
	defer tlsSrv.Close()

	bw := NewBandwidthProber(QuotaConfig{
		MaxChunkBytes:   1024,
		DailyQuotaBytes: 1024 * 1024,
		CacheTTL:        time.Minute,
	})
	if _, err := bw.ProbeWithKey(context.Background(), "tls-check", "", tlsSrv.URL, true); err == nil {
		t.Fatalf("expected BandwidthProber to reject untrusted self-signed TLS certificate by default")
	}

	ipProber := NewIPQualityProber()
	tr, ok := ipProber.client.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("expected IPQualityProber default TLSClientConfig.InsecureSkipVerify=false")
	}
}
