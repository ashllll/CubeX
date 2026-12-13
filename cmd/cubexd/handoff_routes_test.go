package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagedPanelUpgradeRoutes(t *testing.T) {
	for _, failure := range []bool{true, false} {
		calls := 0
		s := &Server{liveUpgrade: func() error {
			calls++
			if failure {
				return errors.New("rejected candidate")
			}
			return nil
		}}
		for _, handle := range []http.HandlerFunc{s.handleUpgradePanel, s.handleUpstreamUpgrade} {
			w := httptest.NewRecorder()
			handle(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"provider_id":"control.cubexd"}`)))
			if w.Code != 200 || strings.Contains(w.Body.String(), "rejected candidate") != failure {
				t.Fatal(w.Body.String())
			}
		}
		if calls != 2 {
			t.Fatal("missing supervised upgrade")
		}
	}
}
