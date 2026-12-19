package panelapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRejectMalformedAndReplaceMetadata(t *testing.T) {
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{"module":"a","action":"run","args":{"n":1}}`, 400},
		{strings.Repeat("x", 1<<20+1), 413},
		{`{"module":"a","action":"run","_remoteIP":"spoof","_routeProtocol":"1","_page":"spoof"}`, 200},
	} {
		r := httptest.NewRequest("POST", "/api/do?page=real", strings.NewReader(tc.body))
		r.Header.Set("X-VG", "1")
		r.RemoteAddr = "192.0.2.1:3456"
		w := httptest.NewRecorder()
		called := false
		Serve(w, r, "do", true, func(ctx context.Context, b map[string]json.RawMessage) (any, error) {
			called = true
			if ctx != r.Context() || string(b["_remoteIP"]) != `"192.0.2.1"` || string(b["_routeProtocol"]) != `""` || string(b["_page"]) != `"real"` {
				t.Fatal(b)
			}
			return true, nil
		})
		if w.Code != tc.code || called != (tc.code == 200) || w.Result().Header.Get("Cache-Control") != "no-store" {
			t.Fatal(w.Code, called)
		}
	}
}

func TestDirectPeerMetadataCannotBeSuppliedByCaller(t *testing.T) {
	for _, header := range []string{"", "Forwarded", "X-Forwarded-For"} {
		req := httptest.NewRequest("POST", "/api/diag/core-pair", strings.NewReader(`{"action":"mine","_directIP":"spoof"}`))
		req.RemoteAddr = "192.0.2.1:12345"
		req.Header.Set("X-VG", "1")
		if header != "" {
			req.Header.Set(header, "192.0.2.1")
		}
		rec := httptest.NewRecorder()
		Serve(rec, req, "diag/core-pair", true, func(_ context.Context, b map[string]json.RawMessage) (any, error) {
			if (header == "" && string(b["_directIP"]) != `"192.0.2.1"`) || (header != "" && b["_directIP"] != nil) {
				t.Fatal("untrusted direct address")
			}
			return true, nil
		})
		if rec.Code != 200 {
			t.Fatal(rec.Code)
		}
	}
}
