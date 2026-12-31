package support

import (
	_ "embed"
	"net/http"
)

//go:embed reachability.html
var reachabilityPage string

func (s *Session) CheckPort() int {
	if s.direct == nil {
		return 0
	}
	return s.direct.checkPort
}

func (s *Session) CheckURL() string {
	if s.direct == nil {
		return ""
	}
	return s.direct.checkURL
}

// Only the literal root is public. Do not echo request values or collect a report.
func (s *Session) serveCheck(w http.ResponseWriter, r *http.Request) {
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.RequestURI != "/" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !s.allowed() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if s.DirectMode() == "probe" && s.direct.route != nil {
		s.direct.route.requests.Add(1)
	}
	s.audit("HTTP check")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(reachabilityPage))
	}
}
