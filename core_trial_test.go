package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTrialPanel(t *testing.T) {
	setup(t)
	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "1")
	t.Setenv("VPNGUARD_LOCAL_AUTH", "")
	h := authTestHandler(t, map[string]string{"web.token": "admin", "remote.token": "other"})
	for _, tc := range []struct {
		method, token, header string
		code                  int
	}{
		{"POST", "", "1", 401}, {"POST", "other", "1", 401}, {"GET", "admin", "1", 403}, {"POST", "admin", "", 403}, {"POST", "admin", "1", 200},
	} {
		r := httptest.NewRequest(tc.method, "/api/support/core-trial", strings.NewReader(`{"confirm":"isolated"}`))
		r.RemoteAddr = "127.0.0.1:1111"
		r.Header.Set("X-VG", tc.header)
		r.Header.Set("X-VG-Token", tc.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code || w.Code == 200 && !strings.Contains(w.Body.String(), `"error"`) {
			t.Fatalf("%+v %d %s", tc, w.Code, w.Body.String())
		}
	}
	if _, err := supportRead(t.Context(), "core-trial"); err == nil {
		t.Fatal("remote trial launch allowed")
	}
	for _, ttl := range []int{1, 6, 24} {
		for _, consent := range []string{"linux-login", "run-diagnostics", "read-report"} {
			a, err := directDiagnosticsAccess("openssh", consent, ttl)
			if (err == nil) != (ttl == 1 && consent == "linux-login") || a.Read != nil || a.Check != nil {
				t.Fatal(ttl, consent)
			}
		}
	}
}
func TestTrialInventory(t *testing.T) {
	v := trialPolicy(Routes{Profiles: []Profile{{Name: "SECRET", Rules: []Rule{{Preset: "SECRET", Exit: "other"}, {Exit: "direct", Last: true}, {Exit: "disabled", Disabled: true}}}}, Clients: map[string]string{"SECRET": "SECRET"}})
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "SECRET") || v.Rules != 2 || strings.Join(v.Review, ",") != "exits,selectors" {
		t.Fatal(string(b))
	}
	if trialSnapshot().ActivationAllowed {
		t.Fatal("unexpected migration")
	}
}
func TestTrialVerification(t *testing.T) {
	a := trialAsset{3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
	for s, expect := range map[string]string{"abc": "", "a": "download", "abcd": "checksum", "xyz": "checksum"} {
		f, e := os.CreateTemp(t.TempDir(), "trial")
		if e != nil {
			t.Fatal(e)
		}
		if got := verifyTrialArchive(f, strings.NewReader(s), a); got != expect {
			t.Fatal(s, got)
		}
		f.Close()
	}
	for _, url := range []string{"http://github.com/", "https://localhost/", "https://github.com.invalid/", "https://user@github.com/"} {
		if trialDownloadRedirect(httptest.NewRequest("GET", url, nil), nil) == nil {
			t.Fatal(url)
		}
	}
	for _, s := range []string{"passed", "unexpected", "passed\nextra"} {
		if trialOutcome(s, errors.New("error")) != "isolation" {
			t.Fatal(s)
		}
	}
}
func TestTrialHosted(t *testing.T) {
	if os.Getenv("VG200_HOSTED_TRIAL") != "1" {
		t.Skip("opt-in disposable runner")
	}
	ctx, stop := context.WithTimeout(t.Context(), 4*time.Minute)
	defer stop()
	if s := executeCoreTrial(ctx); s != "passed" {
		t.Fatalf("isolated trial failed at %s", s)
	}
}
