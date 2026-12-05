package cdn64

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/hpbridge"
	"github.com/ipv64net/node64/internal/notify"
)

// Benachrichtigung: hoechstens eine je loginNotifyEvery, die zurueckgehaltenen zaehlen in der naechsten mit.
func TestLoginWatchNotifyDue(t *testing.T) {
	now := time.Date(2026, 11, 28, 1, 0, 0, 0, time.UTC)
	s := &loginState{now: func() time.Time { return now }}
	if ok, n := s.notifyDue(); !ok || n != 0 {
		t.Fatal("first notification must go out")
	}
	for range 3 {
		now = now.Add(time.Minute)
		if ok, _ := s.notifyDue(); ok {
			t.Fatal("within 10 minutes: held back")
		}
	}
	now = now.Add(loginNotifyEvery)
	if ok, n := s.notifyDue(); !ok || n != 3 {
		t.Fatalf("after the pause: out with 3 held back, got %v %d", ok, n)
	}
}

// Regeln: Pruefung, Form und Vergleich von Methode, Pfad, Status und Host.
func TestLoginRuleNormalizeMatch(t *testing.T) {
	r := LoginRule{Name: " Immich ", Method: "post", Path: "/api/auth/login", Hosts: []string{"Foto.Example.", "foto.example", ""}}
	if err := r.normalize(); err != nil {
		t.Fatal(err)
	}
	if r.Name != "Immich" || r.Method != "POST" || len(r.Status) != 1 || r.Status[0] != 401 || len(r.Hosts) != 1 || r.Hosts[0] != "foto.example" {
		t.Fatalf("normalized: %+v", r)
	}
	names := []string{"foto.example"}
	if !r.match(names, "POST", "/API/auth/login", 401) {
		t.Fatal("must match (case-insensitive path)")
	}
	for _, c := range []struct {
		names  []string
		method string
		path   string
		status int
	}{
		{names, "GET", "/api/auth/login", 401},
		{names, "POST", "/api/auth/login", 200},
		{names, "POST", "/api/auth/login/x", 401},
		{[]string{"andere.example"}, "POST", "/api/auth/login", 401},
	} {
		if r.match(c.names, c.method, c.path, c.status) {
			t.Fatalf("must not match: %+v", c)
		}
	}
	suf := LoginRule{Name: "Emby", Path: "*/Users/AuthenticateByName", Status: []int{401, 401, 403}}
	if err := suf.normalize(); err != nil || len(suf.Status) != 2 {
		t.Fatalf("suffix rule: %v %+v", err, suf)
	}
	if !suf.match(nil, "POST", "/emby/users/authenticatebyname", 403) || !suf.match(nil, "GET", "/Users/AuthenticateByName", 401) {
		t.Fatal("suffix rule must match any host and method")
	}
	pre := LoginRule{Name: "App", Path: "/login*"}
	if err := pre.normalize(); err != nil || !pre.match(nil, "POST", "/login/form", 401) || pre.match(nil, "POST", "/x/login", 401) {
		t.Fatalf("prefix rule: %v", err)
	}
	for _, bad := range []LoginRule{
		{Name: "", Path: "/x"},
		{Name: strings.Repeat("n", 65), Path: "/x"},
		{Name: "a", Path: "x"},
		{Name: "a", Path: "/x?y=1"},
		{Name: "a", Path: "*/a*"},
		{Name: "a", Path: "/x", Status: []int{200}},
		{Name: "a", Path: "/x", Method: "HEAD"},
		{Name: "a", Path: "/x", Hosts: []string{"a b"}},
	} {
		if err := bad.normalize(); err == nil {
			t.Fatalf("must be refused: %+v", bad)
		}
	}
	if s, ok := lwStatusList("401, 403;400"); !ok || len(s) != 3 {
		t.Fatalf("status list: %v %v", s, ok)
	}
	if _, ok := lwStatusList("401,abc"); ok {
		t.Fatal("status list with text must fail")
	}
}

// Ablauf: Fehlversuche beim Ziel zaehlen, Sperre nach 10, Meldung an Honeypot64, Heimnetz-Ausnahme, Abschalten.
func TestLoginWatchBlocks(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/auth/login" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "app")
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	bport, _ := strconv.Atoi(bu.Port())
	certPEM, keyPEM := selfSigned(t, "foto.test")
	if _, err := e.crt.Upload(ctx, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	e.enable(t)
	h := newHost()
	h.Names, h.TargetHost, h.TargetPort = []string{"foto.test"}, "127.0.0.1", bport
	if err := e.m.saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var fails, bans int
	hpbridge.SetAccessSink(func(a hpbridge.Access) {
		mu.Lock()
		if a.AuthFail {
			fails++
		}
		if a.AuthBan {
			bans++
		}
		mu.Unlock()
	})
	t.Cleanup(func() { hpbridge.SetAccessSink(nil) })
	var alerts []notify.Alert
	e.m.SetNotifier(func(a notify.Alert) { mu.Lock(); alerts = append(alerts, a); mu.Unlock() })
	if err := e.m.hpSave(ctx, HoneypotSettings{Access: true}); err != nil {
		t.Fatal(err)
	}
	c := e.client(false)
	login := func() int {
		code, _, _ := do(t, c, "POST", "https://foto.test/api/auth/login")
		return code
	}

	// aus: nichts gezaehlt
	for range 12 {
		if code := login(); code != http.StatusUnauthorized {
			t.Fatalf("off: %d", code)
		}
	}
	rule := LoginRule{Name: "Immich", Method: "POST", Path: "/api/auth/login"}
	// an, Heimnetz ausgenommen (der Test kommt von 127.0.0.1): weiter nichts gezaehlt
	if err := e.m.lwSave(ctx, LoginWatch{Enabled: true, ExemptLAN: true, Rules: []LoginRule{rule}}); err != nil {
		t.Fatal(err)
	}
	for range 12 {
		if code := login(); code != http.StatusUnauthorized {
			t.Fatalf("lan exempt: %d", code)
		}
	}
	if e.m.lw.counted.Load() != 0 {
		t.Fatal("home network must not be counted")
	}
	// ohne Ausnahme: 10 Fehlversuche, dann 429 fuer diesen Host
	if err := e.m.lwSave(ctx, LoginWatch{Enabled: true, Notify: true, Rules: []LoginRule{rule}}); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		if code := login(); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, code)
		}
	}
	if code := login(); code != http.StatusTooManyRequests {
		t.Fatalf("after 10 failed logins: %d", code)
	}
	if code, _, _ := do(t, c, "GET", "https://foto.test/"); code != http.StatusTooManyRequests {
		t.Fatalf("whole host blocked: %d", code)
	}
	if e.m.lw.counted.Load() != 10 || e.m.lw.blocked.Load() != 1 {
		t.Fatalf("counters: %d %d", e.m.lw.counted.Load(), e.m.lw.blocked.Load())
	}
	mu.Lock()
	if fails != 10 || bans != 1 {
		t.Fatalf("honeypot must get 10 failed logins (last one with ban), got %d / %d", fails, bans)
	}
	if len(alerts) != 1 || alerts[0].Kind != notify.KindHoneypotLogin || alerts[0].Check.Name != "Immich (foto.test)" ||
		!strings.Contains(alerts[0].Message, "127.0.0.1 → foto.test") {
		t.Fatalf("one notification per block: %+v", alerts)
	}
	mu.Unlock()
	// Login-Erkennung aus: die Sperre gilt hier nicht mehr
	if err := e.m.lwSave(ctx, LoginWatch{Rules: []LoginRule{rule}}); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := do(t, c, "GET", "https://foto.test/"); code != http.StatusOK || body != "app" {
		t.Fatalf("off again: %d %q", code, body)
	}
	if got := e.m.lwLoad(ctx); got.Enabled || len(got.Rules) != 1 || got.Rules[0].Status[0] != 401 {
		t.Fatalf("stored: %+v", got)
	}

	// eigene Schwelle: 5 Fehlversuche, dann 429
	if err := e.m.lwSave(ctx, LoginWatch{Enabled: true, MaxFails: 1, Rules: []LoginRule{rule}}); err != errLoginMaxFails {
		t.Fatalf("max_fails 1 must be refused: %v", err)
	}
	if err := e.m.lwSave(ctx, LoginWatch{Enabled: true, MaxFails: 51, Rules: []LoginRule{rule}}); err != errLoginMaxFails {
		t.Fatalf("max_fails 51 must be refused: %v", err)
	}
	e.m.authFail.unban(netip.MustParseAddr("127.0.0.1"))
	if err := e.m.lwSave(ctx, LoginWatch{Enabled: true, MaxFails: 5, Rules: []LoginRule{rule}}); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if code := login(); code != http.StatusUnauthorized {
			t.Fatalf("max 5, attempt %d: %d", i+1, code)
		}
	}
	if code := login(); code != http.StatusTooManyRequests {
		t.Fatalf("after 5 failed logins: %d", code)
	}
	mu.Lock()
	if bans != 2 {
		t.Fatalf("second ban must be reported to the honeypot, got %d", bans)
	}
	mu.Unlock()
	if got := e.m.lwLoad(ctx); got.MaxFails != 5 || got.MaxFailsShown() != 5 {
		t.Fatalf("stored max_fails: %+v", got)
	}
	if (LoginWatch{}).MaxFailsShown() != authFailMax {
		t.Fatal("default must stay 10")
	}
}
