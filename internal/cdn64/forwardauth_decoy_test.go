package cdn64

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ipv64net/node64/internal/hpbridge"
)

// TestForwardAuthDecoy: Dienst prueft nur "echter Link?" - echt geht ans Ziel, alles andere an den Koeder (ohne
// Koeder neutrale 404), nie die Antwort des Dienstes; ist der Dienst weg, 502 statt Koeder (sonst landeten bei einem
// Neustart des Dienstes echte Besucher im Honeypot).
func TestForwardAuthDecoy(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("X-Forwarded-Uri"), "/app/echt/") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("X-Verraeter", "geheim")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "nicht echt")
	}))
	t.Cleanup(gate.Close)
	port := headerBackend(t)
	a := &AccessList{Name: "Pruefdienst", Auth: AuthCustom, Forward: ForwardAuth{Address: gate.URL + "/check", Decoy: true}}
	if err := e.m.saveAccessList(ctx, a, nil); err != nil {
		t.Fatal(err)
	}
	if !a.Forward.Decoy {
		t.Fatal("decoy lost on save")
	}
	h := newHost()
	h.Names, h.TargetHost, h.TargetPort, h.CertID, h.AccessListID = []string{"gate.test"}, "127.0.0.1", port, CertNone, a.ID
	if err := e.m.saveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	c := e.client(false)

	// ohne laufenden Koeder: neutrale 404, nichts vom Dienst
	code, body, hdr := do(t, c, "GET", "http://gate.test/")
	if code != http.StatusNotFound || strings.Contains(body, "nicht echt") || hdr.Get("X-Verraeter") != "" {
		t.Fatalf("no decoy: %d %q %v", code, body, hdr)
	}

	var seen []string // Pfade, die beim Koeder ankamen (Protokoll)
	hpbridge.SetDecoy(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		if r.URL.Path != "/" && r.URL.Path != "/wp-login.php" { // wie der echte Koeder: unbekannt = 404
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "koeder "+r.URL.Path)
	}))
	t.Cleanup(func() { hpbridge.SetDecoy(nil) })
	if m := e.m; m.hpDecoyActive() {
		t.Fatal("global decoy switch must stay off for this test")
	}

	// echter Link: ans Ziel
	if code, got, _ := getJSON(t, c, "http://gate.test/app/echt/index.html"); code != 200 || got == nil {
		t.Fatalf("genuine: %d %v", code, got)
	}
	// Startseite und bekannte Fallen: Seite des Koeders, ohne Spur des Dienstes
	for _, p := range []string{"/", "/wp-login.php"} {
		code, body, hdr := do(t, c, "GET", "http://gate.test"+p)
		if code != 200 || body != "koeder "+p || hdr.Get("X-Verraeter") != "" {
			t.Fatalf("%s: %d %q %v", p, code, body, hdr)
		}
	}
	// unbekannte Adressen: Koeder sieht sie (Protokoll), der Besucher wird auf die Startseite des Koeders umgeleitet
	for _, p := range []string{"/docs", "/app/falsch/index.html", "/dgdsffds"} {
		seen = nil
		code, _, hdr := do(t, c, "GET", "http://gate.test"+p)
		if code != http.StatusFound || hdr.Get("Location") != "/" || hdr.Get("X-Verraeter") != "" {
			t.Fatalf("%s: %d %q", p, code, hdr.Get("Location"))
		}
		if len(seen) != 1 || seen[0] != "GET "+p {
			t.Fatalf("%s: decoy saw %v", p, seen)
		}
	}
	// POST (z. B. Anmeldung) geht ohne Umleitung an den Koeder
	seen = nil
	if code, _, _ := do(t, c, "POST", "http://gate.test/login"); code != http.StatusNotFound || len(seen) != 1 || seen[0] != "POST /login" {
		t.Fatalf("post: %d %v", code, seen)
	}
	// Dienst nicht erreichbar: 502, nicht der Koeder
	gate.Close()
	if code, body, _ := do(t, c, "GET", "http://gate.test/app/echt/index.html"); code != http.StatusBadGateway || strings.HasPrefix(body, "koeder") {
		t.Fatalf("service down: %d %q", code, body)
	}
}
