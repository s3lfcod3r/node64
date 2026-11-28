package cdn64

import (
	"context"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/geoip"
	"github.com/ipv64net/node64/internal/module"
)

// Alle Sperren einer Adresse an einer Stelle (Dashboard-Kachel „Gesperrte IPs“, API /api/cdn64/blocked): Sperren
// des Honeypots (PROXY64-Sperrliste, auch Wiederholungstaeter), der Login-Erkennung bzw. Fehlversuche beim
// Zugangsschutz (15 Minuten) und der Anfragen-Bremse. Entsperren hebt alle drei fuer die Adresse auf - fuer den
// Fall, dass man sich selbst oder Bekannte unterwegs ausgesperrt hat. Sperrlisten (z. B. v64) und Laendersperren
// sind keine Sperren einer Adresse und bleiben, wie sie sind.

// Arten einer Sperre.
const (
	blockHoneypot = "honeypot" // Honeypot64 / PROXY64 (Sperrliste)
	blockLogin    = "login"    // zu viele Fehlversuche beim Anmelden
	blockLimit    = "limit"    // Anfragen-Bremse
)

// BlockedIP ist eine gesperrte Adresse mit allen Sperren.
type BlockedIP struct {
	IP      string    `json:"ip"`
	Country string    `json:"country,omitempty"` // Laendercode (leer = unbekannt)
	Flag    string    `json:"flag,omitempty"`
	Kinds   []string  `json:"kinds"`            // honeypot, login, limit
	Reason  string    `json:"reason,omitempty"` // Grund der Honeypot-Sperre
	Repeat  bool      `json:"repeat"`           // Wiederholungstaeter (laengere Sperre)
	Since   time.Time `json:"since,omitzero"`
	Until   time.Time `json:"until"` // spaetestes Ende aller Sperren
}

// blockedList: alle gesperrten Adressen, neueste zuerst.
func (m *Module) blockedList() []BlockedIP {
	by := map[string]*BlockedIP{}
	get := func(ip string) *BlockedIP {
		if b, ok := by[ip]; ok {
			return b
		}
		b := &BlockedIP{IP: ip}
		by[ip] = b
		return b
	}
	add := func(b *BlockedIP, kind string, until time.Time) {
		b.Kinds = append(b.Kinds, kind)
		if until.After(b.Until) {
			b.Until = until
		}
	}
	for _, h := range m.hpList() {
		b := get(h.IP)
		b.Reason, b.Since = strings.TrimSuffix(h.Reason, hpRepeatSuffix), h.Since
		b.Repeat = strings.HasSuffix(h.Reason, hpRepeatSuffix)
		add(b, blockHoneypot, h.Until)
	}
	if m.authFail != nil {
		for k, until := range m.authFail.bans() {
			add(get(limShow(k)), blockLogin, until)
		}
	}
	if m.lim != nil {
		for _, l := range m.lim.banList() {
			add(get(l.IP), blockLimit, l.Until)
		}
	}
	out := make([]BlockedIP, 0, len(by))
	for _, b := range by {
		if a, err := blockedAddr(b.IP); err == nil {
			if cc, ok := geoip.Lookup(a); ok && cc != "" {
				b.Country, b.Flag = cc, geoip.Flag(cc)
			}
		}
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool {
		si, sj := out[i].Since, out[j].Since
		if si.IsZero() {
			si = out[i].Until
		}
		if sj.IsZero() {
			sj = out[j].Until
		}
		return si.After(sj)
	})
	return out
}

// blockedAddr liest eine Adresse oder ein Netz (/64) aus der Liste.
func blockedAddr(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr(), nil
	}
	return netip.ParseAddr(s)
}

// blockedRelease hebt alle Sperren einer Adresse auf; Rueckgabe: aufgehobene Arten (leer = nicht gesperrt).
func (m *Module) blockedRelease(s string) []string {
	a, err := blockedAddr(s)
	if err != nil {
		return nil
	}
	var done []string
	if m.hpUnblock(a.String()) {
		done = append(done, blockHoneypot)
	}
	if m.authFail != nil && m.authFail.unban(a) {
		done = append(done, blockLogin)
	}
	if m.lim != nil && m.lim.unban(a.String()) {
		done = append(done, blockLimit)
	}
	return done
}

func (m *Module) apiBlockedGet(w http.ResponseWriter, r *http.Request) {
	you := ""
	if m.g.ClientIP != nil {
		if a, err := netip.ParseAddr(m.g.ClientIP(r)); err == nil {
			you = limShow(limKey(a))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": m.blockedList(), "you": you})
}

func (m *Module) apiBlockedRelease(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	done := m.blockedRelease(ip)
	if len(done) == 0 {
		writeErr(w, http.StatusNotFound, "not blocked")
		return
	}
	m.g.Audit(r, "cdn64.blocked.release", ip, "kinds="+strings.Join(done, ","))
	writeJSON(w, http.StatusOK, map[string]any{"ip": ip, "released": done})
}

// Widgets liefert die Kachel „Gesperrte IPs“ fuer das Dashboard (Inhalt laedt dash-blocks.js).
func (m *Module) Widgets(_ context.Context, _ string) []module.Widget {
	return []module.Widget{{ID: "cdn64_blocked", TitleKey: "cdn64.dash.blocked_title", Icon: "bi-shield-lock", Path: "/cdn64/access#sperrliste",
		Template: "cdn64_dash_blocked", Script: "dash-blocks.js", W: 6, H: 0}}
}
