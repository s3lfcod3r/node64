package cdn64

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ipv64net/node64/internal/notify"
)

// Login-Erkennung: Fehlversuche bei der Anmeldung eines Dienstes hinter PROXY64 (z. B. Immich, Jellyfin) erkennt
// PROXY64 an der Antwort des Ziels (Methode, Pfad, Status). Sie zaehlen wie die Fehlversuche der Zugriffslisten
// (einstellbar, Standard 10 in 5 Minuten: Sperre fuer diese Hosts) und gehen als fehlgeschlagene Anmeldung an
// Honeypot64 (Regel proxy64/auth, Sofort-Sperre fuer alle Hosts); ist die eigene Schwelle erreicht, loest die Meldung
// die Regel sofort aus. Der Dienst selbst muss dafuer nichts koennen.

const (
	setLoginWatch     = "cdn64.login_watch"
	loginWatchMax     = 50  // Regeln
	loginWatchNameMax = 64  // Zeichen
	loginWatchPathMax = 200 // Zeichen
	loginWatchHostMax = 20  // Namen je Regel
	loginFailsMin     = 2   // einstellbare Fehlversuche bis zur Sperre
	loginFailsMax     = 50

	loginNotifyEvery = 10 * time.Minute // hoechstens eine Benachrichtigung in diesem Abstand (Rest in der naechsten)
)

// LoginRule beschreibt, woran ein Fehlversuch zu erkennen ist.
type LoginRule struct {
	Name   string   `json:"name"`
	Hosts  []string `json:"hosts,omitempty"`  // Namen der Proxy-Hosts; leer = alle
	Method string   `json:"method,omitempty"` // z. B. POST; leer = jede
	Path   string   `json:"path"`             // genau; "*" am Ende = beginnt mit, "*" am Anfang = endet mit
	Status []int    `json:"status,omitempty"` // Antworten des Ziels, die als Fehlversuch zaehlen; leer = 401
}

// LoginWatch sind die Einstellungen der Login-Erkennung.
type LoginWatch struct {
	Enabled   bool        `json:"enabled"`
	ExemptLAN bool        `json:"exempt_lan"` // Heimnetz nie zaehlen
	Notify    bool        `json:"notify"`     // Benachrichtigung bei einer Sperre (gebuendelt, hoechstens alle 10 Minuten)
	MaxFails  int         `json:"max_fails"`  // Fehlversuche in 5 Minuten bis zur Sperre; 0 = wie die Zugriffslisten (10)
	Rules     []LoginRule `json:"rules"`
}

// loginPreset ist eine Vorlage fuer bekannte Dienste.
type loginPreset struct {
	ID   string
	Rule LoginRule
}

var loginPresets = []loginPreset{
	{"immich", LoginRule{Name: "Immich", Method: http.MethodPost, Path: "/api/auth/login", Status: []int{401}}},
	{"jellyfin", LoginRule{Name: "Jellyfin", Method: http.MethodPost, Path: "*/Users/AuthenticateByName", Status: []int{401}}},
	{"emby", LoginRule{Name: "Emby", Method: http.MethodPost, Path: "*/Users/AuthenticateByName", Status: []int{401}}},
}

func defaultLoginWatch() LoginWatch { return LoginWatch{ExemptLAN: true, Notify: true} }

var (
	errLoginRuleName   = errors.New("name required (max 64 characters)")
	errLoginRulePath   = errors.New("path must start with / or *, without spaces or ?, at most one * and 200 characters")
	errLoginRuleStatus = errors.New("status must be between 400 and 599")
	errLoginRuleMethod = errors.New("unknown method")
	errLoginRuleHosts  = errors.New("too many or invalid host names")
	errLoginRuleCount  = errors.New("too many rules (max 50)")
	errLoginMaxFails   = errors.New("failed attempts must be between 2 and 50")
)

var loginMethods = []string{"", http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// normalize prueft eine Regel und bringt sie in Form (Methode gross, Namen klein, Status sortiert).
func (r *LoginRule) normalize() error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len([]rune(r.Name)) > loginWatchNameMax {
		return errLoginRuleName
	}
	r.Method = strings.ToUpper(strings.TrimSpace(r.Method))
	if !slices.Contains(loginMethods, r.Method) {
		return errLoginRuleMethod
	}
	r.Path = strings.TrimSpace(r.Path)
	if len(r.Path) < 2 || len(r.Path) > loginWatchPathMax || (r.Path[0] != '/' && r.Path[0] != '*') ||
		strings.ContainsAny(r.Path, " ?#") || strings.Count(r.Path, "*") > 1 {
		return errLoginRulePath
	}
	if len(r.Status) == 0 {
		r.Status = []int{http.StatusUnauthorized}
	}
	for _, s := range r.Status {
		if s < 400 || s > 599 {
			return errLoginRuleStatus
		}
	}
	slices.Sort(r.Status)
	r.Status = slices.Compact(r.Status)
	hosts := r.Hosts[:0:0]
	for _, h := range r.Hosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" {
			continue
		}
		if len(h) > 253 || strings.ContainsAny(h, " /:") {
			return errLoginRuleHosts
		}
		if !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) > loginWatchHostMax {
		return errLoginRuleHosts
	}
	r.Hosts = hosts
	return nil
}

func (c *LoginWatch) normalize() error {
	if c.MaxFails != 0 && (c.MaxFails < loginFailsMin || c.MaxFails > loginFailsMax) {
		return errLoginMaxFails
	}
	if len(c.Rules) > loginWatchMax {
		return errLoginRuleCount
	}
	for i := range c.Rules {
		if err := c.Rules[i].normalize(); err != nil {
			return err
		}
	}
	return nil
}

// maxFails: Fehlversuche bis zur Sperre (eingestellt oder wie die Zugriffslisten).
func (c *LoginWatch) maxFails() int {
	if c.MaxFails > 0 {
		return c.MaxFails
	}
	return authFailMax
}

// MaxFailsShown fuer die Seite (Feld zeigt den wirksamen Wert).
func (c LoginWatch) MaxFailsShown() int { return c.maxFails() }

// forHost: gilt die Regel fuer einen Proxy-Host mit diesen Namen?
func (r *LoginRule) forHost(names []string) bool {
	if len(r.Hosts) == 0 {
		return true
	}
	for _, n := range names {
		if slices.Contains(r.Hosts, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// pathMatch vergleicht ohne Gross-/Kleinschreibung (Jellyfin/Emby nehmen beides an).
func (r *LoginRule) pathMatch(p string) bool {
	switch {
	case strings.HasSuffix(r.Path, "*"):
		pre := strings.TrimSuffix(r.Path, "*")
		return len(p) >= len(pre) && strings.EqualFold(p[:len(pre)], pre)
	case strings.HasPrefix(r.Path, "*"):
		suf := strings.TrimPrefix(r.Path, "*")
		return len(p) >= len(suf) && strings.EqualFold(p[len(p)-len(suf):], suf)
	}
	return strings.EqualFold(p, r.Path)
}

// match: ist diese Antwort ein Fehlversuch nach der Regel?
func (r *LoginRule) match(names []string, method, path string, status int) bool {
	return (r.Method == "" || r.Method == method) && slices.Contains(r.Status, status) && r.forHost(names) && r.pathMatch(path)
}

// loginState haelt die Einstellungen fuer die schnelle Pruefung je Anfrage.
type loginState struct {
	cfg     atomic.Pointer[LoginWatch]
	counted atomic.Int64 // erkannte Fehlversuche seit dem Start
	blocked atomic.Int64 // dadurch gesperrte Adressen seit dem Start

	now        func() time.Time // Uhr (Tests)
	mu         sync.Mutex
	lastNotify time.Time
	pending    int // Sperren seit der letzten Benachrichtigung, die nicht gemeldet wurden
}

// notifyDue: eine Benachrichtigung darf raus (true, mit der Zahl der zurueckgehaltenen), sonst wird gezaehlt.
func (s *loginState) notifyDue() (bool, int) {
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lastNotify.IsZero() && now.Sub(s.lastNotify) < loginNotifyEvery {
		s.pending++
		return false, 0
	}
	n := s.pending
	s.lastNotify, s.pending = now, 0
	return true, n
}

// lwNotify meldet eine Sperre (Art "Angriff auf die Anmeldung", wie die Ueberwachung der Node64-Anmeldung).
func (m *Module) lwNotify(rule, host string, client netip.Addr, maxFails int) {
	send := m.online.notify
	if send == nil {
		return
	}
	ok, held := m.lw.notifyDue()
	if !ok {
		return
	}
	msg := client.Unmap().String() + " → " + host + ": " + strconv.Itoa(maxFails) + " / " + strconv.Itoa(int(authFailWindow.Minutes())) +
		" min, 429 " + strconv.Itoa(int(authBlockFor.Minutes())) + " min"
	if held > 0 {
		msg += " (+" + strconv.Itoa(held) + ")"
	}
	now := time.Now()
	send(notify.Alert{EventID: "cdn64-login-" + strconv.FormatInt(now.UnixNano(), 36), Kind: notify.KindHoneypotLogin, Time: now.UTC(),
		Check: notify.CheckInfo{Name: rule + " (" + host + ")", NotifyDown: true, NotifyUp: true, Local: true}, Message: msg})
}

func (m *Module) lwLoad(ctx context.Context) LoginWatch {
	c := defaultLoginWatch()
	if v := m.core.SettingOr(ctx, setLoginWatch, ""); v != "" {
		_ = json.Unmarshal([]byte(v), &c)
		if c.normalize() != nil {
			c = defaultLoginWatch()
		}
	}
	m.lw.cfg.Store(&c)
	return c
}

func (m *Module) lwSave(ctx context.Context, c LoginWatch) error {
	if err := c.normalize(); err != nil {
		return err
	}
	b, _ := json.Marshal(c)
	if err := m.core.SetSetting(ctx, setLoginWatch, string(b)); err != nil {
		return err
	}
	m.lw.cfg.Store(&c)
	return nil
}

func (m *Module) lwSettings() LoginWatch {
	if p := m.lw.cfg.Load(); p != nil {
		return *p
	}
	return defaultLoginWatch()
}

// lwCovers: beobachtet die Login-Erkennung diesen Host (dann gilt ihre Sperre auch hier)?
func (m *Module) lwCovers(names []string) bool {
	p := m.lw.cfg.Load()
	if p == nil || !p.Enabled {
		return false
	}
	for i := range p.Rules {
		if p.Rules[i].forHost(names) {
			return true
		}
	}
	return false
}

// lwExempt: Heimnetz (falls eingestellt), Freigabeliste und vertrauenswuerdige Proxys zaehlen nie.
func (m *Module) lwExempt(c *LoginWatch, ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ex := m.lim.exempt.Load(); ex != nil {
		for _, p := range *ex {
			if p.Contains(ip) {
				return true
			}
		}
	}
	return c.ExemptLAN && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}

// lwObserve prueft die Antwort des Ziels; true = Fehlversuch erkannt (gezaehlt und fuer Honeypot64 markiert).
func (m *Module) lwObserve(r *http.Request, names []string, client netip.Addr, status int) bool {
	p := m.lw.cfg.Load()
	if p == nil || !p.Enabled || status < 400 || m.lwExempt(p, client) {
		return false
	}
	hit := ""
	for i := range p.Rules {
		if p.Rules[i].match(names, r.Method, r.URL.Path, status) {
			hit = p.Rules[i].Name
			break
		}
	}
	if hit == "" {
		return false
	}
	setAuthFail(r)
	m.lw.counted.Add(1)
	if m.authFail.failedMax(client, p.maxFails()) {
		setAuthBan(r)
		m.lw.blocked.Add(1)
		host := hostOnly(r.Host)
		if host == "" && len(names) > 0 {
			host = names[0]
		}
		m.log.Warn("login watch: too many failed logins, ip blocked", "rule", hit, "host", host, "ip", client,
			"minutes", int(authBlockFor.Minutes()))
		if m.g.Audit != nil {
			m.g.Audit(r, "cdn64.login_watch.blocked", host, "ip="+client.String()+" rule="+hit)
		}
		if p.Notify {
			m.lwNotify(hit, host, client, p.maxFails())
		}
	}
	return true
}

// lwStatusList liest Statuscodes aus einem Formularfeld ("401, 403").
func lwStatusList(s string) ([]int, bool) {
	var out []int
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}
