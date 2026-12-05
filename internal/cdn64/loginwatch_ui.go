package cdn64

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Karte "Login-Erkennung" auf dem Reiter Sicherheit und API dazu.

type loginPresetView struct {
	ID   string    `json:"id"`
	Rule LoginRule `json:"rule"`
}

type loginWatchView struct {
	Settings LoginWatch        `json:"settings"`
	Presets  []loginPresetView `json:"presets"`
	Hosts    []string          `json:"-"`       // Namen der Proxy-Hosts (Auswahlhilfe im Formular)
	Counted  int64             `json:"counted"` // erkannte Fehlversuche seit dem Start
	Blocked  int64             `json:"blocked"` // dadurch gesperrte Adressen seit dem Start
	Access   bool              `json:"access"`  // Zugriffe gehen an Honeypot64 (dann auch Sperre fuer alle Hosts)
}

func (m *Module) lwView(ctx context.Context) loginWatchView {
	v := loginWatchView{Settings: m.lwSettings(), Counted: m.lw.counted.Load(), Blocked: m.lw.blocked.Load(), Access: m.hpSettings().Access}
	for _, p := range loginPresets {
		v.Presets = append(v.Presets, loginPresetView{ID: p.ID, Rule: p.Rule})
	}
	if list, err := m.hosts(ctx); err == nil {
		for _, h := range list {
			for _, n := range h.Names {
				if !strings.HasPrefix(n, "*") && !slices.Contains(v.Hosts, n) {
					v.Hosts = append(v.Hosts, n)
				}
			}
		}
		slices.Sort(v.Hosts)
	}
	return v
}

// lwErrKeys: Texte der Pruefung fuer die Seite (die API meldet sie englisch).
var lwErrKeys = map[error]string{errLoginRuleName: "err_name", errLoginRulePath: "err_path", errLoginRuleStatus: "err_status",
	errLoginRuleMethod: "err_method", errLoginRuleHosts: "err_hosts", errLoginRuleCount: "err_count", errLoginMaxFails: "err_max_fails"}

func lwAudit(c LoginWatch) string {
	if !c.Enabled {
		return "off"
	}
	names := make([]string, 0, len(c.Rules))
	for _, r := range c.Rules {
		names = append(names, r.Name)
	}
	return "rules=" + strings.Join(names, ",") + " lan=" + strconv.FormatBool(c.ExemptLAN) + " notify=" + strconv.FormatBool(c.Notify) + " max=" + strconv.Itoa(c.maxFails())
}

func (m *Module) lwFlashSaved(w http.ResponseWriter, r *http.Request, c LoginWatch, err error) {
	if err != nil {
		msg := err.Error()
		if k, ok := lwErrKeys[err]; ok {
			msg = m.g.T(r, "cdn64.lw."+k)
		}
		m.g.Flash(w, r, "danger", m.g.T(r, "cdn64.lw.err", "err", msg))
	} else {
		m.g.Audit(r, "cdn64.login_watch", lwAudit(c), "")
		m.g.Flash(w, r, "success", m.g.T(r, "cdn64.lw.saved"))
	}
	http.Redirect(w, r, "/cdn64/security#login-watch", http.StatusSeeOther)
}

// pageLoginWatchSave: Schalter (Regeln bleiben).
func (m *Module) pageLoginWatchSave(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	c := m.lwSettings()
	c.Enabled, c.ExemptLAN, c.Notify = r.PostFormValue("lw_enabled") == "on", r.PostFormValue("lw_exempt_lan") == "on", r.PostFormValue("lw_notify") == "on"
	if v := strings.TrimSpace(r.PostFormValue("lw_max_fails")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			m.lwFlashSaved(w, r, c, errLoginMaxFails)
			return
		}
		c.MaxFails = n
	}
	m.lwFlashSaved(w, r, c, m.lwSave(r.Context(), c))
}

// pageLoginWatchAdd: eigene Regel oder Vorlage hinzufuegen.
func (m *Module) pageLoginWatchAdd(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	c := m.lwSettings()
	var rule LoginRule
	if id := r.PostFormValue("preset"); id != "" {
		i := slices.IndexFunc(loginPresets, func(p loginPreset) bool { return p.ID == id })
		if i < 0 {
			http.Redirect(w, r, "/cdn64/security#login-watch", http.StatusSeeOther)
			return
		}
		rule = loginPresets[i].Rule
		rule.Status = slices.Clone(rule.Status)
	} else {
		st, ok := lwStatusList(r.PostFormValue("lw_status"))
		if !ok {
			m.lwFlashSaved(w, r, c, errLoginRuleStatus)
			return
		}
		rule = LoginRule{Name: r.PostFormValue("lw_name"), Method: r.PostFormValue("lw_method"), Path: r.PostFormValue("lw_path"), Status: st,
			Hosts: strings.FieldsFunc(r.PostFormValue("lw_hosts"), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })}
	}
	if h := strings.TrimSpace(r.PostFormValue("lw_preset_host")); h != "" && r.PostFormValue("preset") != "" {
		rule.Hosts = []string{h}
	}
	c.Rules = append(slices.Clone(c.Rules), rule)
	c.Enabled = true // wer eine Regel anlegt, will sie auch nutzen
	m.lwFlashSaved(w, r, c, m.lwSave(r.Context(), c))
}

// pageLoginWatchDelete: Regel entfernen (Index aus der Liste der Seite).
func (m *Module) pageLoginWatchDelete(w http.ResponseWriter, r *http.Request) {
	c := m.lwSettings()
	i, err := strconv.Atoi(r.PostFormValue("idx"))
	if err != nil || i < 0 || i >= len(c.Rules) || c.Rules[i].Name != r.PostFormValue("name") { // Liste veraltet
		http.Redirect(w, r, "/cdn64/security#login-watch", http.StatusSeeOther)
		return
	}
	c.Rules = slices.Delete(slices.Clone(c.Rules), i, i+1)
	m.lwFlashSaved(w, r, c, m.lwSave(r.Context(), c))
}

func (m *Module) apiLoginWatchGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, m.lwView(r.Context()))
}

// apiLoginWatchPut: fehlende Felder bleiben; "rules" ersetzt die ganze Liste.
func (m *Module) apiLoginWatchPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled   *bool        `json:"enabled"`
		ExemptLAN *bool        `json:"exempt_lan"`
		Notify    *bool        `json:"notify"`
		MaxFails  *int         `json:"max_fails"`
		Rules     *[]LoginRule `json:"rules"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	c := m.lwSettings()
	if in.Enabled != nil {
		c.Enabled = *in.Enabled
	}
	if in.ExemptLAN != nil {
		c.ExemptLAN = *in.ExemptLAN
	}
	if in.Notify != nil {
		c.Notify = *in.Notify
	}
	if in.MaxFails != nil {
		c.MaxFails = *in.MaxFails
	}
	if in.Rules != nil {
		c.Rules = *in.Rules
	}
	if err := m.lwSave(r.Context(), c); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	m.g.Audit(r, "cdn64.login_watch", lwAudit(c), "")
	writeJSON(w, http.StatusOK, m.lwView(r.Context()))
}
