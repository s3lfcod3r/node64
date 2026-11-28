package web

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"

	"github.com/ipv64net/node64/internal/module"
)

// Dashboard nach Wunsch: Jeder Benutzer waehlt, welche Kacheln er sieht, in welcher Reihenfolge, wie breit und wie
// hoch. Das Raster hat 12 Spalten und Zeilen fester Hoehe (Einstellung je Benutzer, dashboard_prefs.go); eine Kachel
// belegt W Spalten und H Zeilen (H = 0: so hoch wie ihr Inhalt). Gespeichert wird je Benutzer unter
// dashboard.layout.<id> (Kennung, Groesse, Breite, Hoehe, ausgeblendet); neue Kacheln (z. B. ein spaeter
// eingeschaltetes Modul) erscheinen hinten mit ihrer Voreinstellung. Die alte Groesse (s/m/l/xl) bleibt fuer
// gespeicherte Anordnungen und API-Clients gueltig; sie wird aus der Breite abgeleitet.

const settingDashLayout = "dashboard.layout."

// Breiten der alten Groessen in Spalten (von 12): s = vier je Zeile, m = drei, l = zwei, xl = ganze Breite.
var dashCols = map[string]int{"s": 3, "m": 4, "l": 6, "xl": 12}

// Grenzen des Rasters: Breite 1-12 Spalten, Hoehe 0 (nach Inhalt) bis dashMaxH Zeilen.
const (
	dashGridCols = 12
	dashMaxH     = 30
)

var dashIDRe = regexp.MustCompile(`^[a-z0-9_]{1,20}(:[a-z0-9_]{1,40})?$`)

// dashSizeOf: alte Groesse zur Breite (fuer gespeicherte Anordnungen und API-Clients).
func dashSizeOf(w int) string {
	switch {
	case w <= 3:
		return "s"
	case w <= 4:
		return "m"
	case w <= 6:
		return "l"
	}
	return "xl"
}

// dashItem ist eine Kachel des Dashboards.
type dashItem struct {
	ID     string `json:"id"`
	Size   string `json:"size"`        // alte Groesse (s, m, l, xl), aus W abgeleitet
	W      int    `json:"w,omitempty"` // Breite in Spalten (1-12; 0 = aus Size)
	H      int    `json:"h"`           // Hoehe in Zeilen (0 = nach Inhalt)
	Hidden bool   `json:"hidden"`
	// nur fuer die Anzeige
	Kind   string                `json:"-"` // board, incidents, card, chart, widget, node, storage, modules, account, link, cluster
	Board  *module.DashboardInfo `json:"-"`
	Card   *module.Card          `json:"-"`
	Chart  string                `json:"-"` // dns64, cdn64
	Widget *module.Widget        `json:"-"`
}

// Width: Breite in Spalten (aus W, sonst aus der alten Groesse).
func (i dashItem) Width() int {
	if i.W >= 1 && i.W <= dashGridCols {
		return i.W
	}
	if w, ok := dashCols[i.Size]; ok {
		return w
	}
	return 3
}

// WidthMid: Breite auf mittleren Bildschirmen (doppelt, mindestens eine halbe Zeile).
func (i dashItem) WidthMid() int { return min(max(i.Width()*2, 6), dashGridCols) }

// norm: Breite und alte Groesse passen zueinander, Hoehe in den Grenzen.
func (i dashItem) norm() dashItem {
	i.W = i.Width()
	i.Size = dashSizeOf(i.W)
	i.H = min(max(i.H, 0), dashMaxH)
	return i
}

// dashAvailable: die Kacheln, die es auf dieser Node gerade gibt, mit Voreinstellung (Reihenfolge, Groesse, sichtbar).
func dashAvailable(boards []module.DashboardInfo, cards []namedCard, widgets []module.Widget, dns64On, cdn64On bool) []dashItem {
	var out []dashItem
	for i := range boards {
		b := &boards[i]
		out = append(out, dashItem{ID: "board:" + b.Module, Size: "xl", Kind: "board", Board: b}.norm(),
			dashItem{ID: "incidents:" + b.Module, Size: "l", Kind: "incidents", Board: b}.norm())
	}
	for i := range widgets {
		w := &widgets[i]
		out = append(out, dashItem{ID: "widget:" + w.ID, W: w.W, H: w.H, Hidden: w.Hidden, Kind: "widget", Widget: w}.norm())
	}
	for i := range cards {
		out = append(out, dashItem{ID: "card:" + cards[i].Module, Size: "s", Kind: "card", Card: &cards[i].Card}.norm())
	}
	if dns64On {
		out = append(out, dashItem{ID: "chart:dns64", Size: "l", Hidden: true, Kind: "chart", Chart: "dns64"}.norm())
	}
	if cdn64On {
		out = append(out, dashItem{ID: "chart:cdn64", Size: "l", Hidden: true, Kind: "chart", Chart: "cdn64"}.norm())
	}
	for _, k := range []string{"node", "storage", "modules", "account", "link"} {
		out = append(out, dashItem{ID: k, Size: "s", Kind: k}.norm())
	}
	return out
}

// dashIncidentsMax: Eintraege der Liste "Letzte Stoerungen".
const dashIncidentsMax = 10

// dashIncidents fuehrt die Stoerungen weiterer Module (Monitor64) mit denen der Healthchecks in einer Liste zusammen
// (neueste zuerst). Ohne Healthchecks bekommt die Liste eine eigene Kachel (vorne).
func dashIncidents(avail []dashItem, boards []module.DashboardInfo, extra []module.IncidentInfo) []dashItem {
	if len(extra) == 0 {
		return avail
	}
	if len(boards) > 0 {
		b := &boards[0]
		b.Incidents = mergeIncidents(b.Incidents, extra, dashIncidentsMax)
		return avail
	}
	b := &module.DashboardInfo{Module: "monitor64", Incidents: mergeIncidents(nil, extra, dashIncidentsMax)}
	return append([]dashItem{dashItem{ID: "incidents:monitor64", Size: "l", Kind: "incidents", Board: b}.norm()}, avail...)
}

// mergeIncidents: beide Listen nach Beginn absteigend, hoechstens n.
func mergeIncidents(a, b []module.IncidentInfo, n int) []module.IncidentInfo {
	out := append(append([]module.IncidentInfo{}, a...), b...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// namedCard ist die Karte eines Moduls mit dessen Namen (Kennung der Kachel).
type namedCard struct {
	Module string
	Card   module.Card
}

// dashMerge legt die gespeicherte Einstellung ueber die vorhandenen Kacheln: gespeicherte Reihenfolge, Breite, Hoehe
// und Sichtbarkeit; was es nicht mehr gibt, faellt weg; neue Kacheln kommen hinten dazu.
func dashMerge(avail []dashItem, saved []dashItem) []dashItem {
	byID := make(map[string]int, len(avail))
	for i, a := range avail {
		byID[a.ID] = i
	}
	used := make(map[string]bool, len(avail))
	out := make([]dashItem, 0, len(avail))
	for _, s := range saved {
		i, ok := byID[s.ID]
		if !ok || used[s.ID] {
			continue
		}
		it := avail[i]
		if s.W >= 1 && s.W <= dashGridCols {
			it.W = s.W
		} else if w, ok := dashCols[s.Size]; ok {
			it.W = w
		}
		it.H = s.H
		it.Hidden = s.Hidden
		out = append(out, it.norm())
		used[s.ID] = true
	}
	for _, a := range avail {
		if !used[a.ID] {
			out = append(out, a.norm())
		}
	}
	return out
}

func (s *Server) dashSaved(ctx context.Context, userID int64) []dashItem {
	var saved []dashItem
	if raw := s.Store.SettingOr(ctx, settingDashLayout+strconv.FormatInt(userID, 10), ""); raw != "" {
		_ = json.Unmarshal([]byte(raw), &saved)
	}
	return saved
}

// ---------------------------------------------------------------- API (auch fuer die Oberflaeche)

func (s *Server) apiDashLayoutGet(w http.ResponseWriter, r *http.Request) {
	saved := s.dashSaved(r.Context(), currentUser(r).ID)
	if saved == nil {
		saved = []dashItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": saved, "sizes": []string{"s", "m", "l", "xl"}})
}

// dashCheck prueft eine Kachel aus der API: Kennung, Groesse (s/m/l/xl) oder Breite (1-12), Hoehe (0-30).
func dashCheck(it dashItem) string {
	if !dashIDRe.MatchString(it.ID) {
		return "invalid id: " + it.ID
	}
	if it.W < 0 || it.W > dashGridCols {
		return "w must be between 1 and 12"
	}
	if _, ok := dashCols[it.Size]; !ok && (it.Size != "" || it.W == 0) {
		return "size must be s, m, l or xl"
	}
	if it.H < 0 || it.H > dashMaxH {
		return "h must be between 0 and 30"
	}
	return ""
}

// apiDashLayoutPut speichert Reihenfolge, Breite, Hoehe und Sichtbarkeit der Kacheln des angemeldeten Benutzers.
func (s *Server) apiDashLayoutPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Items []dashItem `json:"items"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if len(in.Items) > 200 {
		writeErr(w, http.StatusUnprocessableEntity, "at most 200 items")
		return
	}
	clean := make([]dashItem, 0, len(in.Items))
	seen := map[string]bool{}
	for _, it := range in.Items {
		if msg := dashCheck(it); msg != "" {
			writeErr(w, http.StatusUnprocessableEntity, msg)
			return
		}
		if seen[it.ID] {
			writeErr(w, http.StatusUnprocessableEntity, "duplicate id: "+it.ID)
			return
		}
		seen[it.ID] = true
		clean = append(clean, dashItem{ID: it.ID, Size: it.Size, W: it.W, H: it.H, Hidden: it.Hidden}.norm())
	}
	b, _ := json.Marshal(clean)
	if err := s.Store.SetSetting(r.Context(), settingDashLayout+strconv.FormatInt(currentUser(r).ID, 10), string(b)); err != nil {
		s.log.Error("dashboard layout", "err", err)
		writeErr(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": clean})
}

// apiDashLayoutDelete setzt das Dashboard auf die Voreinstellung zurueck.
func (s *Server) apiDashLayoutDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.SetSetting(r.Context(), settingDashLayout+strconv.FormatInt(currentUser(r).ID, 10), ""); err != nil {
		writeErr(w, http.StatusInternalServerError, "database error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
