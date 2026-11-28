package web

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
)

// Einstellungen des Dashboards je Benutzer (Seite Mein Konto, Karte Dashboard): Zeilenhoehe und Abstand des
// Rasters, automatisches Neuladen und Sperre gegen versehentliches Verschieben. Gespeichert unter
// dashboard.prefs.<id>.

const settingDashPrefs = "dashboard.prefs."

// dashPrefs sind die Einstellungen eines Benutzers.
type dashPrefs struct {
	Row     string `json:"row"`     // compact, normal, large: Hoehe einer Rasterzeile
	Gap     string `json:"gap"`     // tight, normal: Abstand zwischen den Kacheln
	Refresh int    `json:"refresh"` // Sekunden bis zum Neuladen (0 = aus)
	Lock    bool   `json:"lock"`    // Anpassen gesperrt (Knopf ausgeblendet)
}

var (
	dashRows      = map[string]int{"compact": 56, "normal": 72, "large": 96} // Pixel je Zeile
	dashGaps      = map[string]string{"tight": ".5rem", "normal": "1rem"}
	dashRefreshes = []int{0, 30, 60, 300, 900}
)

func defaultDashPrefs() dashPrefs { return dashPrefs{Row: "normal", Gap: "normal"} }

// RowPx: Hoehe einer Rasterzeile in Pixeln.
func (p dashPrefs) RowPx() int { return dashRows[p.Row] }

// GapCSS: Abstand zwischen den Kacheln (CSS-Laenge).
func (p dashPrefs) GapCSS() string { return dashGaps[p.Gap] }

// valid: alle Werte aus den erlaubten Listen.
func (p dashPrefs) valid() bool {
	_, row := dashRows[p.Row]
	_, gap := dashGaps[p.Gap]
	return row && gap && slices.Contains(dashRefreshes, p.Refresh)
}

func (s *Server) dashPrefsOf(ctx context.Context, userID int64) dashPrefs {
	p := defaultDashPrefs()
	if raw := s.Store.SettingOr(ctx, settingDashPrefs+strconv.FormatInt(userID, 10), ""); raw != "" {
		var saved dashPrefs
		if json.Unmarshal([]byte(raw), &saved) == nil && saved.valid() {
			p = saved
		}
	}
	return p
}

func (s *Server) apiDashPrefsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"prefs": s.dashPrefsOf(r.Context(), currentUser(r).ID),
		"rows": []string{"compact", "normal", "large"}, "gaps": []string{"tight", "normal"}, "refresh": dashRefreshes})
}

// apiDashPrefsPut speichert die Einstellungen; fehlende Felder bleiben, wie sie sind.
func (s *Server) apiDashPrefsPut(w http.ResponseWriter, r *http.Request) {
	p := s.dashPrefsOf(r.Context(), currentUser(r).ID)
	if !decodeJSON(w, r, &p) {
		return
	}
	if !p.valid() {
		writeErr(w, http.StatusUnprocessableEntity, "row must be compact, normal or large; gap tight or normal; refresh 0, 30, 60, 300 or 900")
		return
	}
	b, _ := json.Marshal(p)
	if err := s.Store.SetSetting(r.Context(), settingDashPrefs+strconv.FormatInt(currentUser(r).ID, 10), string(b)); err != nil {
		s.log.Error("dashboard prefs", "err", err)
		writeErr(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"prefs": p})
}
