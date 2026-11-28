package web

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ipv64net/node64/internal/module"
)

// Gespeicherte Reihenfolge, Groesse und Sichtbarkeit gelten; Weggefallenes faellt raus, Neues kommt hinten dazu.
func TestDashMerge(t *testing.T) {
	avail := dashAvailable([]module.DashboardInfo{{Module: "healthchecks"}}, []namedCard{{Module: "dns64"}}, nil, true, false)
	saved := []dashItem{{ID: "storage", Size: "xl"}, {ID: "card:gone", Size: "s"}, {ID: "node", Size: "s", Hidden: true}, {ID: "chart:dns64", Size: "zz"}}
	got := dashMerge(avail, saved)
	if got[0].ID != "storage" || got[0].Size != "xl" || got[1].ID != "node" || !got[1].Hidden {
		t.Fatalf("saved order/size/hidden not applied: %+v", got[:2])
	}
	if got[2].ID != "chart:dns64" || got[2].Size != "l" || got[2].Hidden {
		t.Fatalf("invalid size must keep default, saved visibility applies: %+v", got[2])
	}
	ids := map[string]bool{}
	for _, it := range got {
		ids[it.ID] = true
	}
	if ids["card:gone"] || !ids["board:healthchecks"] || !ids["card:dns64"] || len(got) != len(avail) {
		t.Fatalf("merge: %v", ids)
	}
	for _, it := range dashMerge(avail, nil) {
		if it.Hidden != (it.ID == "chart:dns64") {
			t.Fatalf("by default only charts are hidden: %+v", it)
		}
	}
}

// Letzte Stoerungen: Monitor64 laeuft in der Liste der Healthchecks mit (neueste zuerst, hoechstens 10); ohne
// Healthchecks bekommt die Liste eine eigene Kachel vorne.
func TestDashIncidents(t *testing.T) {
	now := time.Now()
	hc := []module.IncidentInfo{{Name: "web", StartedAt: now.Add(-2 * time.Hour)}}
	var m64 []module.IncidentInfo
	for i := range 12 {
		m64 = append(m64, module.IncidentInfo{Name: "m64", Source: "nav.monitor64", StartedAt: now.Add(-time.Duration(i) * time.Hour)})
	}
	boards := []module.DashboardInfo{{Module: "healthchecks", Incidents: hc}}
	avail := dashAvailable(boards, nil, nil, false, false)
	avail = dashIncidents(avail, boards, m64)
	var list []module.IncidentInfo
	for _, it := range avail {
		if it.Kind == "incidents" {
			if it.ID != "incidents:healthchecks" || list != nil {
				t.Fatalf("one shared list expected: %+v", it)
			}
			list = it.Board.Incidents
		}
	}
	if len(list) != dashIncidentsMax || list[0].StartedAt != m64[0].StartedAt || list[2].Name != "web" || list[3].Name != "m64" {
		t.Fatalf("merged: %+v", list)
	}
	only := dashIncidents(dashAvailable(nil, nil, nil, false, false), nil, m64[:2])
	if only[0].ID != "incidents:monitor64" || len(only[0].Board.Incidents) != 2 {
		t.Fatalf("without healthchecks: %+v", only[0])
	}
	if got := dashIncidents(dashAvailable(nil, nil, nil, false, false), nil, nil); got[0].Kind == "incidents" {
		t.Fatal("no incidents, no tile")
	}
}

// Breite und Hoehe: gespeicherte W/H gelten, alte Groessen (nur Size) bleiben gueltig, Size folgt der Breite;
// Kacheln mit eigenem Inhalt bringen ihre Voreinstellung mit.
func TestDashWidthHeight(t *testing.T) {
	widgets := []module.Widget{{ID: "honeypot_map", Template: "x", W: 6, H: 7}}
	avail := dashAvailable(nil, nil, widgets, false, false)
	if avail[0].ID != "widget:honeypot_map" || avail[0].Width() != 6 || avail[0].H != 7 || avail[0].Size != "l" {
		t.Fatalf("widget default: %+v", avail[0])
	}
	saved := []dashItem{{ID: "node", W: 5, H: 3}, {ID: "storage", Size: "xl"}, {ID: "widget:honeypot_map", W: 99, Size: "m", H: 99}}
	got := dashMerge(avail, saved)
	if got[0].ID != "node" || got[0].Width() != 5 || got[0].H != 3 || got[0].Size != "l" {
		t.Fatalf("w/h: %+v", got[0])
	}
	if got[1].ID != "storage" || got[1].Width() != 12 || got[1].H != 0 {
		t.Fatalf("old size: %+v", got[1])
	}
	if got[2].Width() != 4 || got[2].H != dashMaxH {
		t.Fatalf("out of range: %+v", got[2])
	}
	if w := (dashItem{W: 2}).WidthMid(); w != 6 {
		t.Fatalf("mid width: %d", w)
	}
	for _, c := range []struct {
		it dashItem
		ok bool
	}{
		{dashItem{ID: "node", Size: "s"}, true},
		{dashItem{ID: "node", W: 7, H: 4}, true},
		{dashItem{ID: "node", W: 7, Size: "xl"}, true},
		{dashItem{ID: "node"}, false},
		{dashItem{ID: "node", W: 13}, false},
		{dashItem{ID: "node", W: 3, H: 31}, false},
		{dashItem{ID: "node", W: 3, Size: "zz"}, false},
		{dashItem{ID: "Node!", W: 3}, false},
	} {
		if got := dashCheck(c.it) == ""; got != c.ok {
			t.Fatalf("check %+v: %v", c.it, got)
		}
	}
}

// Einstellungen: nur erlaubte Werte, fehlende Felder bleiben; das Dashboard nutzt Zeilenhoehe und Sperre.
func TestDashPrefsAPI(t *testing.T) {
	a := newTestApp(t)
	loginAs(t, a, "admin", "sehr geheimes passwort")
	_, body := a.get(t, "/")
	if !strings.Contains(body, `class="dash-grid"`) || !strings.Contains(body, "--dash-row:72px") || !strings.Contains(body, `id="dash-edit"`) {
		t.Fatal("dashboard grid with default prefs expected")
	}
	csrf := csrfOf(t, body)
	put := func(path, js string) int {
		req, _ := http.NewRequest(http.MethodPut, a.srv.URL+path, strings.NewReader(js))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := a.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := put("/api/dashboard/prefs", `{"row":"huge"}`); c != http.StatusUnprocessableEntity {
		t.Fatalf("invalid row: %d", c)
	}
	if c := put("/api/dashboard/prefs", `{"row":"large","lock":true,"refresh":60}`); c != http.StatusOK {
		t.Fatalf("prefs: %d", c)
	}
	if c := put("/api/dashboard/prefs", `{"gap":"tight"}`); c != http.StatusOK {
		t.Fatalf("partial prefs: %d", c)
	}
	_, body = a.get(t, "/api/dashboard/prefs")
	if !strings.Contains(body, `"row":"large"`) || !strings.Contains(body, `"gap":"tight"`) || !strings.Contains(body, `"lock":true`) {
		t.Fatalf("prefs kept: %s", body)
	}
	_, body = a.get(t, "/")
	if !strings.Contains(body, "--dash-row:96px") || strings.Contains(body, `id="dash-edit"`) {
		t.Fatal("dashboard must use row height and hide customize when locked")
	}
	if c := put("/api/dashboard/layout", `{"items":[{"id":"node","w":5,"h":3}]}`); c != http.StatusOK {
		t.Fatalf("layout w/h: %d", c)
	}
	if c := put("/api/dashboard/layout", `{"items":[{"id":"node","w":13}]}`); c != http.StatusUnprocessableEntity {
		t.Fatalf("layout w out of range: %d", c)
	}
	_, body = a.get(t, "/")
	if !strings.Contains(body, `data-id="node" data-size="l" data-w="5" data-h="3"`) {
		t.Fatal("saved width/height not rendered")
	}
	_, body = a.get(t, accountPath)
	if !strings.Contains(body, `id="dashboard"`) || !strings.Contains(body, "dash-prefs.js") {
		t.Fatal("account page needs the dashboard card")
	}
}
