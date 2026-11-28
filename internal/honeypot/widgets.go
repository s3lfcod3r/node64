package honeypot

import (
	"context"
	"time"

	"github.com/ipv64net/node64/internal/geoip"
	"github.com/ipv64net/node64/internal/module"
)

// Dashboard-Kachel "Live-Karte" (module.WidgetProvider): die Laenderkarte der letzten 24 Stunden mit den Live-Boegen
// (honeypot-live.js, Daten /api/honeypot/live). Vorlage: templates/dashboard/honeypot-map.html.

// dashMap sind die Daten der Kachel.
type dashMap struct {
	Map       MapView
	Countries int  // Laender mit Ereignissen
	Show      bool // Karte zeigen (Ereignisse mit Land oder Laenderdaten geladen)
	GeoLoaded bool
}

// Widgets liefert die Live-Karte fuer das Dashboard.
func (m *Module) Widgets(ctx context.Context, lang string) []module.Widget {
	d := dashMap{GeoLoaded: geoip.Current().Loaded}
	_ = m.st.Flush(ctx)
	if list, _, err := m.st.byCountry(ctx, storeTime(time.Now().Add(-24*time.Hour))); err == nil {
		d.Map, d.Countries = BuildMap(list, lang), len(list)
	} else {
		m.log.Warn("dashboard map", "err", err)
		d.Map = BuildMap(nil, lang)
	}
	d.Show = d.Map.Max > 0 || d.GeoLoaded
	return []module.Widget{{ID: "honeypot_map", TitleKey: "honeypot.dash.map_title", Icon: "bi-globe-europe-africa", Path: "/honeypot#hp-map",
		Template: "honeypot_dash_map", Script: "honeypot-live.js", W: 6, H: 7, Data: d}}
}
