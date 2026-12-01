package selfupdate

import (
	"io"
	"log/slog"
	"testing"
)

// TestAnnounceOncePerVersion: die Info-Meldung kommt je Version genau einmal, auch nach einem Neustart.
func TestAnnounceOncePerVersion(t *testing.T) {
	store := map[string]string{}
	get := func(k, def string) string {
		if v, ok := store[k]; ok {
			return v
		}
		return def
	}
	set := func(k, v string) error { store[k] = v; return nil }
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	var got []string
	u := &Updater{Available: func(v string) { got = append(got, v) }}
	u.announce(get, set, "1.7.16", log)
	u.announce(get, set, "1.7.16", log)
	restarted := &Updater{Available: func(v string) { got = append(got, v) }}
	restarted.announce(get, set, "1.7.16", log)
	restarted.announce(get, set, "1.7.17", log)

	if len(got) != 2 || got[0] != "1.7.16" || got[1] != "1.7.17" {
		t.Fatalf("meldungen = %v, erwartet [1.7.16 1.7.17]", got)
	}
	if store[SetNotified] != "1.7.17" {
		t.Fatalf("%s = %q", SetNotified, store[SetNotified])
	}
	(&Updater{}).announce(get, set, "1.7.18", log) // ohne Available: keine Meldung, nichts gespeichert
	if store[SetNotified] != "1.7.17" {
		t.Fatalf("ohne Available gespeichert: %q", store[SetNotified])
	}
}
