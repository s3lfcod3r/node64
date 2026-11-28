package cdn64

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/ipv64net/node64/internal/hpbridge"
)

// Gesperrte IPs: Honeypot- und Login-Sperre derselben Adresse stehen in einem Eintrag; Entsperren hebt beide auf,
// eine fremde Adresse bleibt gesperrt.
func TestBlockedListRelease(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.enable(t)
	m := e.m
	if err := m.hpSave(ctx, HoneypotSettings{Block: true, BlockHours: 2}); err != nil {
		t.Fatal(err)
	}
	me, other := netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("203.0.113.44")
	hpbridge.PublishBlock(hpbridge.Block{IP: me, Reason: "proxy64/unknown-host"})
	hpbridge.PublishBlock(hpbridge.Block{IP: other, Reason: "http:exploit"})
	for range authFailMax {
		m.authFail.failed(me)
	}
	if !m.authFail.blocked(me) {
		t.Fatal("login lock expected")
	}
	list := m.blockedList()
	if len(list) != 2 {
		t.Fatalf("two addresses expected: %+v", list)
	}
	var mine *BlockedIP
	for i := range list {
		if list[i].IP == me.String() {
			mine = &list[i]
		}
	}
	if mine == nil || !slices.Contains(mine.Kinds, blockHoneypot) || !slices.Contains(mine.Kinds, blockLogin) || mine.Reason != "proxy64/unknown-host" {
		t.Fatalf("merged entry: %+v", mine)
	}
	if got := m.blockedRelease("kaputt"); got != nil {
		t.Fatalf("invalid address: %v", got)
	}
	done := m.blockedRelease(me.String())
	if !slices.Contains(done, blockHoneypot) || !slices.Contains(done, blockLogin) {
		t.Fatalf("released: %v", done)
	}
	if m.hpBlocked(me) || m.authFail.blocked(me) || !m.hpBlocked(other) {
		t.Fatal("only the released address is free")
	}
	if got := m.blockedRelease(me.String()); len(got) != 0 {
		t.Fatalf("second release: %v", got)
	}
	if l := m.blockedList(); len(l) != 1 || l[0].IP != other.String() {
		t.Fatalf("left: %+v", l)
	}
	if w := m.Widgets(ctx, "de"); len(w) != 1 || w[0].Template != "cdn64_dash_blocked" || w[0].Script != "dash-blocks.js" {
		t.Fatalf("widget: %+v", w)
	}
}
