// Mein Konto, Karte Dashboard: Zeilenhoehe, Abstand, Neuladen und Sperre des Dashboards (je Benutzer,
// /api/dashboard/prefs) – jede Aenderung wird sofort gespeichert; „Anordnung zuruecksetzen“ loescht
// Reihenfolge und Groessen (DELETE /api/dashboard/layout).
(function () {
	"use strict";
	var box = document.querySelector("[data-dash-prefs]");
	if (!box) { return; }
	var csrf = box.getAttribute("data-csrf"), msg = box.querySelector("[data-dash-prefs-msg]");
	function L(k) { return box.getAttribute("data-l-" + k) || ""; }
	var mt = null;
	function say(text, bad) {
		msg.textContent = text;
		msg.classList.toggle("text-danger", !!bad);
		clearTimeout(mt);
		mt = setTimeout(function () { msg.textContent = ""; }, 3000);
	}
	function radio(name) { var r = box.querySelector("input[name=" + name + "]:checked"); return r ? r.value : ""; }
	function req(method, url, body) {
		var init = { method: method, cache: "no-store", headers: { "X-CSRF-Token": csrf } };
		if (body) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(body); }
		return fetch(url, init).then(function (r) {
			if (!r.ok) { throw new Error(String(r.status)); }
			return r.status === 204 ? null : r.json();
		});
	}
	function fill(p) {
		var row = box.querySelector("input[name=dash_row][value=" + (p.row || "normal") + "]");
		var gap = box.querySelector("input[name=dash_gap][value=" + (p.gap || "normal") + "]");
		if (row) { row.checked = true; }
		if (gap) { gap.checked = true; }
		box.querySelector("#dash-refresh").value = String(p.refresh || 0);
		box.querySelector("#dash-lock").checked = !!p.lock;
	}
	function save() {
		req("PUT", "/api/dashboard/prefs", {
			row: radio("dash_row") || "normal", gap: radio("dash_gap") || "normal",
			refresh: parseInt(box.querySelector("#dash-refresh").value, 10) || 0, lock: box.querySelector("#dash-lock").checked
		}).then(function () { say(L("saved")); }).catch(function () { say(L("err"), true); });
	}
	req("GET", "/api/dashboard/prefs").then(function (d) { fill((d && d.prefs) || {}); }).catch(function () { fill({}); });
	box.addEventListener("change", function (e) { if (e.target.closest("input, select")) { save(); } });
	box.querySelector("[data-dash-prefs-reset]").addEventListener("click", function () {
		if (!window.confirm(L("reset-confirm"))) { return; }
		req("DELETE", "/api/dashboard/layout").then(function () { say(L("reset-done")); }).catch(function () { say(L("err"), true); });
	});
})();
