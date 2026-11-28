// Dashboard-Kachel „Gesperrte IPs“: alle Sperren einer Adresse (Honeypot/PROXY64, Login-Fehlversuche, Anfragen-Bremse)
// aus /api/cdn64/blocked, Suche nach IP oder Land, Knopf „Entsperren“ hebt alle Sperren der Adresse auf
// (DELETE /api/cdn64/blocked/{ip}). Die eigene Adresse wird markiert. Neu laden jede Minute.
(function () {
	"use strict";
	var box = document.querySelector("[data-blocked]");
	if (!box) { return; }
	var listEl = box.querySelector("[data-blocked-list]"), q = box.querySelector("[data-blocked-q]");
	var countEl = box.querySelector("[data-blocked-count]"), youBox = box.querySelector("[data-blocked-youbox]");
	var csrf = box.getAttribute("data-csrf"), ro = box.hasAttribute("data-readonly");
	var lang = box.getAttribute("data-lang") === "en" ? "en-GB" : "de-DE";
	var items = [], you = "";
	function L(k) { return box.getAttribute("data-l-" + k) || ""; }
	var dt = new Intl.DateTimeFormat(lang, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });

	function changed() { box.dispatchEvent(new CustomEvent("dash:content", { bubbles: true })); }

	function node(tag, cls, text) {
		var e = document.createElement(tag);
		if (cls) { e.className = cls; }
		if (text !== undefined) { e.textContent = text; }
		return e;
	}

	function render() {
		var f = (q.value || "").trim().toLowerCase();
		var shown = items.filter(function (b) {
			return !f || b.ip.toLowerCase().indexOf(f) >= 0 || (b.country || "").toLowerCase() === f || (b.reason || "").toLowerCase().indexOf(f) >= 0;
		});
		countEl.textContent = String(items.length);
		youBox.classList.toggle("d-none", !items.some(function (b) { return b.ip === you; }));
		listEl.textContent = "";
		if (!shown.length) {
			listEl.appendChild(node("div", "text-body-secondary", items.length ? L("none") : L("empty")));
			changed();
			return;
		}
		var ul = node("ul", "list-group list-group-flush");
		shown.forEach(function (b) {
			var li = node("li", "list-group-item px-1 py-1 d-flex align-items-center gap-2" + (b.ip === you ? " list-group-item-warning" : ""));
			var main = node("div", "flex-grow-1 min-w-0");
			var top = node("div", "d-flex flex-wrap align-items-center gap-1");
			top.appendChild(node("span", "", b.flag || "🏳"));
			top.appendChild(node("span", "font-monospace fw-semibold text-break", b.ip));
			if (b.ip === you) { top.appendChild(node("span", "badge text-bg-warning", L("you"))); }
			if (b.repeat) { top.appendChild(node("span", "badge text-bg-danger", L("repeat"))); }
			(b.kinds || []).forEach(function (k) { top.appendChild(node("span", "badge text-bg-light border", L(k) || k)); });
			main.appendChild(top);
			var sub = node("div", "text-body-secondary text-truncate");
			sub.textContent = (b.reason ? b.reason + " · " : "") + L("until").replace("{date}", dt.format(new Date(b.until)));
			if (b.reason) { sub.title = b.reason; }
			main.appendChild(sub);
			li.appendChild(main);
			if (!ro) {
				var btn = node("button", "btn btn-sm btn-outline-success py-0 text-nowrap");
				btn.type = "button";
				btn.appendChild(node("i", "bi bi-unlock"));
				btn.appendChild(document.createTextNode(" " + L("release")));
				btn.addEventListener("click", function () { release(b, btn); });
				li.appendChild(btn);
			}
			ul.appendChild(li);
		});
		listEl.appendChild(ul);
		changed();
	}

	function load() {
		return fetch("/api/cdn64/blocked", { cache: "no-store", headers: { "Accept": "application/json" } }).then(function (r) {
			if (!r.ok) { throw new Error(String(r.status)); }
			return r.json();
		}).then(function (d) {
			items = d.items || [];
			you = d.you || "";
			render();
		}).catch(function () {
			listEl.textContent = "";
			listEl.appendChild(node("div", "text-danger", L("err")));
			changed();
		});
	}

	function release(b, btn) {
		if (!window.confirm(L("confirm").replace("{ip}", b.ip))) { return; }
		btn.disabled = true;
		fetch("/api/cdn64/blocked/" + encodeURIComponent(b.ip), { method: "DELETE", cache: "no-store", headers: { "X-CSRF-Token": csrf } }).then(function (r) {
			if (!r.ok && r.status !== 404) { throw new Error(String(r.status)); }
			items = items.filter(function (x) { return x.ip !== b.ip; });
			render();
			var ok = node("div", "alert alert-success py-1 px-2 mt-2 mb-0", L("done").replace("{ip}", b.ip));
			listEl.appendChild(ok);
			setTimeout(function () { if (ok.parentNode) { ok.parentNode.removeChild(ok); changed(); } }, 4000);
		}).catch(function () {
			btn.disabled = false;
			window.alert(L("err"));
		});
	}

	q.addEventListener("input", render);
	box.querySelector("[data-blocked-reload]").addEventListener("click", load);
	load();
	setInterval(function () { if (!document.hidden && !document.body.classList.contains("dash-editing")) { load(); } }, 60 * 1000);
})();
