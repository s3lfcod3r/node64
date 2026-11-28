// Dashboard: Kacheln anpassen (Reihenfolge per Drag & Drop oder Pfeilen, Breite und Hoehe per Knopf oder an der
// Ecke ziehen, ein-/ausblenden; gespeichert je Benutzer ueber /api/dashboard/layout) und Diagramme fuer DNS64 und
// CDN64. Raster: 12 Spalten, Zeilen fester Hoehe (cfg.row); Kacheln ohne feste Hoehe (h = 0) werden ausgemessen.
// Kacheln mit eigenem Inhalt melden ein neues Mass mit dem Ereignis "dash:content" auf der Kachel.
(function () {
	"use strict";
	var dataEl = document.getElementById("dash-data");
	var grid = document.getElementById("dash");
	if (!dataEl || !grid) { return; }
	var cfg = JSON.parse(dataEl.textContent || "{}");
	var T = cfg.t || {};
	var locale = cfg.lang === "en" ? "en-GB" : "de-DE";
	var COLS = 12, MAXH = 30;
	var root = document.body;

	function t(k) { return T[k] || k; }
	function items() { return Array.prototype.slice.call(grid.querySelectorAll(".dash-item")); }

	// Ganzer Kartenkopf fuehrt zur Seite des Pfeils (#228); nicht beim Anpassen und nicht auf Knoepfen und Links im Kopf
	grid.addEventListener("click", function (e) {
		if (root.classList.contains("dash-editing") || e.target.closest("a, button, input, select, label")) { return; }
		var head = e.target.closest(".card-header");
		var link = head && head.querySelector("a[href] > .bi-arrow-right");
		if (link) { location.href = link.parentNode.getAttribute("href"); }
	});

	// ---------- Anpassen ----------

	function setEditing(on) {
		root.classList.toggle("dash-editing", on);
		items().forEach(function (el) { el.setAttribute("draggable", on ? "true" : "false"); });
		measureAll(); // ausgeblendete Kacheln erscheinen beim Anpassen
	}

	// ---------- Raster: Breite, Hoehe, Ausmessen ----------

	function num(el, k) { return parseInt(el.getAttribute("data-" + k), 10) || 0; }
	function sizeOf(w) { return w <= 3 ? "s" : w <= 4 ? "m" : w <= 6 ? "l" : "xl"; }
	function gapPx() { return parseFloat(getComputedStyle(grid).rowGap) || 0; }
	function rowPx() { return cfg.row || 72; }
	function phone() { return window.matchMedia("(max-width: 767.98px)").matches; }

	// Kachel ohne feste Hoehe: so viele Zeilen, wie ihr Inhalt braucht
	function measure(el) {
		if (num(el, "h") || el.classList.contains("dash-hidden") && !root.classList.contains("dash-editing")) { return; }
		if (phone()) { return; }
		el.classList.add("dash-measure");
		var card = el.firstElementChild && el.querySelector(":scope > .card");
		var h = card ? card.getBoundingClientRect().height : 0;
		el.classList.remove("dash-measure");
		var g = gapPx(), span = Math.max(1, Math.min(MAXH, Math.ceil((h + g) / (rowPx() + g))));
		el.style.setProperty("--hs", String(span));
	}
	function measureAll() { items().forEach(measure); resizeCharts(); }

	function setDim(el, w, h) {
		w = Math.max(1, Math.min(COLS, w));
		h = Math.max(0, Math.min(MAXH, h));
		el.setAttribute("data-w", String(w));
		el.setAttribute("data-h", String(h));
		el.setAttribute("data-size", sizeOf(w));
		el.style.setProperty("--w", String(w));
		el.style.setProperty("--wm", String(Math.min(Math.max(w * 2, 6), COLS)));
		el.classList.toggle("dash-fixed", h > 0);
		if (h > 0) { el.style.setProperty("--hs", String(h)); }
		var d = el.querySelector("[data-dash-dim]");
		if (d) { d.textContent = w + "×" + (h || "A"); }
		measure(el);
		resizeCharts();
	}
	// aktuelle Hoehe in Zeilen (auch fuer Kacheln ohne feste Hoehe: die ausgemessene)
	function curH(el) { return num(el, "h") || parseInt(el.style.getPropertyValue("--hs"), 10) || 4; }

	function layout() {
		return items().map(function (el) {
			var w = num(el, "w") || 3;
			return { id: el.getAttribute("data-id"), size: sizeOf(w), w: w, h: num(el, "h"), hidden: el.classList.contains("dash-hidden") };
		});
	}

	// an der Ecke ziehen: Breite in Spalten, Hoehe in Zeilen (Maus und Touch)
	var rs = null;
	grid.addEventListener("pointerdown", function (e) {
		var hdl = e.target.closest(".dash-resize");
		if (!hdl || !root.classList.contains("dash-editing")) { return; }
		e.preventDefault();
		var el = hdl.closest(".dash-item");
		var g = gapPx();
		rs = { el: el, x: e.clientX, y: e.clientY, w: num(el, "w") || 3, h: curH(el), cw: (grid.clientWidth - 11 * g) / COLS + g, rh: rowPx() + g };
		el.classList.add("dash-resizing");
		el.setAttribute("draggable", "false");
		try { hdl.setPointerCapture(e.pointerId); } catch (err) { /* aeltere Browser */ }
	});
	grid.addEventListener("pointermove", function (e) {
		if (!rs) { return; }
		var w = rs.w + Math.round((e.clientX - rs.x) / rs.cw), h = rs.h + Math.round((e.clientY - rs.y) / rs.rh);
		if (w !== num(rs.el, "w") || h !== num(rs.el, "h")) { setDim(rs.el, w, Math.max(1, h)); }
	});
	function endResize() {
		if (!rs) { return; }
		rs.el.classList.remove("dash-resizing");
		rs.el.setAttribute("draggable", "true");
		rs = null;
	}
	grid.addEventListener("pointerup", endResize);
	grid.addEventListener("pointercancel", endResize);

	grid.addEventListener("dash:content", function (e) {
		var el = e.target.closest && e.target.closest(".dash-item");
		if (el) { measure(el); }
	});
	var rto = null;
	window.addEventListener("resize", function () { clearTimeout(rto); rto = setTimeout(measureAll, 150); });

	function send(method, body) {
		var init = { method: method, cache: "no-store", headers: { "X-CSRF-Token": cfg.csrf } };
		if (body) {
			init.headers["Content-Type"] = "application/json";
			init.body = JSON.stringify(body);
		}
		return fetch("/api/dashboard/layout", init).then(function (r) {
			if (!r.ok) { throw new Error(String(r.status)); }
		});
	}

	grid.addEventListener("click", function (e) {
		var b = e.target.closest("[data-dash]");
		if (!b || !root.classList.contains("dash-editing")) { return; }
		var el = b.closest(".dash-item");
		switch (b.getAttribute("data-dash")) {
		case "up":
			if (el.previousElementSibling) { grid.insertBefore(el, el.previousElementSibling); }
			break;
		case "down":
			if (el.nextElementSibling) { grid.insertBefore(el.nextElementSibling, el); }
			break;
		case "w-":
			setDim(el, (num(el, "w") || 3) - 1, num(el, "h"));
			break;
		case "w+":
			setDim(el, (num(el, "w") || 3) + 1, num(el, "h"));
			break;
		case "h-":
			setDim(el, num(el, "w") || 3, Math.max(1, curH(el) - 1));
			break;
		case "h+":
			setDim(el, num(el, "w") || 3, curH(el) + 1);
			break;
		case "hauto":
			setDim(el, num(el, "w") || 3, 0);
			break;
		case "hide":
			el.classList.toggle("dash-hidden");
			b.title = el.classList.contains("dash-hidden") ? t("show") : t("hide");
			if (!el.classList.contains("dash-hidden")) { initCharts(el); measure(el); }
			break;
		}
	});

	// Drag & Drop (Maus); auf Touch-Geraeten die Pfeile
	var dragging = null;
	grid.addEventListener("dragstart", function (e) {
		var el = e.target.closest(".dash-item");
		if (!el || !root.classList.contains("dash-editing")) { return; }
		dragging = el;
		el.classList.add("dash-dragging");
		e.dataTransfer.effectAllowed = "move";
		e.dataTransfer.setData("text/plain", el.getAttribute("data-id"));
	});
	grid.addEventListener("dragover", function (e) {
		if (!dragging) { return; }
		e.preventDefault();
		var over = e.target.closest(".dash-item");
		if (!over || over === dragging) { return; }
		var r = over.getBoundingClientRect();
		var after = (e.clientY - r.top) > r.height / 2 || ((e.clientX - r.left) > r.width / 2 && (e.clientY - r.top) > r.height / 4);
		grid.insertBefore(dragging, after ? over.nextElementSibling : over);
	});
	grid.addEventListener("drop", function (e) { if (dragging) { e.preventDefault(); } });
	grid.addEventListener("dragend", function () {
		if (dragging) { dragging.classList.remove("dash-dragging"); }
		dragging = null;
		resizeCharts();
	});

	var btnEdit = document.getElementById("dash-edit");
	var btnDone = document.getElementById("dash-done");
	var btnReset = document.getElementById("dash-reset");
	if (btnEdit) { btnEdit.addEventListener("click", function () { setEditing(true); }); }
	if (btnDone) {
		btnDone.addEventListener("click", function () {
			btnDone.disabled = true;
			send("PUT", { items: layout() }).then(function () {
				setEditing(false);
			}).catch(function () {
				window.alert(t("save_err"));
			}).then(function () { btnDone.disabled = false; });
		});
	}
	if (btnReset) {
		btnReset.addEventListener("click", function () {
			send("DELETE").then(function () { location.reload(); }).catch(function () { window.alert(t("save_err")); });
		});
	}

	// ---------- Diagramme ----------

	var charts = {};

	function resizeCharts() {
		Object.keys(charts).forEach(function (k) { if (charts[k]) { charts[k].resize(); } });
	}

	function colors() {
		var css = getComputedStyle(document.documentElement);
		return {
			ok: css.getPropertyValue("--bs-success").trim() || "#198754",
			bad: css.getPropertyValue("--bs-danger").trim() || "#dc3545",
			pri: css.getPropertyValue("--n64-chart-1").trim() || css.getPropertyValue("--bs-primary").trim() || "#0d6efd",
			info: css.getPropertyValue("--n64-chart-4").trim() || css.getPropertyValue("--bs-info").trim() || "#0dcaf0"
		};
	}

	function fmtTime(ts, long) {
		var opts = long ? { weekday: "short", hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit" };
		return new Date(ts).toLocaleString(locale, opts);
	}

	function draw(canvas, kind, cfgChart) {
		var key = kind;
		if (charts[key]) { charts[key].destroy(); }
		charts[key] = new window.Chart(canvas, cfgChart);
	}

	function empty(card, isEmpty) {
		var e = card.querySelector("[data-chart-empty]");
		if (e) { e.classList.toggle("d-none", !isEmpty); }
	}

	function loadDNS64(card, canvas, range) {
		return fetch("/api/dns64/timeline?range=" + range, { cache: "no-store" }).then(function (r) { return r.json(); }).then(function (d) {
			var b = d.buckets || [];
			var long = d.stepMs >= 3600e3 * 4;
			var c = colors();
			empty(card, !b.length);
			draw(canvas, "dns64", {
				type: "bar",
				data: { labels: b.map(function (x) { return fmtTime(x.t, long); }), datasets: [
					{ label: t("allowed"), data: b.map(function (x) { return x.total - x.blocked; }), backgroundColor: c.ok, borderRadius: 3, stack: "q" },
					{ label: t("blocked"), data: b.map(function (x) { return x.blocked; }), backgroundColor: c.bad, borderRadius: 3, stack: "q" }
				] },
				options: {
					responsive: true, maintainAspectRatio: false, animation: false, interaction: { mode: "index", intersect: false },
					scales: { x: { stacked: true, grid: { display: false }, ticks: { autoSkip: true, maxRotation: 0 } }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } },
					plugins: { legend: { position: "bottom" } }
				}
			});
		});
	}

	// gleiches Diagramm wie in der Uebersicht der Proxy-Hosts (cdn64-chart.js)
	function loadCDN64(card, canvas, range) {
		var hours = range === "7d" ? 168 : 24;
		return fetch("/api/cdn64/stats?hours=" + hours, { cache: "no-store" }).then(function (r) { return r.json(); }).then(function (d) {
			var C = window.Node64CDNChart;
			var s = C.series(d.timeline, hours);
			empty(card, !s.pts.some(function (p) { return p.req || p.blocked || p.decoy; }));
			draw(canvas, "cdn64", C.config(s, { requests: t("requests"), blocked: t("rejected"), bytes: t("download"), up: t("upload"), c4: t("c4"), errors: t("errors"), decoy: t("decoy") }, !!d.decoy_active));
		});
	}

	function initCharts(scope) {
		if (!window.Chart) { return; }
		(scope || grid).querySelectorAll("canvas[data-chart]").forEach(function (canvas) {
			var item = canvas.closest(".dash-item");
			if (!item || item.classList.contains("dash-hidden")) { return; }
			var card = canvas.closest(".card");
			var kind = canvas.getAttribute("data-chart");
			var load = function (range) {
				var p = kind === "dns64" ? loadDNS64(card, canvas, range) : loadCDN64(card, canvas, range);
				p.catch(function () { empty(card, true); });
			};
			if (!card.hasAttribute("data-bound")) {
				card.setAttribute("data-bound", "1");
				card.querySelectorAll("[data-range]").forEach(function (b) {
					b.addEventListener("click", function () {
						card.querySelectorAll("[data-range]").forEach(function (x) { x.classList.toggle("active", x === b); });
						load(b.getAttribute("data-range"));
					});
				});
			}
			var active = card.querySelector("[data-range].active");
			load(active ? active.getAttribute("data-range") : "24h");
		});
	}

	initCharts();
	measureAll();
	if (location.hash === "#dash-edit" && btnEdit) { setEditing(true); } // aus Mein Konto → Dashboard „Anpassen“
	window.addEventListener("load", measureAll); // Bilder und Schriften verschieben noch
	setInterval(function () { if (!document.hidden && !root.classList.contains("dash-editing")) { initCharts(); } }, 5 * 60 * 1000);
	// Neuladen nach Wunsch (Einstellung je Benutzer); nicht beim Anpassen und nicht im Hintergrund
	if (cfg.refresh > 0) {
		setInterval(function () { if (!document.hidden && !root.classList.contains("dash-editing")) { location.reload(); } }, cfg.refresh * 1000);
	}
})();
