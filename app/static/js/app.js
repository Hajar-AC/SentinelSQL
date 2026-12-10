/* SQL Shield : scripts de l'interface.
   Aucun script inline ni ressource externe : compatible avec la CSP (script-src 'self'). */
(function () {
    "use strict";

    var SVG_NS = "http://www.w3.org/2000/svg";

    /* ---------- Utilitaires ---------- */

    function $(selector, root) { return (root || document).querySelector(selector); }
    function $all(selector, root) { return Array.prototype.slice.call((root || document).querySelectorAll(selector)); }

    function h(tag, attrs, children) {
        var node = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (key) {
            if (key === "text") { node.textContent = attrs[key]; }
            else if (key === "class") { node.className = attrs[key]; }
            else { node.setAttribute(key, attrs[key]); }
        });
        [].concat(children || []).forEach(function (child) {
            if (child === null || child === undefined) { return; }
            node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
        });
        return node;
    }

    function svg(name, attrs, text) {
        var node = document.createElementNS(SVG_NS, name);
        Object.keys(attrs || {}).forEach(function (key) { node.setAttribute(key, attrs[key]); });
        if (text !== undefined) { node.textContent = text; }
        return node;
    }

    function cssVar(name) {
        return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    }

    function readJson(id) {
        var node = document.getElementById(id);
        if (!node) { return null; }
        try { return JSON.parse(node.textContent); } catch (e) { return null; }
    }

    function icon(name) {
        var paths = {
            alert: "M12 3l10 17H2L12 3zM12 10v4M12 17.5v.01",
            check: "M5 12.5l4.5 4.5L19 7",
            shield: "M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6l8-3zM9 12l2 2 4-4"
        };
        var s = svg("svg", { "class": "ico", viewBox: "0 0 24 24", width: 18, height: 18, fill: "none",
            stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round",
            "stroke-linejoin": "round", "aria-hidden": "true" });
        s.appendChild(svg("path", { d: paths[name] }));
        return s;
    }

    var toastTimer = null;
    function toast(message) {
        var box = $("#toast");
        if (!box) { return; }
        box.textContent = message;
        box.hidden = false;
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () { box.hidden = true; }, 2200);
    }

    function copyText(text, okMessage) {
        function done() { toast(okMessage || "Copié"); }
        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(text).then(done, function () { toast("Copie impossible"); });
            return;
        }
        var area = h("textarea", { "aria-hidden": "true" });
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try { document.execCommand("copy"); done(); } catch (e) { toast("Copie impossible"); }
        document.body.removeChild(area);
    }

    function download(filename, mime, content) {
        var link = h("a", { download: filename, href: URL.createObjectURL(new Blob([content], { type: mime })) });
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
    }

    /* ---------- Défilement vers un résultat ---------- */

    function reveal(node) {
        if (!node || !node.scrollIntoView) { return; }
        var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        node.scrollIntoView({ block: "nearest", behavior: reduce ? "auto" : "smooth" });
    }

    /* ---------- Thème ---------- */

    function initTheme() {
        var button = $("#theme-toggle");
        if (!button) { return; }
        button.addEventListener("click", function () {
            var root = document.documentElement;
            var current = root.getAttribute("data-theme") ||
                (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
            var next = current === "dark" ? "light" : "dark";
            root.setAttribute("data-theme", next);
            try { localStorage.setItem("sqlshield-theme", next); } catch (e) { /* ignoré */ }
            initDashboard();   // les graphiques relisent les couleurs du thème
        });
    }

    /* =====================================================
       TABLEAU DE BORD
       ===================================================== */

    /* "2026-11-23" -> "23/11" */
    function fmtDay(iso) {
        var p = String(iso).split("-");
        return p.length === 3 ? p[2] + "/" + p[1] : String(iso);
    }

    /* Alternative au graphique : les mêmes données en tableau (clavier, lecteurs d'écran, tactile). */
    function timelineTable(timeline) {
        var head = h("tr", {}, [
            h("th", { scope: "col", text: "Jour" }),
            h("th", { "class": "num", scope: "col", text: "Analyses" }),
            h("th", { "class": "num", scope: "col", text: "Injections" })
        ]);
        var body = h("tbody");
        timeline.forEach(function (d) {
            body.appendChild(h("tr", {}, [
                h("th", { scope: "row", text: fmtDay(d.day) }),
                h("td", { "class": "num", text: String(d.total) }),
                h("td", { "class": "num", text: String(d.attacks) })
            ]));
        });
        return h("details", { "class": "chart-table" }, [
            h("summary", { text: "Afficher les données du graphique" }),
            h("div", { "class": "table-wrap" }, [h("table", { "class": "data" }, [h("thead", {}, [head]), body])])
        ]);
    }

    function drawTimeline(box, timeline) {
        box.textContent = "";
        var peak = Math.max.apply(null, timeline.map(function (d) { return d.total; }).concat([1]));
        var tickStep = Math.max(1, Math.ceil(peak / 4));
        var max = tickStep * 4;   /* graduations entières, jamais répétées */
        if (!timeline.length || timeline.every(function (d) { return d.total === 0; })) {
            box.appendChild(h("p", { "class": "chart-empty", text: "Aucune analyse sur la période. Les courbes apparaîtront dès la première requête." }));
            return;
        }
        var W = 640, H = 250, L = 34, R = 12, T = 14, B = 30;
        var plot = svg("svg", { viewBox: "0 0 " + W + " " + H, role: "img",
            "aria-label": "Analyses et injections détectées par jour" });
        var step = (W - L - R) / Math.max(timeline.length - 1, 1);
        function x(i) { return L + i * step; }
        function y(v) { return T + (H - T - B) * (1 - v / max); }

        for (var g = 0; g <= 4; g++) {
            var gv = tickStep * g, gy = y(gv);
            plot.appendChild(svg("line", { x1: L, x2: W - R, y1: gy, y2: gy, "class": "grid-line" }));
            plot.appendChild(svg("text", { x: L - 8, y: gy + 4, "text-anchor": "end", "font-size": 11 }, gv));
        }

        var series = [["total", cssVar("--ml")], ["attacks", cssVar("--alert")]];
        series.forEach(function (s) {
            var pts = timeline.map(function (d, i) { return x(i) + "," + y(d[s[0]]); });
            var area = "M" + x(0) + "," + y(0) + " L" + pts.join(" L") + " L" + x(timeline.length - 1) + "," + y(0) + " Z";
            plot.appendChild(svg("path", { d: area, fill: s[1], opacity: 0.09 }));
            plot.appendChild(svg("polyline", { points: pts.join(" "), fill: "none", stroke: s[1],
                "stroke-width": 2.5, "stroke-linejoin": "round", "stroke-linecap": "round" }));
        });

        var every = Math.ceil(timeline.length / 7);
        timeline.forEach(function (d, i) {
            if (i % every === 0 || i === timeline.length - 1) {
                plot.appendChild(svg("text", { x: x(i), y: H - 8, "text-anchor": "middle", "font-size": 11 }, fmtDay(d.day)));
            }
        });

        var cursor = svg("line", { y1: T, y2: H - B, stroke: cssVar("--ink-3"), "stroke-dasharray": "3 3", visibility: "hidden" });
        var dots = series.map(function (s) {
            var dot = svg("circle", { r: 5, fill: s[1], stroke: cssVar("--surface"), "stroke-width": 2, visibility: "hidden" });
            plot.appendChild(dot);
            return dot;
        });
        plot.insertBefore(cursor, plot.firstChild.nextSibling);
        box.appendChild(plot);

        var tip = h("div", { "class": "tip", hidden: "" });
        box.appendChild(tip);
        box.appendChild(timelineTable(timeline));

        function show(evt) {
            var rect = plot.getBoundingClientRect();
            var px = (evt.clientX - rect.left) / rect.width * W;
            var i = Math.max(0, Math.min(timeline.length - 1, Math.round((px - L) / step)));
            var d = timeline[i];
            cursor.setAttribute("x1", x(i)); cursor.setAttribute("x2", x(i)); cursor.setAttribute("visibility", "visible");
            series.forEach(function (s, k) {
                dots[k].setAttribute("cx", x(i)); dots[k].setAttribute("cy", y(d[s[0]]));
                dots[k].setAttribute("visibility", "visible");
            });
            tip.textContent = "";
            tip.appendChild(h("strong", { text: fmtDay(d.day) }));
            tip.appendChild(document.createTextNode(d.total + " analyses, " + d.attacks + " injections"));
            tip.hidden = false;
            tip.style.left = (x(i) / W * rect.width) + "px";
            tip.style.top = (y(d.total) / H * rect.height) + "px";
        }
        function hide() {
            cursor.setAttribute("visibility", "hidden");
            dots.forEach(function (d) { d.setAttribute("visibility", "hidden"); });
            tip.hidden = true;
        }
        plot.addEventListener("pointermove", show);
        plot.addEventListener("pointerleave", hide);
    }

    function drawApproaches(box, rows) {
        box.textContent = "";
        if (!rows || !rows.length) {
            box.appendChild(h("p", { "class": "chart-empty", text: "Lancez python -m src.train pour générer la comparaison." }));
            return;
        }
        var metrics = [["precision", "Précision", cssVar("--ml")], ["recall", "Rappel", cssVar("--ok")], ["f1", "F1", cssVar("--brand")]];
        var W = 460, rowH = 84, H = rows.length * rowH, L = 126, barMax = W - L - 50;
        var plot = svg("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Comparaison des stratégies de détection" });
        rows.forEach(function (r, i) {
            var top = 6 + i * rowH;
            plot.appendChild(svg("text", { x: 0, y: top + 34, "font-size": 12.5, "font-weight": 700, fill: cssVar("--ink") }, r.label));
            metrics.forEach(function (m, j) {
                var v = r[m[0]] || 0, by = top + j * 22;
                plot.appendChild(svg("rect", { x: L, y: by, width: barMax, height: 13, rx: 6.5, fill: cssVar("--rule") }));
                var bar = svg("rect", { x: L, y: by, width: 0, height: 13, rx: 6.5, fill: m[2] });
                bar.appendChild(svg("title", {}, r.label + ", " + m[1] + " : " + (v * 100).toFixed(2) + " %"));
                plot.appendChild(bar);
                requestAnimationFrame(function () { bar.setAttribute("width", Math.max(barMax * v, 2)); });
                plot.appendChild(svg("text", { x: L + barMax + 8, y: by + 11, "font-size": 11 }, (v * 100).toFixed(1) + "%"));
            });
        });
        box.appendChild(plot);
    }

    function drawDonut(box, parts) {
        box.textContent = "";
        var total = parts.reduce(function (s, p) { return s + p.value; }, 0);
        if (!total) {
            box.appendChild(h("p", { "class": "chart-empty", text: "Aucune injection détectée sur la période." }));
            return;
        }
        var size = 180, r = 64, c = 2 * Math.PI * r, offset = 0;
        var plot = svg("svg", { viewBox: "0 0 " + size + " " + size, role: "img", "aria-label": "Origine des détections" });
        parts.forEach(function (p) {
            var len = c * p.value / total;
            var arc = svg("circle", { cx: size / 2, cy: size / 2, r: r, fill: "none", stroke: p.color, "stroke-width": 26,
                "stroke-dasharray": len + " " + (c - len), "stroke-dashoffset": -offset,
                transform: "rotate(-90 " + size / 2 + " " + size / 2 + ")" });
            arc.appendChild(svg("title", {}, p.label + " : " + p.value));
            plot.appendChild(arc);
            offset += len;
        });
        plot.appendChild(svg("text", { x: size / 2, y: size / 2 + 4, "text-anchor": "middle", "font-size": 26, "font-weight": 800, fill: cssVar("--ink") }, total));
        plot.appendChild(svg("text", { x: size / 2, y: size / 2 + 22, "text-anchor": "middle", "font-size": 11 }, "alertes"));
        box.appendChild(plot);
        var legend = h("div", { "class": "legend" });
        parts.forEach(function (p) {
            var dot = h("i", { "class": "sw" });
            dot.style.background = p.color;
            legend.appendChild(h("span", {}, [dot, p.label + " (" + p.value + ")"]));
        });
        box.appendChild(legend);
    }

    function countUp() {
        $all("[data-count]").forEach(function (node) {
            var target = parseFloat(node.getAttribute("data-count"));
            var suffix = node.getAttribute("data-suffix") || "";
            if (!isFinite(target) || window.matchMedia("(prefers-reduced-motion: reduce)").matches) { return; }
            var original = node.textContent, start = null, duration = 900;
            function frame(ts) {
                if (start === null) { start = ts; }
                var t = Math.min((ts - start) / duration, 1);
                var eased = 1 - Math.pow(1 - t, 3);
                node.textContent = (target * eased).toFixed(2).replace(".", ",") + suffix;
                if (t < 1) { requestAnimationFrame(frame); } else { node.textContent = original; }
            }
            requestAnimationFrame(frame);
        });
    }

    var firstDashboardPaint = true;
    function initDashboard() {
        var data = readJson("chart-data");
        if (!data) { return; }
        var timeline = $("#chart-timeline"), approaches = $("#chart-approaches"), decision = $("#chart-decision");
        var labels = { "regex": "Regex seul", "ml": "ML seul", "regex+ml": "Regex et ML" };
        var colors = { "regex": cssVar("--warn"), "ml": cssVar("--ml"), "regex+ml": cssVar("--alert") };
        if (timeline) { drawTimeline(timeline, (data.history && data.history.timeline) || []); }
        if (approaches) { drawApproaches(approaches, data.approaches || []); }
        if (decision) {
            var by = (data.history && data.history.by_decision) || {};
            drawDonut(decision, Object.keys(by).map(function (k) {
                return { label: labels[k] || k, value: by[k], color: colors[k] || cssVar("--ink-3") };
            }));
        }
        if (firstDashboardPaint) { countUp(); firstDashboardPaint = false; }
    }

    /* =====================================================
       PAGE ANALYSER
       ===================================================== */

    var HL_LABELS = {
        union: "Extraction UNION", stacked: "Requête empilée", tautology: "Condition toujours vraie",
        time: "Fonction de délai", sensitive: "Métadonnées ou fichiers", comment: "Commentaire SQL"
    };

    function annotate(query, spans) {
        var box = h("div", { "class": "annotated", role: "img", "aria-label": "Requête analysée avec les fragments suspects surlignés" });
        var pos = 0;
        (spans || []).forEach(function (s) {
            if (s.start > pos) { box.appendChild(document.createTextNode(query.slice(pos, s.start))); }
            box.appendChild(h("mark", { "class": "hl hl-" + s.kind, title: s.label, text: query.slice(s.start, s.end) }));
            pos = s.end;
        });
        if (pos < query.length) { box.appendChild(document.createTextNode(query.slice(pos))); }
        return box;
    }

    function curl(query) {
        var body = JSON.stringify({ query: query }).replace(/'/g, "'\\''");
        return "curl -X POST " + location.origin + "/api/predict -H 'Content-Type: application/json' -d '" + body + "'";
    }

    function renderResult(r) {
        var attack = r.prediction === 1;
        var v = r.verdicts || {};
        var score = Number(r.score_percentage) || 0, threshold = (Number(r.threshold) || 0) * 100;

        var band = h("div", { "class": "verdict-band" }, [
            h("div", { "class": "verdict-title" }, [
                icon(attack ? "alert" : "check"),
                h("div", {}, [
                    h("h3", { text: r.label }),
                    h("p", { text: attack ? "Cette requête présente des marques d’injection SQL." : "Aucune marque d’injection n’a été trouvée." })
                ])
            ]),
            h("span", { "class": "risk-pill", text: "Risque " + String(r.risk || "").toLowerCase() })
        ]);

        /* requête annotée */
        var kinds = {};
        (r.highlights || []).forEach(function (s) { kinds[s.kind] = true; });
        var legend = h("div", { "class": "hl-legend" });
        Object.keys(kinds).forEach(function (k) {
            legend.appendChild(h("span", {}, [h("mark", { "class": "hl hl-" + k, text: "abc" }), HL_LABELS[k] || k]));
        });
        var annotated = h("section", {}, [
            h("h4", { "class": "res-title", text: "Requête analysée" }),
            annotate(r.query, r.highlights),
            Object.keys(kinds).length ? legend : h("p", { "class": "lane-note", text: "Aucun fragment ne ressort visuellement." })
        ]);

        /* jauge de score avec marque du seuil */
        var fill = h("div", { "class": "gauge-fill" + (score >= threshold ? " over" : "") });
        var gauge = h("section", {}, [
            h("h4", { "class": "res-title", text: "Score du modèle" }),
            h("div", { "class": "gauge" }, [
                h("div", { "class": "gauge-track" }, [fill]),
                (function () {
                    var mark = h("div", { "class": "gauge-mark" }, [h("span", { text: "seuil " + threshold.toFixed(1) + " %" })]);
                    mark.style.left = Math.min(Math.max(threshold, 0), 100) + "%";
                    return mark;
                })()
            ]),
            h("div", { "class": "gauge-read" }, [
                h("span", { text: "Probabilité d’injection estimée par " + (r.model || "le modèle") }),
                h("strong", { text: score.toFixed(2).replace(".", ",") + " %" })
            ])
        ]);
        requestAnimationFrame(function () { requestAnimationFrame(function () { fill.style.width = Math.min(score, 100) + "%"; }); });

        /* trois approches */
        var lanes = h("div", { "class": "lanes" });
        [["regex", "Regex seul"], ["ml", "ML seul"], ["hybrid", "Hybride"]].forEach(function (pair) {
            var hit = !!v[pair[0]];
            lanes.appendChild(h("div", { "class": "lane " + (hit ? "hit" : "ok") }, [
                h("span", { text: pair[1] }),
                h("strong", {}, [icon(hit ? "alert" : "check"), hit ? "Injection" : "Normale"])
            ]));
        });
        var sources = { "regex": "la signature Regex seule", "ml": "le modèle ML seul", "regex+ml": "la Regex et le modèle ML ensemble" };
        var approaches = h("section", {}, [
            h("h4", { "class": "res-title", text: "Verdict de chaque approche" }),
            lanes,
            h("p", { "class": "lane-note", text: sources[r.decision_source] ? "Alerte déclenchée par " + sources[r.decision_source] + "." : "Aucune approche ne s’est déclenchée." })
        ]);

        /* motifs */
        var strong = h("div", { "class": "pattern-list" });
        (r.matched_strong_patterns || []).forEach(function (n) { strong.appendChild(h("span", { "class": "tag tag-high", text: n })); });
        if (!strong.childNodes.length) { strong.appendChild(h("span", { "class": "muted", text: "Aucune signature forte." })); }
        var all = h("div", { "class": "pattern-list" });
        (r.pattern_details || []).forEach(function (d) {
            all.appendChild(h("span", { "class": "tag tag-" + d.severity, title: d.description + " (gravité : " + d.severity + ")", text: d.name }));
        });
        if (!all.childNodes.length) { all.appendChild(h("span", { "class": "muted", text: "Aucun motif suspect." })); }
        var patterns = h("section", {}, [
            h("h4", { "class": "res-title", text: "Signatures fortes" }), strong,
            h("h4", { "class": "res-title", text: "Tous les motifs repérés" }), all
        ]);
        patterns.lastChild.previousSibling.style.marginTop = "16px";

        var advice = h("div", { "class": "note-box" }, [
            h("strong", { text: attack ? "À retenir. " : "Attention. " }),
            attack ? "Ne concaténez jamais cette saisie dans une requête : utilisez des requêtes paramétrées."
                   : "Une classification normale ne garantit pas l’innocuité. Vérifiez toujours le contexte d’usage."
        ]);

        var actions = h("div", { "class": "res-actions" });
        var bCurl = h("button", { type: "button", "class": "btn", text: "Copier en cURL" });
        var bJson = h("button", { type: "button", "class": "btn", text: "Copier le JSON" });
        bCurl.addEventListener("click", function () { copyText(curl(r.query), "Commande cURL copiée"); });
        bJson.addEventListener("click", function () { copyText(JSON.stringify(r, null, 2), "JSON copié"); });
        actions.appendChild(bCurl); actions.appendChild(bJson);

        return h("div", { "class": "result " + (attack ? "is-attack" : "is-safe") },
            [band, h("div", { "class": "res-body" }, [annotated, gauge, approaches, patterns, advice, actions])]);
    }

    var DEMO_BATCH = [
        "SELECT * FROM users WHERE id = 5",
        "SELECT name, price FROM products WHERE category = 'books'",
        "admin' OR '1'='1",
        "SELECT * FROM users WHERE id = 1 OR 1=1 --",
        "1 UNION SELECT username, password FROM users",
        "1; DROP TABLE users --",
        "1 AND SLEEP(5)",
        "UPDATE orders SET status = 'shipped' WHERE id = 42"
    ];

    function renderBatch(data, onPick) {
        var rows = data.results || [];
        var safe = rows.filter(function (r) { return r.ok && r.prediction === 0; }).length;
        var errors = rows.filter(function (r) { return !r.ok; }).length;

        var head = h("div", { "class": "batch-head" }, [
            h("div", { "class": "batch-sum" }, [
                h("span", {}, [h("strong", { text: String(data.total) }), "analysées"]),
                h("span", { "class": "bad" }, [h("strong", { text: String(data.attacks) }), "injections"]),
                h("span", {}, [h("strong", { text: String(safe) }), "normales"]),
                errors ? h("span", {}, [h("strong", { text: String(errors) }), "invalides"]) : null
            ]),
            (function () {
                var b = h("button", { type: "button", "class": "btn", text: "Exporter en CSV" });
                b.addEventListener("click", function () {
                    var lines = ["query,verdict,risk,score_ml,decision_source"];
                    rows.forEach(function (r) {
                        var q = String(r.query).replace(/"/g, '""');
                        if (/^[=+\-@\t\r]/.test(q)) { q = "'" + q; }
                        lines.push(['"' + q + '"', r.ok ? r.label : "invalide", r.risk || "", r.ok ? r.score : "", r.decision_source || ""].join(","));
                    });
                    download("sql_shield_lot.csv", "text/csv;charset=utf-8", "\ufeff" + lines.join("\n"));
                });
                return b;
            })()
        ]);

        var body = h("tbody");
        rows.forEach(function (r) {
            var tr = h("tr", { tabindex: "0", title: "Ouvrir dans l’éditeur" });
            tr.appendChild(h("td", { "class": "mono cell-query", text: r.query }));
            tr.appendChild(h("td", {}, [h("span", { "class": "badge " + (!r.ok ? "muted" : r.prediction ? "attack" : "normal"), text: r.ok ? r.label : "Invalide" })]));
            tr.appendChild(h("td", { text: r.ok ? r.risk : r.error }));
            tr.appendChild(h("td", { "class": "num", text: r.ok ? r.score_percentage + " %" : "—" }));
            function pick() { onPick(r.query); }
            tr.addEventListener("click", pick);
            tr.addEventListener("keydown", function (e) { if (e.key === "Enter") { pick(); } });
            body.appendChild(tr);
        });
        var table = h("table", { "class": "data" }, [
            h("thead", {}, [h("tr", {}, [h("th", { text: "Requête" }), h("th", { text: "Verdict" }), h("th", { text: "Risque" }), h("th", { "class": "num", text: "Score ML" })])]),
            body
        ]);
        return h("div", { "class": "batch" }, [head, h("div", { "class": "table-wrap" }, [table])]);
    }

    /* Lit la réponse même si le serveur renvoie du HTML (erreur CSRF, 429, 500) au lieu de JSON. */
    function parseResponse(res) {
        return res.json().catch(function () { return {}; }).then(function (j) {
            if (!res.ok && !j.error) {
                j.error = res.status === 400 ? "La session a expiré. Rechargez la page puis réessayez."
                        : res.status === 429 ? "Trop de requêtes. Patientez un instant avant de réessayer."
                        : res.status === 413 ? "La requête est trop longue."
                        : "Le serveur a renvoyé une erreur (" + res.status + ").";
            }
            return { ok: res.ok, json: j };
        });
    }

    function initDetect() {
        var input = $("#query");
        var form = $("#detect-form");
        if (!input || !form) { return; }

        var counter = $("#char-count"), hint = $("#mode-hint");
        var mount = $("#result-mount"), batchMount = $("#batch-mount");
        var clientError = $("#client-error"), serverError = $("#server-error");
        var btnSingle = $("#mode-single"), btnBatch = $("#mode-batch"), submit = $("#analyze-btn");
        var max = parseInt(input.getAttribute("maxlength") || "0", 10);
        var mode = "single", busy = false;

        function updateCount() {
            if (mode === "batch") {
                var n = input.value.split("\n").filter(function (l) { return l.trim(); }).length;
                counter.textContent = n + (n > 1 ? " requêtes" : " requête");
            } else {
                var len = input.value.length;
                counter.textContent = len + (max ? " sur " + max : "") + (len > 1 ? " caractères" : " caractère");
            }
        }

        function setMode(next) {
            mode = next;
            btnSingle.classList.toggle("is-on", next === "single");
            btnBatch.classList.toggle("is-on", next === "batch");
            btnSingle.setAttribute("aria-pressed", String(next === "single"));
            btnBatch.setAttribute("aria-pressed", String(next === "batch"));
            input.rows = next === "batch" ? 9 : 5;
            input.placeholder = next === "batch" ? "Une requête par ligne (50 au maximum)" : "SELECT * FROM users WHERE id = 1 OR 1=1 --";
            hint.textContent = next === "batch" ? "Chaque ligne est analysée séparément" : "Ctrl + Entrée pour analyser";
            mount.textContent = ""; batchMount.textContent = "";
            updateCount();
        }

        function fail(message) {
            if (serverError) { serverError.hidden = true; }
            clientError.lastElementChild.textContent = message;
            clientError.hidden = false;
        }
        function clearError() { clientError.hidden = true; if (serverError) { serverError.hidden = true; } }

        function busyState(on) {
            busy = on;
            submit.disabled = on;
            submit.lastElementChild.textContent = on ? "Analyse en cours" : "Analyser";
        }

        function loadQuery(text) {
            setMode("single");
            input.value = text;
            updateCount();
            input.focus();
            window.scrollTo({ top: 0, behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
        }

        function analyzeSingle() {
            var body = new FormData(form);
            return fetch(form.action, { method: "POST", body: body, headers: { "X-Requested-With": "fetch" }, credentials: "same-origin" })
                .then(parseResponse)
                .then(function (out) {
                    if (!out.ok || !out.json.result) { fail((out.json && out.json.error) || "L’analyse a échoué."); return; }
                    mount.textContent = "";
                    mount.appendChild(renderResult(out.json.result));
                    reveal(mount.firstChild);
                });
        }

        function analyzeBatch() {
            var queries = input.value.split("\n").map(function (l) { return l.trim(); }).filter(Boolean);
            if (!queries.length) { fail("Saisissez au moins une requête."); return Promise.resolve(); }
            if (queries.length > 50) { fail("50 requêtes au maximum par lot (" + queries.length + " saisies)."); return Promise.resolve(); }
            return fetch("/api/batch", { method: "POST", headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ queries: queries }), credentials: "same-origin" })
                .then(parseResponse)
                .then(function (out) {
                    if (!out.ok) { fail(out.json.error || "L’analyse du lot a échoué."); return; }
                    batchMount.textContent = "";
                    batchMount.appendChild(renderBatch(out.json, loadQuery));
                    reveal(batchMount.firstChild);
                });
        }

        form.addEventListener("submit", function (e) {
            e.preventDefault();
            if (busy) { return; }
            clearError();
            busyState(true);
            (mode === "batch" ? analyzeBatch() : analyzeSingle())
                .catch(function () { fail("Le serveur est injoignable. Vérifiez qu’il est lancé."); })
                .then(function () { busyState(false); });
        });

        input.addEventListener("input", updateCount);
        input.addEventListener("keydown", function (e) {
            if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { form.requestSubmit(); }
        });
        $("#clear-query").addEventListener("click", function () {
            input.value = ""; mount.textContent = ""; batchMount.textContent = ""; clearError(); updateCount(); input.focus();
        });
        btnSingle.addEventListener("click", function () { setMode("single"); });
        btnBatch.addEventListener("click", function () { setMode("batch"); });
        $all(".example").forEach(function (b) {
            b.addEventListener("click", function () { loadQuery(b.getAttribute("data-query")); });
        });
        $("#load-batch").addEventListener("click", function () {
            setMode("batch");
            input.value = DEMO_BATCH.join("\n");
            updateCount();
            input.focus();
        });

        var initial = readJson("result-data");
        if (initial) {
            mount.textContent = "";
            mount.appendChild(renderResult(initial));
        }

        /* Arrivée depuis le tableau de bord ou l'historique (?q=...) : pré-remplit puis lance l'analyse. */
        var fromLink = new URLSearchParams(location.search).get("q");
        if (fromLink && !input.value.trim()) { input.value = max ? fromLink.slice(0, max) : fromLink; }
        updateCount();
        if (!initial && fromLink && input.value.trim()) {
            history.replaceState(null, "", location.pathname);   /* un rechargement ne relance pas l'analyse */
            form.requestSubmit();
        }
    }

    /* =====================================================
       HISTORIQUE, MODÈLE, DIVERS
       ===================================================== */

    function initHistory() {
        $all("tr[data-expand]").forEach(function (row) {
            var detail = document.getElementById(row.getAttribute("data-expand"));
            var button = $(".row-toggle", row);
            function toggle() {
                var open = detail.hidden;
                detail.hidden = !open;
                row.classList.toggle("is-open", open);
                if (button) { button.setAttribute("aria-expanded", String(open)); }
            }
            /* Clic souris sur toute la ligne ; le bouton garde l'accès clavier et lecteur d'écran. */
            row.addEventListener("click", function (e) { if (!e.target.closest("a, button")) { toggle(); } });
            if (button) { button.addEventListener("click", toggle); }
        });
    }

    function initConfirm() {
        var dialog = $("#confirm-dialog");
        $all("form[data-confirm]").forEach(function (f) {
            f.addEventListener("submit", function (e) {
                if (f.getAttribute("data-confirmed") === "1") { return; }
                e.preventDefault();
                var text = f.getAttribute("data-confirm");
                if (dialog && typeof dialog.showModal === "function") {
                    $("#confirm-text").textContent = text;
                    dialog.returnValue = "";
                    dialog.showModal();
                    dialog.addEventListener("close", function onClose() {
                        dialog.removeEventListener("close", onClose);
                        if (dialog.returnValue === "ok") { f.setAttribute("data-confirmed", "1"); f.submit(); }
                    });
                } else if (window.confirm(text)) {
                    f.setAttribute("data-confirmed", "1"); f.submit();
                }
            });
        });
    }

    function initZoom() {
        var buttons = $all("[data-zoom]");
        if (!buttons.length) { return; }
        var img = h("img", { alt: "" });
        var caption = h("strong");
        var close = h("button", { type: "button", "class": "btn", text: "Fermer" });
        var dialog = h("dialog", { "class": "dialog zoom", "aria-label": "Figure agrandie" }, [img, h("div", { "class": "actions" }, [caption, close])]);
        document.body.appendChild(dialog);
        close.addEventListener("click", function () { dialog.close(); });
        dialog.addEventListener("click", function (e) { if (e.target === dialog) { dialog.close(); } });
        buttons.forEach(function (b) {
            b.addEventListener("click", function () {
                img.src = b.getAttribute("data-zoom");
                img.alt = b.getAttribute("data-caption") || "";
                caption.textContent = b.getAttribute("data-caption") || "";
                dialog.showModal();
            });
        });
    }

    document.addEventListener("DOMContentLoaded", function () {
        initTheme(); initDashboard(); initDetect(); initHistory(); initConfirm(); initZoom();
    });
})();