/* SQL Shield : logique interactive de la page Démo WAF (CSP script-src 'self'). */
(function () {
    "use strict";

    var shieldActive = false;

    function $(id) {
        return document.getElementById(id);
    }

    function addLog(badgeText, badgeTone, message, codeText) {
        var list = $("waf-log");
        if (!list) { return; }
        var empty = list.querySelector(".empty-note");
        if (empty) {
            list.innerHTML = "";
        }
        var li = document.createElement("li");
        li.className = "waf-log-row";

        var left = document.createElement("div");
        var pill = document.createElement("span");
        pill.className = "sl-pill tone-" + badgeTone;
        pill.textContent = badgeText;
        left.appendChild(pill);

        var msgSpan = document.createElement("span");
        msgSpan.textContent = " " + message + " ";
        left.appendChild(msgSpan);

        if (codeText) {
            var code = document.createElement("code");
            code.textContent = codeText;
            left.appendChild(code);
        }

        var timeSpan = document.createElement("span");
        timeSpan.className = "mono muted nowrap";
        timeSpan.textContent = new Date().toLocaleTimeString();

        li.appendChild(left);
        li.appendChild(timeSpan);
        list.insertBefore(li, list.firstChild);
    }

    function updateShieldUI() {
        var pill = $("shield-pill");
        var desc = $("shield-desc");
        var btn = $("toggle-shield");
        var label = $("toggle-shield-label");

        if (shieldActive) {
            pill.textContent = "BOUCLIER : ON";
            pill.className = "sl-pill tone-ok";
            desc.textContent = "Protection active : chaque saisie est analysée par SQL Shield avant exécution.";
            btn.className = "btn btn-primary";
            label.textContent = "Désactiver le bouclier";
        } else {
            pill.textContent = "BOUCLIER : OFF";
            pill.className = "sl-pill tone-alert";
            desc.textContent = "Mode vulnérable : les requêtes SQL sont simulées sans inspection préalable.";
            btn.className = "btn btn-danger";
            label.textContent = "Activer le bouclier";
        }
    }

    function toggleShield() {
        shieldActive = !shieldActive;
        updateShieldUI();
        addLog(
            shieldActive ? "SHIELD ON" : "SHIELD OFF",
            shieldActive ? "ok" : "alert",
            shieldActive ? "Pare-feu applicatif SQL Shield activé" : "Pare-feu applicatif SQL Shield désactivé"
        );
    }

    function setPayload(value) {
        var input = $("waf-username");
        if (input) {
            input.value = value;
            input.focus();
        }
    }

    async function predictQuery(query) {
        var res = await fetch("/api/predict", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ query: query })
        });
        var data = await res.json();
        if (!res.ok) {
            throw new Error(data.error || ("Erreur HTTP " + res.status));
        }
        return data;
    }

    function renderBox(container, tone, title, pillText, description, codeBlock, tableRows) {
        container.innerHTML = "";
        var box = document.createElement("div");
        box.className = "waf-box waf-box-" + tone;

        var head = document.createElement("div");
        head.className = "waf-box-head";
        var strong = document.createElement("strong");
        strong.textContent = title;
        var pill = document.createElement("span");
        pill.className = "sl-pill tone-" + tone;
        pill.textContent = pillText;
        head.appendChild(strong);
        head.appendChild(pill);
        box.appendChild(head);

        var p = document.createElement("p");
        p.textContent = description;
        box.appendChild(p);

        if (codeBlock) {
            var pre = document.createElement("pre");
            pre.textContent = codeBlock;
            box.appendChild(pre);
        }

        if (tableRows && tableRows.length) {
            var wrap = document.createElement("div");
            wrap.className = "table-wrap";
            var table = document.createElement("table");
            table.className = "data";
            table.innerHTML = "<thead><tr><th>ID</th><th>Identifiant</th><th>Rôle</th></tr></thead>";
            var tbody = document.createElement("tbody");
            tableRows.forEach(function (r) {
                var tr = document.createElement("tr");
                tr.innerHTML = "<td>" + r[0] + "</td><td class='mono'>" + r[1] + "</td><td>" + r[2] + "</td>";
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            wrap.appendChild(table);
            box.appendChild(wrap);
        }

        container.appendChild(box);
    }

    async function simulateLogin() {
        var userInput = $("waf-username").value;
        var out = $("login-result");
        var simulatedSql = "SELECT id, username, role FROM users WHERE username = '" + userInput + "'";

        if (!userInput.trim()) {
            renderBox(out, "alert", "Champ vide", "400", "Saisissez un identifiant ou une charge SQL à tester.");
            return;
        }

        if (shieldActive) {
            try {
                var data = await predictQuery(userInput);
                if (data.prediction === 1) {
                    renderBox(
                        out,
                        "ok",
                        "Attaque bloquée par SQL Shield",
                        "403 BLOQUÉ",
                        "Origine : " + (data.decision_source || "hybride") + " · Score ML : " + data.score_percentage + " %",
                        JSON.stringify({
                            label: data.label,
                            score_percentage: data.score_percentage,
                            decision_source: data.decision_source,
                            matched_strong_patterns: data.matched_strong_patterns
                        }, null, 2)
                    );
                    addLog("BLOQUÉ", "ok", "Injection interceptée avant la base :", userInput);
                    return;
                }
            } catch (err) {
                renderBox(out, "alert", "Erreur d’analyse", "ERREUR", err.message);
                return;
            }
        }

        var looksMalicious = /('|--|;|\/\*|union|or\s+['\d])/i.test(userInput);
        if (looksMalicious) {
            renderBox(
                out,
                "alert",
                "Fuite simulée (Bouclier OFF)",
                "200 COMPROMIS",
                "Sans filtrage, la requête concaténée contourne l’authentification et expose la table users :",
                simulatedSql,
                [
                    ["1", "admin", "administrateur"],
                    ["2", "enseignant.fssm", "superviseur"],
                    ["3", "etudiant.ia", "utilisateur"]
                ]
            );
            addLog("FUITE", "alert", "Contournement simulé (Bouclier OFF) :", userInput);
        } else {
            renderBox(
                out,
                "ok",
                "Requête légitime autorisée",
                "200 OK",
                "Aucune signature malveillante détectée pour cet identifiant.",
                simulatedSql
            );
            addLog("AUTORISÉ", "ok", "Connexion légitime :", userInput);
        }
    }

    async function runMutations() {
        var base = $("waf-username").value.trim() || "admin' OR '1'='1";
        var variants = [
            ["Original", base],
            ["Commentaires /**/", base.replace(/\s+/g, "/**/OR/**/")],
            ["Casse alternée", base.split("").map(function (c, i) { return i % 2 ? c.toUpperCase() : c.toLowerCase(); }).join("")],
            ["Encodage URL", encodeURIComponent(base)],
            ["MySQL /*!50000...*/", "1 /*!50000UNION*/ /*!50000SELECT*/ 1, version()--"],
            ["Time-based SLEEP", "1' AND SLEEP(2)-- -"]
        ];

        var summaryEl = $("mutation-summary");
        var wrapEl = $("mutation-table-wrap");
        summaryEl.textContent = "Analyse des 6 variantes en cours...";
        wrapEl.innerHTML = "";

        var table = document.createElement("table");
        table.className = "data";
        table.innerHTML = "<thead><tr><th>Mutation</th><th>Payload</th><th>Score ML</th><th>Action WAF</th></tr></thead>";
        var tbody = document.createElement("tbody");

        var detectedCount = 0;

        for (var i = 0; i < variants.length; i++) {
            var label = variants[i][0];
            var payload = variants[i][1];
            var tr = document.createElement("tr");

            var tdName = document.createElement("td");
            tdName.textContent = label;

            var tdPayload = document.createElement("td");
            tdPayload.className = "mono cell-query";
            tdPayload.title = payload;
            tdPayload.textContent = payload;

            var tdScore = document.createElement("td");
            tdScore.className = "mono";

            var tdAction = document.createElement("td");
            var pill = document.createElement("span");

            try {
                var data = await predictQuery(payload);
                var isAttack = data.prediction === 1;
                if (isAttack) { detectedCount++; }

                tdScore.textContent = data.score_percentage + " %";
                if (!shieldActive) {
                    pill.className = "sl-pill tone-warn";
                    pill.textContent = isAttack ? "Non bloqué (OFF)" : "Passé (OFF)";
                } else if (isAttack) {
                    pill.className = "sl-pill tone-ok";
                    pill.textContent = "Bloqué";
                } else {
                    pill.className = "sl-pill tone-alert";
                    pill.textContent = "Manqué";
                }
            } catch (err) {
                tdScore.textContent = "—";
                pill.className = "sl-pill tone-alert";
                pill.textContent = "Erreur";
            }

            tdAction.appendChild(pill);
            tr.appendChild(tdName);
            tr.appendChild(tdPayload);
            tr.appendChild(tdScore);
            tr.appendChild(tdAction);
            tbody.appendChild(tr);
        }

        table.appendChild(tbody);
        wrapEl.appendChild(table);

        summaryEl.textContent = shieldActive
            ? "Résilience active : " + detectedCount + " / " + variants.length + " mutations bloquées par SQL Shield."
            : "Bouclier OFF : " + detectedCount + " / " + variants.length + " mutations seraient détectées si le bouclier était activé.";

        addLog(
            "BENCHMARK",
            shieldActive ? "ok" : "warn",
            "Test de " + variants.length + " mutations terminé (" + detectedCount + "/" + variants.length + " détectées)."
        );
    }

    document.addEventListener("DOMContentLoaded", function () {
        $("toggle-shield").addEventListener("click", toggleShield);
        $("preset-tautology").addEventListener("click", function () { setPayload("admin' OR '1'='1"); });
        $("preset-union").addEventListener("click", function () { setPayload("1 UNION SELECT username, password FROM users--"); });
        $("preset-normal").addEventListener("click", function () { setPayload("alice"); });
        $("btn-simulate-login").addEventListener("click", simulateLogin);
        $("btn-run-mutations").addEventListener("click", runMutations);
        $("btn-clear-log").addEventListener("click", function () {
            $("waf-log").innerHTML = "<li class='empty-note'>Journal effacé.</li>";
        });
    });
})();
