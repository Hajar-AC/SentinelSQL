/* Applique le thème avant le premier affichage (évite le flash). Aucun script inline : compatible CSP. */
(function () {
    try {
        var saved = localStorage.getItem("sqlshield-theme");
        if (saved === "dark" || saved === "light") {
            document.documentElement.setAttribute("data-theme", saved);
        }
    } catch (e) { /* stockage indisponible : thème du système */ }
})();
