/* SecureLogin : afficher / masquer le mot de passe et éviter le double envoi.
   Fichier externe (aucun script en ligne) : compatible avec la CSP de l'application. */
(function () {
    "use strict";
    var eye = document.getElementById("sl-eye");
    var input = document.getElementById("password");
    if (eye && input) {
        eye.hidden = false;
        eye.addEventListener("click", function () {
            var show = input.type === "password";
            input.type = show ? "text" : "password";
            eye.setAttribute("aria-pressed", String(show));
            eye.setAttribute("aria-label", show ? "Masquer le mot de passe" : "Afficher le mot de passe");
            input.focus();
        });
    }
    var form = document.querySelector(".sl-form");
    if (form) {
        form.addEventListener("submit", function () {
            var button = form.querySelector("button[type=submit]");
            if (input && input.type === "text") { input.type = "password"; }
            if (button) {
                button.disabled = true;
                button.textContent = "Vérification…";
            }
        });
    }
})();
