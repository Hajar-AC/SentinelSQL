# Rapport de finalisation — SQL Shield

## Modifications de livraison

- Documentation restructurée : installation Windows/Linux, configuration, API,
  entraînement, Docker, sécurité, limites et dépannage.
- Ajout de `FINALISATION.md` : checklist avant soutenance et scénario de démonstration.
- Renforcement du mode strict : `REQUIRE_SECRET_KEY=1` refuse une clé absente ou
  de moins de 32 caractères ; `REQUIRE_ADMIN_TOKEN=1` impose le jeton admin.
- Docker Compose active les deux contrôles stricts ; l'historique ne peut donc pas
  être exposé par oubli d'un jeton dans un déploiement Compose.
- Nettoyage de l'archive : suppression du `.env` local, de la base SQLite contenant
  l'historique de développement, des caches Python et des anciens modèles de secours.
- Conservation du modèle de production `models/best_pipeline.joblib`, des datasets,
  des rapports et du code source.

## Vérifications exécutées dans l'environnement de préparation

- `python -m compileall -q app src tests` : réussi.
- `python -m pytest -q --ignore=tests/test_app.py --ignore=tests/test_history_filters.py --ignore=tests/test_ui_features.py --ignore=tests/test_security.py` : **66 tests réussis**.
- Tentative d'installation de `requirements.txt` : impossible, l'environnement de
  préparation ne dispose pas d'accès DNS/réseau pour télécharger Flask et les autres
  dépendances manquantes.

## Vérifications restant à exécuter sur la machine de réception

Les tests Flask/API/sécurité, la suite pytest complète, le lint CI et le build Docker
n'ont pas été exécutés dans cet environnement. Suivre `FINALISATION.md` et conserver
les résultats réels de ces commandes dans le dossier de remise. Aucune réussite de
ces étapes n'est revendiquée ici.
