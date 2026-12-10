# Guide de finalisation et de remise — SQL Shield

## Avant la démonstration

1. Décompresser l'archive dans un dossier simple, par exemple `C:\SQL-Shield`.
2. Créer l'environnement Python 3.13 et installer `requirements.txt` (voir README).
3. Copier `.env.example` vers `.env` et générer `SECRET_KEY` + `ADMIN_TOKEN`.
4. Exécuter `python -m compileall -q app src tests`.
5. Exécuter `python -m pytest -q` et conserver le résultat du terminal.
6. Lancer `python app.py`, ouvrir `http://127.0.0.1:5000` : la page de connexion s'affiche.
   Se connecter avec `admin` / `admin2026` et tester chaque page de la console.
7. Tester les exemples normaux et malveillants dans l'interface et dans l'API.
8. Vérifier l'authentification de `/history`, `/api/history` et de l'export CSV.
9. Se connecter avec `user01` / `soleil2026` : l'espace personnel s'ouvre et la console est refusée.

## Scénario de démonstration conseillé

- Sur la page de connexion, saisir `admin' --` comme identifiant : l'intrusion est bloquée.
- Se connecter avec `user01` / `soleil2026` : espace personnel, puis déconnexion.
- Se connecter avec `admin` / `admin2026` : la console administrateur s'ouvre.
- Page Sécurité : rejouer le scénario de démonstration, commenter les indicateurs et les alertes.
- Page Intrusions : ouvrir une tentative, montrer le mot de passe utilisé, le compte visé
  et la requête qu'une application vulnérable aurait exécutée.
- Montrer le tableau de bord et les indicateurs.
- Analyser une requête normale : `SELECT * FROM users WHERE id = 5`.
- Analyser une requête suspecte : `admin' OR '1'='1`.
- Comparer les verdicts Regex, ML et hybride.
- Ouvrir l'historique et expliquer la recherche et l'export.
- Présenter la page Modèle et les métriques du rapport d'évaluation.
- Terminer en rappelant que l'application n'exécute jamais le SQL.

## Commandes utiles

```powershell
# Tests
python -m pytest -q

# Audit du dataset
python -m src.audit_dataset

# Réentraînement (optionnel, potentiellement long)
python -m src.train

# Évaluation
python -m src.evaluate

# Interface
python app.py
```

## À ne pas oublier dans la remise

- Ne jamais transmettre le fichier `.env` ni y placer les secrets dans un dépôt Git.
- Ne pas inclure `.venv`, `__pycache__`, `.pytest_cache` ni les bases locales `instance/history.db`
  et `instance/securelogin.db` (elles sont recréées au démarrage).
- Conserver `models/best_pipeline.joblib`, les deux datasets nécessaires et les rapports.
- Joindre le résultat réel des tests et signaler toute étape non exécutée.
