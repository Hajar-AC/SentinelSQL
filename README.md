# SQL Shield — détection d'injections SQL par IA

Application de démonstration et d'analyse défensive qui compare trois stratégies :

- **Regex** : signatures fortes et règles contextuelles ;
- **Machine Learning** : pipeline TF-IDF/caractéristiques lexicales ;
- **Hybride** : alerte si le modèle ML **ou** les règles Regex détectent un signal.

L'application est protégée par **SecureLogin AI** : une page de connexion dont chaque
saisie (identifiant et mot de passe) passe par ce même détecteur hybride **avant**
la base des comptes. L'administrateur accède à la console (pages d'analyse, plus les
pages Sécurité et Intrusions) ; un utilisateur simple n'a accès qu'à son espace.

> **Important :** SQL Shield analyse les chaînes reçues comme du texte. Il n'exécute
> jamais les requêtes sur une base de données et ne remplace pas les requêtes
> paramétrées, la validation côté serveur ou un WAF correctement configuré.

## 1. Prérequis

- Python **3.13** (version utilisée par la CI du projet) ;
- pip récent ;
- environ 1 Go d'espace libre pour l'environnement Python et les données ;
- Windows PowerShell, Linux ou macOS.

Le modèle livré est `models/best_pipeline.joblib`. Il a été sérialisé avec les
versions indiquées dans `requirements.txt`. Il faut conserver ces versions pour
éviter les problèmes de compatibilité de `joblib` / scikit-learn / XGBoost.

## 2. Installation — Windows PowerShell

Ouvrir PowerShell dans le dossier qui contient ce README :

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Ouvrir ensuite `.env` et remplacer les deux valeurs de sécurité :

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

- La première valeur doit être affectée à `SECRET_KEY`.
- La deuxième valeur doit être affectée à `ADMIN_TOKEN`.
- Garder `FLASK_DEBUG=0` et `SESSION_COOKIE_SECURE=0` pour le développement local
  en HTTP. En production HTTPS, passer `SESSION_COOKIE_SECURE=1`.

Lancer ensuite les vérifications :

```powershell
python -m compileall -q app src tests
python -m pytest -q
```

## 3. Installation — Linux / macOS

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
python -c 'import secrets; print(secrets.token_hex(32))'
python -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Renseigner les valeurs produites dans `.env`, puis exécuter les commandes de tests
ci-dessus.

## 4. Démarrer l'application

```bash
python app.py
```

Ouvrir [http://127.0.0.1:5000](http://127.0.0.1:5000) : la page de connexion s'affiche.

### Comptes de démonstration

| Identifiant | Mot de passe | Rôle | Après connexion |
|---|---|---|---|
| `admin` | `admin2026` | admin | Console administrateur (tableau de bord) |
| `user01` | `soleil2026` | utilisateur | Espace personnel |
| `user02` | `atlas2026` | utilisateur | Espace personnel |
| `user03` | `medina2026` | utilisateur | Espace personnel |

Exemples d'attaques à saisir comme identifiant : `admin' --`, `' or 1=1 --`,
`1' union select null, version() --`. Comme mot de passe (avec `user02`) : `' or '1'='1`.

### Pages

| Page | URL | Accès | Fonctionnalités |
|---|---|---|---|
| Connexion | `/login` | public | Carte de connexion, blocage des injections, verrouillage après 3 échecs |
| Mon espace | `/espace` | compte connecté | Bienvenue, date et heure d'entrée, connexion précédente, déconnexion |
| Tableau de bord | `/` | admin | Statistiques, activité récente, répartition des alertes |
| Analyse | `/detect` | admin | Analyse unitaire, verdicts Regex/ML/hybride et mise en évidence |
| Historique | `/history` | admin | Recherche, filtres, pagination, export CSV et suppression |
| Modèle | `/model` | admin | Informations sur le modèle, métriques et graphiques |
| Sécurité | `/securite` | admin | Indicateurs des connexions, alertes, graphiques, journal, comptes, scénario de démonstration |
| Intrusions | `/intrusions` | admin | Tentatives bloquées : champ attaqué, compte visé, mot de passe utilisé, analyse de la charge |

### Déroulement d'une connexion (SecureLogin)

1. Le détecteur hybride (ML **ou** signature forte) analyse l'identifiant et le mot de passe.
2. Identifiant suspect : tentative bloquée et enregistrée, **aucune requête** vers la base des comptes.
3. 3 échecs en 2 minutes sur un même identifiant : verrouillage temporaire.
4. Vérification par requête paramétrée et comparaison du hachage PBKDF2-SHA256.
5. Échec avec un mot de passe suspect : intrusion par le champ mot de passe.

Le mot de passe saisi n'est enregistré que pour les tentatives d'intrusion (c'est la
charge de l'attaquant) ; jamais pour une connexion normale ni pour un simple échec.
Les comptes et le journal sont dans `instance/securelogin.db`, créée au démarrage.

Le jeton `ADMIN_TOKEN` reste accepté pour les scripts et l'API
(`Authorization: Bearer <ADMIN_TOKEN>` ou `X-Admin-Token: <ADMIN_TOKEN>`). Une session
`admin` ouverte par `/login` suffit dans le navigateur. `POST /api/predict`,
`POST /api/batch` et `GET /health` restent publics.

## 5. API

### `POST /api/predict`

Corps JSON :

```json
{"query": "admin' OR '1'='1"}
```

Retourne le verdict hybride, le score ML, le seuil, les verdicts des trois approches
et les motifs détectés.

### `POST /api/batch`

Corps JSON (50 requêtes maximum) :

```json
{"queries": ["SELECT 1", "admin' OR '1'='1"]}
```

Chaque élément retourne son résultat ou une erreur de validation indépendante.

### Autres endpoints

- `GET /health` : état de disponibilité du modèle ;
- `GET /api/history` : historique paginé et filtrable (authentification admin) ;
- `GET /api/stats` : statistiques (authentification admin) ;
- `GET /history/export.csv` : export filtré (authentification admin) ;
- `GET /securite/export.csv` : journal des connexions SecureLogin (authentification admin) ;
- `GET /figures/<nom>.png` : figures d'évaluation autorisées uniquement.

## 6. Entraînement et évaluation

Le modèle pré-entraîné fourni permet de démarrer l'application sans réentraînement.
Pour reproduire l'expérience ML :

```bash
python -m src.audit_dataset
python -m src.train
python -m src.evaluate
python -m src.audit_label_noise
```

`src.train` réalise le nettoyage, un découpage groupé pour limiter les fuites entre
requêtes proches, la comparaison de modèles, le choix du seuil et une évaluation
finale sur le jeu de test réservé. L'entraînement peut être long et consommer
plusieurs Go de mémoire selon les paramètres et la machine.

Les résultats sont écrits dans `reports/` et le modèle principal dans
`models/best_pipeline.joblib`. Ne pas présenter les métriques comme une garantie
sur des requêtes réelles inconnues : les performances dépendent du dataset, de sa
représentativité, des étiquettes et du seuil choisi.

## 7. Docker

Après avoir créé et renseigné `.env` (les deux secrets sont obligatoires) :

```bash
docker compose up --build -d
docker compose logs -f
docker compose down
```

Le conteneur est exécuté sans privilèges, avec un système de fichiers en lecture
seule et un volume persistant pour SQLite. `REQUIRE_SECRET_KEY=1` et
`REQUIRE_ADMIN_TOKEN=1` empêchent son démarrage si les secrets requis sont absents
ou invalides. L'application est exposée sur le port 5000.

## 8. Configuration

| Variable | Rôle |
|---|---|
| `SECRET_KEY` | Clé de signature des sessions et du CSRF ; unique et aléatoire |
| `ADMIN_TOKEN` | Protège l'historique, les statistiques et l'export |
| `RATE_LIMIT` | Nombre d'analyses autorisées par IP sur 60 secondes (défaut : 60) |
| `SESSION_COOKIE_SECURE` | Cookies uniquement HTTPS si `1` |
| `TRUST_PROXY` | Active `ProxyFix` si `1`, uniquement derrière un proxy maîtrisé |
| `SQL_SHIELD_DB_PATH` | Chemin alternatif de la base SQLite |
| `SQL_SHIELD_MODEL_SHA256` | Empreinte SHA-256 attendue du modèle chargé |
| `REQUIRE_SECRET_KEY` | Refuse l'absence d'une clé et les clés trop courtes si `1` |
| `REQUIRE_ADMIN_TOKEN` | Refuse le démarrage sans jeton admin si `1` |
| `LOGIN_REQUIRED` | Connexion SecureLogin obligatoire (défaut) ; `0` revient à l'ancien accès libre |
| `SECURELOGIN_DB_PATH` | Chemin alternatif de la base des comptes et du journal (`instance/securelogin.db`) |
| `SECURELOGIN_DEMO_ACCOUNTS` | `0` : ne crée pas les comptes de démonstration au démarrage |
| `SHOW_DEMO_ACCOUNTS` | `0` : masque le tableau des comptes de démonstration sur la page de connexion |

Pour calculer l'empreinte du modèle :

```bash
python -c "import hashlib,pathlib; p=pathlib.Path('models/best_pipeline.joblib'); print(hashlib.sha256(p.read_bytes()).hexdigest())"
```

Définir le résultat dans `SQL_SHIELD_MODEL_SHA256` si la vérification d'intégrité
est souhaitée. Ne charger que des modèles de confiance : `joblib` repose sur la
désérialisation pickle et un fichier malveillant peut exécuter du code.

## 9. Structure du dépôt

```text
app.py                 Point d'entrée Flask
app/                   Application factory, Blueprints, services, templates, CSS/JS
src/                   Prétraitement, caractéristiques, entraînement, prédiction, SQLite
src/securelogin.py     Comptes hachés, tentative de connexion, journal des intrusions
app/routes/auth.py     /login, /logout, /espace
app/routes/security.py /securite, /intrusions, scénario, export du journal
data/                  Jeux de données utilisés par les expériences
models/                Modèle de production fourni
reports/               Métriques, audits, tableaux et figures
 tests/                Tests unitaires, API, sécurité et non-régression
```

## 10. Sécurité et limites connues

- Les requêtes sont conservées dans SQLite pour l'historique : ne pas y envoyer de
  secrets, mots de passe ou données personnelles ; définir une politique de rétention.
- La limitation de débit est en mémoire et par processus. Pour plusieurs workers,
  utiliser un mécanisme partagé (par exemple Redis) avant une exposition publique.
- Sans `ADMIN_TOKEN`, l'historique est accessible sans authentification en mode
  local. En déploiement, renseigner le jeton et activer `REQUIRE_ADMIN_TOKEN=1`.
- Les comptes de démonstration et leurs mots de passe sont publics : avant toute
  exposition, définir `SECURELOGIN_DEMO_ACCOUNTS=0` et `SHOW_DEMO_ACCOUNTS=0`, et créer
  de vrais comptes.
- Le journal des intrusions conserve la charge saisie par l'attaquant (mot de passe
  compris) : il est réservé à l'administrateur et peut être vidé depuis `/securite`.
- Le verrouillage après échecs est lié à l'identifiant saisi ; la limite de débit par
  IP (`RATE_LIMIT`) s'applique aussi au formulaire de connexion.
- Le score affiché est le score du classifieur ; il ne constitue pas nécessairement
  une probabilité calibrée.
- La détection est une aide à l'analyse et peut produire des faux positifs ou faux
  négatifs. Toujours utiliser des requêtes SQL paramétrées dans les applications.

## 11. Dépannage rapide

| Symptôme | Vérification |
|---|---|
| `Modèle introuvable` | Vérifier la présence de `models/best_pipeline.joblib` |
| Erreur `SECRET_KEY` | Générer une clé aléatoire et la renseigner dans `.env` |
| Historique inaccessible | Vérifier le jeton `ADMIN_TOKEN` et le mode d'authentification |
| Erreur lors du chargement du modèle | Réinstaller exactement `requirements.txt` dans le bon environnement virtuel |
| Page de connexion à chaque ouverture | Normal : se connecter avec `admin` / `admin2026` |
| « Trop de tentatives échouées » | Attendre 2 minutes (verrouillage de l'identifiant) |
| Déconnexion à chaque redémarrage | Définir `SECRET_KEY` dans `.env` (sinon clé aléatoire par processus) |
| Port 5000 déjà utilisé | Modifier `PORT` ou arrêter le processus qui occupe le port |
| `pytest` ne trouve pas Flask | Activer `.venv`, puis exécuter `pip install -r requirements.txt` |

## 12. État de validation de cette livraison

Le dépôt inclut les tests automatisés, la configuration CI et Docker. Dans
l'environnement de préparation de cette archive, les dépendances Flask ne pouvaient
pas être téléchargées (réseau/DNS indisponible) : les tests d'intégration Flask et
le build Docker doivent donc être exécutés sur la machine de réception. Ne pas
considérer ces étapes comme validées tant que les commandes de la section 2 et le
build Docker n'ont pas réussi localement.

Ajout SecureLogin (connexion, rôles, pages Sécurité et Intrusions) : suite complète
exécutée avec Python 3.13, Flask 3.1.3, scikit-learn 1.9.1 et XGBoost 3.1.3 :
**128 tests réussis** (les 104 tests d’origine et 24 nouveaux dans
`tests/test_securelogin.py`), `ruff check .` sans erreur. À relancer sur la machine
de réception avec `python -m pytest -q`.
