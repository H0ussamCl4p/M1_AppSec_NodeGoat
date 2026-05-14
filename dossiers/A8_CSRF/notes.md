# Catégorie A8 : Cross-Site Request Forgery (CSRF)

---

## 4.1 Constats (Baseline)
> Diagnostic technique initial de l'application NodeGoat pour la catégorie A8.

* **URL de l'application :** http://192.168.11.109:4000
* **Identifiants utilisés :** user1 / User1_123
* **Routes consultées :** /profile (POST), /memos (POST)

* **Capture [C8.1] : Page tutoriel NodeGoat — A8 CSRF**
    ![Capture C8.1 - Tutoriel NodeGoat A8](screenshots/C8.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat pour la catégorie A8 — Cross-Site Request Forgery. Cette capture établit la baseline avant l'analyse des formulaires et de l'absence de tokens anti-CSRF.
    * **Lien CA :** CA-A8-00.

* **Capture [C8.2] : Élément technique mesurable — Attaque CSRF réussie sans token**
    ![Capture C8.2 - CSRF exploit](screenshots/C8.2_technique.png)
    * **Légende :** Reproduction d'une attaque CSRF via `curl`. Étape 1 (Profile BEFORE) : la requête authentifiée affiche le profil de `user1` (firstName vide). Étape 2 : une requête POST vers `/profile` est forgée sans aucun token `_csrf`, simulant un formulaire malveillant hébergé sur un domaine tiers. Le serveur accepte la requête (HTTP 200) et met à jour le profil. Étape 3 (Profile AFTER) : le nom du dropdown utilisateur affiche désormais `HACKED ByCSRF` — la victime a été altérée sans son consentement. Le fichier `server.js` ne référence pas le middleware `csurf` et les formulaires `/login`, `/profile`, `/signup`, `/contributions` rendent `value=""` pour le champ `_csrf` (aucun token généré côté serveur).
    * **Lien CA :** CA-A8-01.

### Observations complémentaires
* **Routes vulnérables :** POST `/profile`, POST `/memos`, POST `/contributions` — toutes les actions d'état sans token CSRF.
* **Conditions d'exploitation :** la victime doit être authentifiée sur NodeGoat et visiter une page malveillante en même temps.
* **Absence de `SameSite`** sur le cookie (cf. A2) amplifie ce risque.

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Données de profil utilisateur, mémos et allocations financières, paramètres de compte.
* **Menace / Acteur :** Attaquant externe hébergeant une page malveillante et ciblant des utilisateurs authentifiés de NodeGoat.
* **Impact CIA :**
    * **Confidentialité :** Faible — le CSRF permet des actions, pas une lecture directe des données.
    * **Intégrité :** Critique — modification non autorisée des données de profil, mémos ou allocations d'un utilisateur authentifié.
    * **Disponibilité :** Faible — des actions de suppression pourraient impacter la disponibilité des données.
* **Priorité :** P2 (Moyen — nécessite interaction utilisateur)
* **Mapping OWASP Top 10:2025 :** A01:2025 – Broken Access Control (le CSRF est intégré dans cette catégorie en 2025)

**Analyse rédigée :**
L'application NodeGoat ne protège pas ses formulaires contre les attaques CSRF : aucun token anti-CSRF n'est généré côté serveur ni vérifié sur les routes de mutation (POST, PUT, DELETE). Un attaquant peut créer une page HTML hébergée sur un domaine tiers contenant un formulaire auto-soumis ciblant une route sensible de NodeGoat (ex. modifier l'email ou le mot de passe). Si la victime est authentifiée sur NodeGoat et visite cette page malveillante, son navigateur soumettra la requête avec le cookie de session valide, et le serveur l'acceptera comme légitime car il n'y a aucun mécanisme de vérification de l'origine de la requête. Ce vecteur est particulièrement dangereux sur des actions à fort impact comme le changement de mot de passe ou les transferts financiers.

---

## 4.3 Remédiation Applicative

* **Capture [C8.3] : Preuve de modification — Activation de `csurf` dans `server.js`**
    ![Capture C8.3 - Diff csurf](screenshots/C8.3_diff_correctif.png)
    * **Légende :** Sortie `grep -n 'csrf' /home/node/app/server.js` après remédiation. Ligne 7 : `const csrf = require('csurf');` (import activé). Ligne 94 : `app.use(csrf());` (middleware enregistré dans la chaîne Express). Ligne 95 : gestionnaire d'erreur dédié qui retourne HTTP 403 "Forbidden: invalid CSRF token" lorsque `err.code === "EBADCSRFTOKEN"`. Ligne 98 : middleware exposant le token à toutes les vues via `res.locals.csrftoken = req.csrfToken()`. Les templates `login.html`, `profile.html`, `signup.html`, `contributions.html` contiennent déjà l'élément `<input type="hidden" name="_csrf" value="{{csrftoken}}" />` qui est désormais rempli par csurf à chaque rendu.
    * **Lien CA :** CA-A8-02.

* **Capture [C8.4] : Preuve de l'efficacité — Rejet d'une requête forgée**
    ![Capture C8.4 - Test après correction](screenshots/C8.4_apres_correctif.png)
    * **Légende :** Reproduction du même scénario qu'en C8.2 après remédiation. Étape 1 : GET `/login` extrait un token CSRF valide depuis le formulaire (ex. `NZUBa1aD-UNKZxsjuu5DORpG0KREqcUGdn8c`). Étape 2 : POST `/login` avec ce token retourne HTTP 302 (authentification légitime préservée). Étape 3 : POST `/profile` sans `_csrf` retourne HTTP 403 "Forbidden: invalid CSRF token" — l'attaque CSRF est bloquée avant traitement métier. Étape 4 : le dropdown utilisateur affiche encore `John Doe` (valeur d'origine en base) — la modification forgée n'a pas atteint le data store.
    * **Lien CA :** CA-A8-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
Le pattern "Synchronizer Token" implémenté par `csurf` est la mesure primaire anti-CSRF : un token aléatoire et unique est généré par session et intégré dans chaque formulaire HTML rendu par swig. Lors de la soumission, csurf vérifie que le token reçu dans `req.body._csrf` correspond à celui stocké dans la session. Un attaquant sur un domaine tiers ne peut pas lire ce token (Same-Origin Policy du navigateur), donc ne peut pas forger une requête valide. Le gestionnaire d'erreur dédié `if (err.code === "EBADCSRFTOKEN") return res.status(403).send(...)` garantit que toute requête sans token génère un 403 explicite, évitant de tomber dans le gestionnaire d'erreur générique de l'application qui exposerait une stack trace. En complément, l'attribut `SameSite: Strict` posé en A2 sur le cookie de session offre une deuxième couche de protection car il empêche le navigateur d'envoyer le cookie sur des requêtes cross-site, rendant la protection CSRF redondante et plus robuste. Les deux mécanismes sont complémentaires : un cookie avec `SameSite` mal géré par un navigateur ancien serait toujours protégé par csurf, et inversement.

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A8-00** | La catégorie A8 du tutoriel NodeGoat est identifiée et contextualisée. | Capture [C8.1] |
| **CA-A8-01** | L'absence de token CSRF dans les formulaires est constatée (HTML source + `server.js`). | Capture [C8.2] |
| **CA-A8-02** | `csurf` est intégré dans `server.js` et le token est présent dans les templates. | Capture [C8.3] |
| **CA-A8-03** | Une requête POST sans token valide retourne 403 ; une requête légitime retourne 200. | Capture [C8.4] |
