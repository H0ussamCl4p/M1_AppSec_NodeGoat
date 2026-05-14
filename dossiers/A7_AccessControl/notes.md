# Catégorie A7 : Missing Function Level Access Control

---

## 4.1 Constats (Baseline)
> Diagnostic technique initial de l'application NodeGoat pour la catégorie A7.

* **URL de l'application :** http://192.168.11.109:4000
* **Identifiants utilisés :** user1 / User1_123 (compte standard, pas admin)
* **Routes consultées :** /benefits

* **Capture [C7.1] : Page tutoriel NodeGoat — A7 Missing Function Level Access Control**
    ![Capture C7.1 - Tutoriel NodeGoat A7](screenshots/C7.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat pour la catégorie A7 — Missing Function Level Access Control. Cette capture établit la baseline avant l'analyse des routes d'administration accessibles sans vérification de rôle.
    * **Lien CA :** CA-A7-00.

* **Capture [C7.2] : Élément technique mesurable — Route `/benefits` accessible sans rôle admin**
    ![Capture C7.2 - Route benefits accessible](screenshots/C7.2_technique.png)
    * **Légende :** Après suppression du middleware `isAdmin` sur les routes `/benefits` (laissant uniquement `isLoggedIn`), connecté en tant que `user1` (compte standard, non admin), l'URL `http://192.168.11.109:4000/benefits` retourne HTTP 200 et affiche la table d'administration des bénéfices avec les dates de démarrage de chaque employé. Un utilisateur standard peut donc consulter et modifier des données réservées à l'administration.
    * **Lien CA :** CA-A7-01.

### Observations complémentaires
* **Route vulnérable :** `GET /benefits` et `POST /benefits` dans `app/routes/index.js`.
* **Middleware manquant :** `isAdmin` absent — uniquement `isLoggedIn` (authentification sans autorisation par rôle).
* **Le middleware `isAdmin` existe** dans `session.js` mais n'est pas appliqué sur les routes bénéfices.

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Données de bénéfices de tous les utilisateurs, fonctionnalités d'administration réservées.
* **Menace / Acteur :** Utilisateur authentifié standard cherchant à accéder ou modifier des données réservées à l'administrateur.
* **Impact CIA :**
    * **Confidentialité :** Élevé — accès aux données de bénéfices de tous les utilisateurs.
    * **Intégrité :** Critique — un utilisateur standard peut modifier les bénéfices via POST `/benefits` sans être admin.
    * **Disponibilité :** Faible — pas d'impact direct.
* **Priorité :** P1 (Critique)
* **Mapping OWASP Top 10:2025 :** A01:2025 – Broken Access Control

**Analyse rédigée :**
NodeGoat définit deux middlewares de contrôle d'accès dans `session.js` : `isLoggedIn` (vérifie que `req.session.userId` existe) et `isAdmin` (vérifie que l'utilisateur possède le flag `isAdmin` en base). Cependant, les routes `/benefits` utilisent uniquement `isLoggedIn`, laissant `isAdmin` inutilisé pour ces routes. Tout utilisateur authentifié peut ainsi accéder à la page de bénéfices et la modifier, alors que cette fonctionnalité est explicitement présentée comme réservée à l'administrateur dans le tutoriel. Ce défaut de contrôle d'accès au niveau fonctionnel (MFLAC) est distinct de l'IDOR (A4) : il ne s'agit pas d'accéder à un objet spécifique d'un autre utilisateur, mais d'accéder à des fonctions entières réservées à un rôle supérieur. Le commentaire dans le code source (`/* Fix for A7 */`) confirme explicitement que le correctif est connu mais non appliqué dans la version vulnérable.

---

## 4.3 Remédiation Applicative

* **Capture [C7.3] : Preuve de modification — `isAdmin` restauré dans `index.js`**
    ![Capture C7.3 - Diff index.js](screenshots/C7.3_diff_correctif.png)
    * **Légende :** Sortie `grep -n 'benefits' /home/node/app/app/routes/index.js` après remédiation. Lignes 56 et 57 : `app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits)` et `app.post("/benefits", isLoggedIn, isAdmin, benefitsHandler.updateBenefits)`. La chaîne `isLoggedIn → isAdmin → handler` applique authentification puis vérification de rôle avant tout accès à la ressource.
    * **Lien CA :** CA-A7-02.

* **Capture [C7.4a] : Compte standard refusé — redirection vers /login**
    ![Capture C7.4a - User refusé](screenshots/C7.4a_user_denied.png)
    * **Légende :** Connecté en tant que `user1` (compte standard, `isAdmin: false` en base), une requête vers `/benefits` n'affiche plus la page d'administration : le middleware `isAdmin` retourne une redirection 302 vers `/login`. Le navigateur affiche la page de connexion, démontrant le rejet "deny-by-default" pour les rôles insuffisants.
    * **Lien CA :** CA-A7-03.

* **Capture [C7.4b] : Compte administrateur autorisé — HTTP 200**
    ![Capture C7.4b - Admin autorisé](screenshots/C7.4b_admin_allowed.png)
    * **Légende :** Connecté en tant que `admin` (flag `isAdmin: true` en base), la même URL `/benefits` retourne HTTP 200 et affiche la table de gestion des bénéfices. La fonctionnalité légitime est préservée pour les rôles autorisés, validant le caractère sélectif du contrôle d'accès.
    * **Lien CA :** CA-A7-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
L'ajout du middleware `isAdmin` sur les routes `/benefits` applique le principe de moindre privilège : l'accès à une fonctionnalité est accordé uniquement aux utilisateurs dont le rôle le justifie, et rejeté pour tous les autres. Le middleware effectue une vérification en base de données (via `getUserById`) pour s'assurer que le flag `isAdmin` n'est pas manipulable côté client. La chaîne de middlewares `isLoggedIn, isAdmin` s'applique dans l'ordre : authentification d'abord, puis autorisation — conforme au modèle AAA (Authentication, Authorization, Accounting). Cette approche déclarative dans la définition des routes rend la politique d'accès lisible et auditable directement dans `index.js`. En défense en profondeur, un système RBAC centralisé (ex. via un middleware unique avec une map route → rôle requis) serait préférable pour éviter les oublis d'application sur de nouvelles routes.

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A7-00** | La catégorie A7 du tutoriel NodeGoat est identifiée et contextualisée. | Capture [C7.1] |
| **CA-A7-01** | L'accès à `/benefits` avec un compte standard retourne 200 — `isAdmin` absent de `index.js`. | Capture [C7.2] |
| **CA-A7-02** | `isAdmin` est ajouté sur les routes `/benefits` GET et POST dans `index.js`. | Capture [C7.3] |
| **CA-A7-03** | Un compte standard est redirigé vers `/login` sur `/benefits` ; un admin accède normalement. | Captures [C7.4a], [C7.4b] |
