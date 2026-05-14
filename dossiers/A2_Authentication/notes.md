# Catégorie A2 : Broken Authentication & Session Management

---

## 4.1 Constats (Baseline)
> Diagnostic technique initial de l'application NodeGoat pour la catégorie A2.

* **URL de l'application :** http://192.168.11.109:4000
* **Identifiants utilisés :** user1 / User1_123
* **Routes consultées :** /login, /logout, DevTools → Application → Cookies

* **Capture [C2.1] : Page tutoriel NodeGoat — A2 Authentication**
    ![Capture C2.1 - Tutoriel NodeGoat A2](screenshots/C2.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat pour la catégorie A2 — Broken Authentication & Session Management. Cette capture établit la baseline pédagogique avant analyse des mécanismes de session.
    * **Lien CA :** CA-A2-00.

* **Capture [C2.2a] : Cookie de session non sécurisé — DevTools Application**
    ![Capture C2.2a - Cookie sessionId sans HttpOnly](screenshots/C2.2_cookie_idsession.png)
    * **Légende :** DevTools → Application → Cookies sur http://192.168.11.109:4000 : le cookie de session `sessionId` est visible sans les flags `HttpOnly` ni `SameSite`. Le fichier `server.js` configure `express-session` avec `cookie: {}` (vide), exposant l'identifiant de session à un vol via XSS et permettant une attaque de fixation de session.
    * **Lien CA :** CA-A2-01.

* **Capture [C2.2b] : Cookie lisible depuis la console JavaScript**
    ![Capture C2.2b - document.cookie retourne la valeur](screenshots/C2.2_cookie_console.png)
    * **Légende :** Console DevTools : `document.cookie` retourne la valeur du cookie `sessionId` en clair, démontrant qu'un script malveillant (XSS) peut récupérer l'identifiant de session et l'exfiltrer vers un attaquant.
    * **Lien CA :** CA-A2-01.

### Observations complémentaires
* **Cookie `connect.sid` :** absent de `HttpOnly`, `Secure`, `SameSite` dans la configuration initiale.
* **Fichier source :** `server.js` — `app.use(session({ secret: "keyboard cat", ... }))` sans options de sécurité.
* **Absence de rotation :** l'ID de session n'est pas régénéré après authentification réussie (`req.session.regenerate()` absent).

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Sessions utilisateurs actives, comptes financiers (données d'allocation), cookies de session.
* **Menace / Acteur :** Attaquant externe exploitant un XSS pour voler le cookie ; attaquant réseau en position MITM sur HTTP ; attaquant effectuant une fixation de session.
* **Impact CIA :**
    * **Confidentialité :** Critique — vol de session donne accès complet au compte de la victime.
    * **Intégrité :** Élevé — un attaquant usurpant une session peut modifier les allocations financières.
    * **Disponibilité :** Faible — pas d'impact direct sur la disponibilité.
* **Priorité :** P1 (Critique)
* **Mapping OWASP Top 10:2025 :** A07:2025 – Identification and Authentication Failures

**Analyse rédigée :**
L'application NodeGoat configure `express-session` avec des paramètres par défaut insuffisants : le cookie `connect.sid` ne porte ni le flag `HttpOnly` (exposant la valeur via `document.cookie` en cas de XSS), ni le flag `Secure` (permettant l'interception sur HTTP), ni l'attribut `SameSite` (facilitant les attaques CSRF). L'absence de régénération de l'identifiant de session après authentification (`req.session.regenerate()`) rend l'application vulnérable à la fixation de session : un attaquant peut pré-positionner un identifiant de session connu, attendre que la victime s'authentifie, puis utiliser ce même identifiant. Enfin, le secret de session `"keyboard cat"` (valeur d'exemple) présente un risque de compromission par dictionnaire. Ces failles combinées permettent une prise de contrôle de compte sans connaître le mot de passe.

---

## 4.3 Remédiation Applicative

* **Capture [C2.3] : Preuve de modification — Diff `server.js`**
    ![Capture C2.3 - Diff server.js](screenshots/C2.3_diff_correctif.png)
    * **Légende :** Modification de la configuration `express-session` dans `server.js` : ajout des flags `httpOnly: true`, `sameSite: 'strict'`, `secure: false` (HTTP en lab, `true` en prod HTTPS), `maxAge: 900000` (15 min timeout). Ajout de `req.session.regenerate()` dans la route POST `/login` après validation des credentials pour prévenir la fixation de session.
    * **Lien CA :** CA-A2-02.

* **Capture [C2.4a] : Cookie sécurisé après correction — DevTools Application**
    ![Capture C2.4a - Cookie avec HttpOnly et SameSite](screenshots/C2.4_apres_correctif_idsession.png)
    * **Légende :** DevTools → Application → Cookies après correction : le cookie `sessionId` affiche désormais les flags `HttpOnly` (coché), `SameSite: Strict` et un `maxAge` de 15 minutes. La configuration applique le principe de défense en profondeur sur la gestion de session.
    * **Lien CA :** CA-A2-03.

* **Capture [C2.4b] : Cookie inaccessible depuis la console après correction**
    ![Capture C2.4b - document.cookie retourne vide](screenshots/C2.4_apres_correctif_console.png)
    * **Légende :** Console DevTools après correction : `document.cookie` retourne une chaîne vide. Le cookie `sessionId` est désormais inaccessible depuis JavaScript grâce au flag `HttpOnly`, neutralisant le vecteur de vol de session par XSS.
    * **Lien CA :** CA-A2-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
Le flag `HttpOnly` est la mesure primaire contre le vol de session via XSS : il empêche JavaScript d'accéder à la valeur du cookie, rendant un XSS inutilisable pour le vol de session. Le flag `SameSite: Strict` coupe le vecteur CSRF en empêchant le navigateur d'envoyer le cookie sur des requêtes cross-site. Le flag `Secure` (activé en production avec HTTPS) protège contre l'interception réseau. La régénération de session (`req.session.regenerate()`) post-login détruit l'identifiant pré-login et en génère un nouveau, neutralisant les attaques de fixation de session. L'ajout d'un `maxAge` impose un timeout d'inactivité, limitant la fenêtre d'exploitation d'un cookie volé. En défense en profondeur, le secret de session doit être une valeur aléatoire forte stockée dans une variable d'environnement (non commitée).

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A2-00** | La catégorie A2 du tutoriel NodeGoat est identifiée et contextualisée. | Capture [C2.1] |
| **CA-A2-01** | Le cookie de session sans `HttpOnly`/`SameSite` est constaté et `document.cookie` retourne sa valeur. | Captures [C2.2a], [C2.2b] |
| **CA-A2-02** | `server.js` est modifié avec les flags de sécurité et la régénération de session post-login. | Capture [C2.3] |
| **CA-A2-03** | Après correction, `document.cookie` retourne une valeur vide et les flags sont visibles dans DevTools. | Captures [C2.4a], [C2.4b] |
