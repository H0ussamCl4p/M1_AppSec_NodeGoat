# Catégorie A3 : Cross-Site Scripting (XSS)

---

## 4.1 Constats (Baseline)
> Diagnostic technique initial de l'application NodeGoat pour la catégorie A3.

* **URL de l'application :** http://192.168.11.109:4000
* **Identifiants utilisés :** user1 / User1_123
* **Routes consultées :** /memos, /profile, /tutorial

* **Capture [C3.1] : Page tutoriel NodeGoat — A3 XSS**
    ![Capture C3.1 - Tutoriel NodeGoat A3](screenshots/C3.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat pour la catégorie A3 — Cross-Site Scripting. Cette capture établit la baseline pédagogique avant l'analyse de la configuration du moteur de templates Swig.
    * **Lien CA :** CA-A3-00.

* **Capture [C3.2a] : Soumission du payload XSS dans le formulaire mémo**
    ![Capture C3.2a - Payload XSS soumis](screenshots/C3.2_payload.png)
    * **Légende :** Formulaire `/memos` recevant le payload `<script>alert('XSS on ' + document.domain + ' - ' + window.location.pathname)</script>`. Le champ accepte des balises HTML/JavaScript sans validation ni encodage côté serveur.
    * **Lien CA :** CA-A3-01.

* **Capture [C3.2b] : Exécution du payload — popup JavaScript dans le navigateur de la victime**
    ![Capture C3.2b - Popup XSS exécuté](screenshots/C3.2_results.png)
    * **Légende :** Après soumission, la page `/memos` exécute le JavaScript stocké : un popup `alert()` apparaît affichant `XSS on 192.168.11.109 - /memos` — preuve que du code JavaScript arbitraire s'exécute dans le contexte de session de la victime. Le vecteur combine deux configurations vulnérables dans `server.js` : `swig.setDefaults({ autoescape: false })` (moteur de templates) et `marked.setOptions({ sanitize: false })` (parseur Markdown utilisé pour rendre les mémos via `{{ marked(doc.memo) }}`).
    * **Lien CA :** CA-A3-01.

### Observations complémentaires
* **Configurations vulnérables :** `swig.setDefaults({ autoescape: false })` et `marked.setOptions({ sanitize: false })` dans `server.js`.
* **Vecteur :** XSS stocké (Stored XSS) via le formulaire `/memos` — le payload est persisté en base MongoDB et exécuté à chaque visite de la page mémos.
* **Note défense en profondeur :** Le payload `document.cookie` ne retourne pas la session car le flag `HttpOnly` posé en A2 bloque l'accès JavaScript au cookie. L'XSS reste néanmoins exploitable pour modifier le DOM, exfiltrer des données via `fetch()`, ou pivoter vers d'autres attaques (clickjacking, phishing inline).

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Sessions utilisateurs, cookies d'authentification, données affichées dans toute page contenant du contenu utilisateur (mémos, profil, recherche).
* **Menace / Acteur :** Utilisateur authentifié malveillant (ou compte compromis) stockant un payload JavaScript persistant ciblant d'autres utilisateurs ou des administrateurs.
* **Impact CIA :**
    * **Confidentialité :** Critique — vol de cookies de session, exfiltration de données affichées sur la page via `fetch()` ou `XMLHttpRequest`.
    * **Intégrité :** Élevé — manipulation du DOM affiché à d'autres utilisateurs, injection de formulaires frauduleux, redirection silencieuse.
    * **Disponibilité :** Faible — possible déformation de page, redirect en boucle.
* **Priorité :** P1 (Critique)
* **Mapping OWASP Top 10:2025 :** A03:2025 – Injection (le XSS est une injection côté client selon OWASP 2025)

**Analyse rédigée :**
L'application NodeGoat combine deux configurations vulnérables qui ouvrent un XSS stocké sur la page `/memos`. Premièrement, `swig.setDefaults({ autoescape: false })` dans `server.js` désactive l'échappement HTML automatique du moteur de templates pour toute l'application : tout contenu utilisateur inséré via `{{ ... }}` est rendu en HTML brut. Deuxièmement, le template `memos.html` rend chaque mémo via `{{ marked(doc.memo) }}` — un parseur Markdown configuré avec `marked.setOptions({ sanitize: false })`, qui n'effectue plus le strip des balises `<script>` avant rendu. Le payload JavaScript soumis dans le formulaire `/memos` est sauvegardé en base MongoDB puis exécuté dans le navigateur de chaque visiteur de la page. Si un administrateur consulte la page infectée, l'attaquant peut manipuler le DOM affiché à l'administrateur, injecter des formulaires de phishing, ou exfiltrer des données via `fetch()`. La protection `HttpOnly` posée en A2 sur le cookie de session limite mais ne supprime pas l'impact : elle bloque le vol direct du cookie via `document.cookie`, mais l'attaquant peut toujours effectuer des actions au nom de la victime via le navigateur compromis. L'absence de Content Security Policy (CSP) amplifie ce risque car aucune restriction n'est imposée sur l'exécution de scripts inline.

---

## 4.3 Remédiation Applicative

* **Capture [C3.3] : Preuve de modification — `autoescape: true` et `sanitize: true` restaurés**
    ![Capture C3.3 - Diff server.js](screenshots/C3.3_diff_correctif.png)
    * **Légende :** Sortie `grep -n 'autoescape\|sanitize' /home/node/app/server.js` après remédiation : ligne 115 `sanitize: true` (marked) et ligne 125 `autoescape: true` (swig). Le double échappement est restauré : marked supprime les balises `<script>` du Markdown, puis swig échappe en entités HTML toute sortie restante avant insertion dans le DOM.
    * **Lien CA :** CA-A3-02.

* **Capture [C3.4] : Preuve de l'efficacité — Payload neutralisé après correction**
    ![Capture C3.4 - Rendu après correction](screenshots/C3.4_apres_correctif.png)
    * **Légende :** Après restauration de `autoescape: true` et `sanitize: true`, le payload XSS stocké précédemment n'est plus exécuté. Aucun popup ne s'affiche au chargement de `/memos` : marked supprime la balise `<script>` du Markdown, et swig échappe en entités HTML toute sortie restante. La page se charge normalement, démontrant la restauration de la défense.
    * **Lien CA :** CA-A3-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
La remédiation repose sur deux corrections complémentaires car la chaîne de rendu des mémos passe par deux étapes : `swig.setDefaults({ autoescape: true })` réactive l'échappement HTML automatique pour tous les templates de l'application (mesure systémique en une ligne), et `marked.setOptions({ sanitize: true })` indique au parseur Markdown de strip les balises HTML dangereuses (notamment `<script>`) avant rendu. Ces deux couches forment une défense en profondeur : même si une régression future remet `autoescape: false`, le strip de marked protège encore les mémos ; inversement, si `sanitize` est désactivé, l'échappement de swig neutralise le HTML brut. En complément, il est recommandé de déployer une Content Security Policy (CSP) via l'en-tête HTTP `Content-Security-Policy: default-src 'self'; script-src 'self'` pour bloquer l'exécution de tout script inline, ce qui constituerait une troisième couche défensive indépendante des configurations applicatives.

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A3-00** | La catégorie A3 du tutoriel NodeGoat est identifiée et contextualisée. | Capture [C3.1] |
| **CA-A3-01** | Les configurations `autoescape: false` (swig) et `sanitize: false` (marked) sont identifiées ; un payload `<script>` s'exécute dans les mémos. | Captures [C3.2a], [C3.2b] |
| **CA-A3-02** | `autoescape: false` → `autoescape: true` et `sanitize: false` → `sanitize: true` dans `server.js`. | Capture [C3.3] |
| **CA-A3-03** | Après correction, le payload stocké n'est plus exécuté à l'ouverture de `/memos`. | Capture [C3.4] |
