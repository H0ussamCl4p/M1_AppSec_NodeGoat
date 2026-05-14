# Catégorie A5 : Security Misconfiguration

---

## 4.1 Constats (Baseline)
> Diagnostic technique initial de l'application NodeGoat pour la catégorie A5.

* **URL de l'application :** http://192.168.11.109:4000
* **Outil utilisé :** Navigateur (DevTools → Network), curl
* **Routes consultées :** Toute requête HTTP vers l'application

* **Capture [C5.1] : Page tutoriel NodeGoat — A5 Security Misconfiguration**
    ![Capture C5.1 - Tutoriel NodeGoat A5](screenshots/C5.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat pour la catégorie A5 — Security Misconfiguration. Cette capture établit la baseline avant l'analyse des en-têtes HTTP et de la configuration Express.
    * **Lien CA :** CA-A5-00.

* **Capture [C5.2] : Élément technique mesurable — Headers HTTP de l'application vulnérable**
    ![Capture C5.2 - Headers manquants](screenshots/C5.2_technique.png)
    * **Légende :** Sortie `curl -s -I http://localhost:4000/` après désactivation des protections : présence du header `X-Powered-By: Express` (fingerprinting du framework), absence de `X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`, `X-XSS-Protection` et de toute Content Security Policy. Le fichier `server.js` confirme que `app.disable("x-powered-by")` est commenté et qu'aucun middleware `helmet` n'est appliqué.
    * **Lien CA :** CA-A5-01.

### Observations complémentaires
* **`X-Powered-By: Express`** présent : révèle le framework au niveau de chaque réponse, facilitant la recherche de CVEs ciblées.
* **Absence du middleware `helmet`** dans `server.js` : aucun header de sécurité défensif (clickjacking, MIME-sniffing, XSS reflection) configuré.
* **Stack traces non maîtrisées :** les erreurs serveur retournent le stack trace Node.js par défaut en environnement de développement.

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Réputation de l'infrastructure (fingerprinting), données utilisateurs (clickjacking, MIME-sniffing), intégrité du navigateur client.
* **Menace / Acteur :** Attaquant en reconnaissance passant des requêtes HTTP, attaquant exploitant le clickjacking ou le MIME-sniffing pour élever des privilèges.
* **Impact CIA :**
    * **Confidentialité :** Moyen — les stack traces exposent des chemins fichiers, versions de bibliothèques et logique interne.
    * **Intégrité :** Moyen — absence de `X-Frame-Options` permet le clickjacking (manipulation de l'utilisateur via iframe).
    * **Disponibilité :** Faible — pas d'impact direct.
* **Priorité :** P2 (Moyen)
* **Mapping OWASP Top 10:2025 :** A05:2025 – Security Misconfiguration

**Analyse rédigée :**
L'application NodeGoat démarre sans le middleware `helmet`, qui configure automatiquement un ensemble d'en-têtes HTTP de sécurité défensifs. L'en-tête `X-Powered-By: Express` permet à un attaquant d'identifier précisément le framework utilisé et de cibler des CVEs connues contre cette version d'Express. L'absence de `X-Frame-Options` ou de la directive CSP `frame-ancestors` expose les utilisateurs au clickjacking : un attaquant peut intégrer l'application dans une iframe invisible et tromper l'utilisateur pour qu'il effectue des actions non désirées. L'absence de `X-Content-Type-Options: nosniff` permet au navigateur de deviner le type MIME d'une réponse, ouvrant la porte à des attaques de MIME-sniffing. Enfin, les messages d'erreur verbeux en mode développement exposent la structure interne de l'application (chemins, dépendances), facilitant les attaques ciblées.

---

## 4.3 Remédiation Applicative

* **Capture [C5.3] : Preuve de modification — Activation de `helmet` dans `server.js`**
    ![Capture C5.3 - Diff server.js helmet](screenshots/C5.3_diff_correctif.png)
    * **Légende :** Sortie `grep -n 'helmet\|x-powered' /home/node/app/server.js`. Trois éléments visibles : ligne 10 `const helmet = require("helmet")` (import activé), ligne 11 `const helmetMw = helmet()` (instanciation du middleware), ligne 68 `app.disable("x-powered-by")` (suppression du fingerprinting), ligne 69 `app.use(helmetMw)` (enregistrement du middleware dans la chaîne Express, hors du bloc commenté précédemment).
    * **Lien CA :** CA-A5-02.

* **Capture [C5.4] : Preuve de l'efficacité — Headers HTTP après correction**
    ![Capture C5.4 - Headers après correction](screenshots/C5.4_apres_correctif.png)
    * **Légende :** Sortie `curl -s -I http://localhost:4000/` après remédiation : présence de `X-DNS-Prefetch-Control: off`, `X-Frame-Options: SAMEORIGIN` (protection clickjacking), `X-Download-Options: noopen`, `X-Content-Type-Options: nosniff` (protection MIME-sniffing), `X-XSS-Protection: 1; mode=block` (filtre XSS navigateur). Le header `X-Powered-By` n'apparaît plus, neutralisant le fingerprinting passif du framework.
    * **Lien CA :** CA-A5-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
Le middleware `helmet` est la mesure primaire car il configure en une seule ligne un ensemble de headers HTTP de sécurité validés par la communauté OWASP. `X-Frame-Options: SAMEORIGIN` bloque l'intégration de l'application dans une iframe d'origine étrangère, éliminant le vecteur de clickjacking. `X-Content-Type-Options: nosniff` force les navigateurs à respecter le Content-Type déclaré, évitant les attaques de MIME-sniffing qui pourraient transformer un upload bénin en script exécutable. `X-XSS-Protection: 1; mode=block` active le filtre XSS hérité des anciens navigateurs (défense en profondeur, en complément de l'A3). La suppression de `X-Powered-By` réduit la surface de reconnaissance passive de l'attaquant (recherche de CVEs ciblées sur la version d'Express). En défense en profondeur, la variable `NODE_ENV=production` doit être définie en production pour désactiver les messages d'erreur verbeux, les secrets (clés, mots de passe DB) doivent être externalisés via des variables d'environnement, et une Content Security Policy explicite (`Content-Security-Policy: default-src 'self'`) devrait être ajoutée pour renforcer la protection XSS au niveau du navigateur.

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A5-00** | La catégorie A5 du tutoriel NodeGoat est identifiée et contextualisée. | Capture [C5.1] |
| **CA-A5-01** | L'absence de headers de sécurité et la présence de `X-Powered-By` sont constatées dans les réponses HTTP. | Capture [C5.2] |
| **CA-A5-02** | `helmet` est ajouté dans `server.js` et `x-powered-by` est désactivé. | Capture [C5.3] |
| **CA-A5-03** | Les headers de sécurité sont présents dans les réponses et `X-Powered-By` est absent. | Capture [C5.4] |
