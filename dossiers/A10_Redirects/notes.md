# Catégorie A10 : Unvalidated Redirects and Forwards

---

## 4.1 Constats (Baseline)
> Diagnostic technique initial de l'application NodeGoat pour la catégorie A10.

* **URL de l'application :** http://192.168.11.109:4000
* **Identifiants utilisés :** user1 / User1_123
* **Routes consultées :** /learn?url=...

* **Capture [C10.1] : Page tutoriel NodeGoat — A10 Unvalidated Redirects**
    ![Capture C10.1 - Tutoriel NodeGoat A10](screenshots/C10.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat pour la catégorie A10 — Unvalidated Redirects and Forwards. Cette capture établit la baseline avant l'analyse de la route `/learn` qui effectue une redirection non validée.
    * **Lien CA :** CA-A10-00.

* **Capture [C10.2] : Élément technique mesurable — Redirection vers domaine externe arbitraire**
    ![Capture C10.2 - Redirection non validée](screenshots/C10.2_technique.png)
    * **Légende :** Après désactivation de l'allowlist (`return res.redirect(req.query.url)`), reproduction de l'attaque via `curl` authentifié comme `user1`. La requête `GET /learn?url=http://evil.example.com/phish` retourne `HTTP 302` avec `Location: http://evil.example.com/phish` — le serveur légitime relaie l'utilisateur vers un domaine externe arbitraire choisi par l'attaquant. Aucune validation ni vérification de domaine n'est appliquée sur le paramètre `url`.
    * **Lien CA :** CA-A10-01.

### Observations complémentaires
* **Route vulnérable :** `GET /learn` dans `app/routes/index.js` — `res.redirect(req.query.url)`.
* **Paramètre vulnérable :** `url` dans la query string, non validé.
* **Impact :** un lien forgé `http://192.168.11.109:4000/learn?url=http://attacker.com` peut être distribué par email ; la victime authentifiée clique sur ce lien légitime en apparence et est redirigée vers un site malveillant.

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Réputation de l'application (utilisée comme relai de redirection vers des sites malveillants), sessions et credentials des utilisateurs victimes de phishing.
* **Menace / Acteur :** Attaquant externe distribuant des liens forgés exploitant le domaine légitime de l'application pour contourner les filtres anti-phishing.
* **Impact CIA :**
    * **Confidentialité :** Élevé — les utilisateurs trompés soumettent leurs credentials à un site de phishing qui imite NodeGoat.
    * **Intégrité :** Faible — pas d'impact direct sur les données de l'application.
    * **Disponibilité :** Faible — pas d'impact sur la disponibilité.
* **Priorité :** P2 (Moyen — nécessite ingénierie sociale mais exploite la confiance dans le domaine légitime)
* **Mapping OWASP Top 10:2025 :** A01:2025 – Broken Access Control (les redirections non validées y sont intégrées en 2025)

**Analyse rédigée :**
La route `/learn` de NodeGoat est conçue pour diriger les utilisateurs vers des ressources d'apprentissage externes. Elle implémente la redirection en lisant directement `req.query.url` sans valider que la destination est autorisée : `return res.redirect(req.query.url)`. Un attaquant peut forger un lien comme `http://192.168.11.109:4000/learn?url=http://attacker.com/fake-nodegoat` et le distribuer par email à des utilisateurs de l'application. La victime voit un URL commençant par le domaine légitime de l'application (192.168.11.109:4000), ce qui rend le lien plus crédible qu'un lien direct vers le site malveillant. Après le clic, le serveur légitime effectue la redirection transparente vers le domaine malveillant. L'attaquant peut ainsi héberger une copie de NodeGoat et capturer les credentials des victimes. Cette technique est utilisée pour contourner les filtres d'URL dans les clients email et les outils de sécurité.

---

## 4.3 Remédiation Applicative

* **Capture [C10.3] : Preuve de modification — Allowlist active dans `index.js`**
    ![Capture C10.3 - Diff index.js](screenshots/C10.3_diff_correctif.png)
    * **Légende :** Sortie `grep -n -A6 '"/learn"' /home/node/app/app/routes/index.js` après remédiation. Lignes 67-74 montrent la nouvelle logique : un tableau `allowed = ["https://owasp.org", "https://www.owasp.org", "https://github.com/OWASP/NodeGoat"]` contient les destinations autorisées. La condition `target && allowed.some(u => target.startsWith(u))` applique le principe "deny-by-default" : seules les URLs préfixées par l'un des domaines de l'allowlist déclenchent une redirection 302. Toute autre valeur de `url` retourne HTTP 400 "Invalid redirect destination."
    * **Lien CA :** CA-A10-02.

* **Capture [C10.4] : Preuve de l'efficacité — URL externe bloquée, URL allowlistée acceptée**
    ![Capture C10.4 - Test après correction](screenshots/C10.4_apres_correctif.png)
    * **Légende :** Deux tests via `curl` authentifié. Test 1 : `/learn?url=http://evil.example.com/phish` retourne **HTTP 400** "Invalid redirect destination." — l'attaque CSRF/phishing-via-redirect est bloquée. Test 2 : `/learn?url=https://owasp.org/Top10` (préfixe présent dans l'allowlist) retourne **HTTP 302** avec `Location: https://owasp.org/Top10` — la fonctionnalité légitime est préservée pour les destinations autorisées.
    * **Lien CA :** CA-A10-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
La mesure primaire est l'implémentation d'une allowlist de destinations autorisées : seules les URLs explicitement listées peuvent être utilisées comme cibles de redirection, toutes les autres étant rejetées. C'est une approche "deny by default" — contraire à la liste noire (blacklist) qui ne peut jamais être exhaustive. Une alternative pour des redirections internes uniquement est de valider que l'URL est un chemin relatif (commence par `/` mais pas `//`), ce qui garantit que la destination est toujours sur le même domaine. La réponse HTTP 400 est appropriée : la requête est malformée (paramètre non autorisé), ce qui est distinct d'un 403 (accès refusé à une ressource valide). En défense en profondeur, les liens de redirection externe dans l'application devraient afficher une page d'avertissement interstitielle indiquant à l'utilisateur qu'il quitte l'application, lui permettant de vérifier l'URL de destination avant de continuer.

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A10-00** | La catégorie A10 du tutoriel NodeGoat est identifiée et contextualisée. | Capture [C10.1] |
| **CA-A10-01** | La redirection vers une URL externe via `/learn?url=` est démontrée (code source + HTTP 302 vers domaine externe). | Capture [C10.2] |
| **CA-A10-02** | Une allowlist de destinations est implémentée dans `index.js` — les URLs non listées sont rejetées. | Capture [C10.3] |
| **CA-A10-03** | Une URL externe non autorisée retourne 400 ; une URL dans l'allowlist retourne 302 normalement. | Capture [C10.4] |
