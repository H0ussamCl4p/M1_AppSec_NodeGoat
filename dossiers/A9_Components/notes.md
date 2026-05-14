# Catégorie A9 : Using Components with Known Vulnerabilities

---

## 4.1 Constats (Baseline)
> Diagnostic technique initial de l'application NodeGoat pour la catégorie A9.

* **URL de l'application :** http://192.168.11.109:4000
* **Outil utilisé :** Terminal — `npm audit` dans le répertoire NodeGoat
* **Fichier analysé :** `package.json`, `package-lock.json`

* **Capture [C9.1] : Page tutoriel NodeGoat — A9 Components with Known Vulnerabilities**
    ![Capture C9.1 - Tutoriel NodeGoat A9](screenshots/C9.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat pour la catégorie A9 — Using Components with Known Vulnerabilities. Cette capture établit la baseline avant l'audit des dépendances npm.
    * **Lien CA :** CA-A9-00.

* **Capture [C9.2] : Élément technique mesurable — Inventaire des vulnérabilités via `npm audit`**
    ![Capture C9.2 - npm audit](screenshots/C9.2_technique.png)
    * **Légende :** Sortie de `npm audit` sur le code applicatif de NodeGoat avant remédiation. Périmètre complet (incluant les dépendances de développement) : **707 vulnérabilités** dont **80 critiques**, **386 hautes**, **191 modérées** et **50 basses**, sur 1481 paquets scannés. Périmètre runtime uniquement (`npm audit --production`) : **158 vulnérabilités** dont **27 critiques**, **90 hautes**, **27 modérées** et **14 basses**, sur 463 paquets. Les paquets vulnérables incluent `marked`, `body-parser`, `express` historiques et la chaîne `grunt-contrib-nodeunit > nodeunit > tap > nyc > babel-traverse` (RCE critique non patchée en chaîne dev).
    * **Lien CA :** CA-A9-01.

### Observations complémentaires
* **Commandes :** `npm audit` (périmètre complet) et `npm audit --production` (runtime uniquement).
* **Décomposition :** 197 vulnérabilités corrigeables automatiquement, 105 nécessitent une montée de version majeure (risque de rupture), 405 nécessitent une revue manuelle.
* **Packages concernés :** `marked` (XSS / DoS), `body-parser` (prototype pollution), chaîne `babel-traverse` (RCE), `express` ancien (CVEs HTTP request smuggling).

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Ensemble de l'application (toutes les routes et fonctionnalités utilisant les dépendances vulnérables), serveur Node.js.
* **Menace / Acteur :** Attaquant exploitant des CVEs publiques contre des versions de bibliothèques connues et non mises à jour.
* **Impact CIA :**
    * **Confidentialité :** Variable selon la CVE — de fuite d'informations à accès non autorisé complet.
    * **Intégrité :** Variable — prototype pollution peut permettre de modifier le comportement de l'application.
    * **Disponibilité :** Élevé — les CVEs de type DoS (Denial of Service) dans `body-parser` peuvent saturer le serveur.
* **Priorité :** P1 pour les CVE critiques, P2 pour les hautes
* **Mapping OWASP Top 10:2025 :** A06:2025 – Vulnerable and Outdated Components

**Analyse rédigée :**
L'application NodeGoat utilise des versions figées de dépendances npm qui accumulent des vulnérabilités connues (CVEs) depuis leur version de publication. Ces vulnérabilités sont publiquement documentées sur la NVD (National Vulnerability Database) et exploitables par n'importe quel attaquant connaissant la version du composant (révélée par l'en-tête `X-Powered-By` ou par énumération). L'absence de processus de mise à jour des dépendances (pas de `npm audit` en CI/CD, pas de Dependabot) signifie que ces vulnérabilités s'accumulent sans être traitées. La commande `npm audit` révèle des vulnérabilités de prototype pollution, d'injection et de déni de service dans les composants utilisés. Le risque est amplifié par le fait que ces bibliothèques sont au cœur du traitement des requêtes HTTP, maximisant la surface d'exposition.

---

## 4.3 Remédiation Applicative

* **Capture [C9.3] : Preuve de modification — Mise à jour ciblée de `marked`**
    ![Capture C9.3 - npm install marked](screenshots/C9.3_diff_correctif.png)
    * **Légende :** Mise à jour ciblée du paquet `marked` (parseur Markdown utilisé par la route `/memos`, cf. A3) depuis la version historique vers `marked@4.3.0`. Sortie `npm ls marked --depth=0` confirmant l'installation effective de la version corrigée dans `node_modules`, et inspection de `package.json` montrant la déclaration `"marked": "^4.0.0"`. Cette approche ciblée (vs `npm audit fix --force`) évite les ruptures sur des montées majeures non testées tout en éliminant les CVEs spécifiques au paquet à fort impact.
    * **Lien CA :** CA-A9-02.

* **Capture [C9.4] : Preuve de l'efficacité — Décompte `npm audit` après remédiation**
    ![Capture C9.4 - npm audit après correction](screenshots/C9.4_apres_correctif.png)
    * **Légende :** Décompte `npm audit` après mise à jour de `marked`. Périmètre complet : **696 vulnérabilités** (vs 707 avant — soit 11 corrigées, dont 5 hautes et 6 modérées). Périmètre runtime (`--production`) : **152 vulnérabilités** (vs 158 — soit 6 corrigées : 3 hautes et 3 modérées sur le périmètre qui compte en production). L'application reste fonctionnelle après mise à jour (HTTP 200 sur `/login` confirmé). Le reliquat de vulnérabilités résiduelles est principalement situé dans la chaîne de dépendances de dev (grunt, nyc, babel-traverse) sans impact runtime, et nécessite des montées majeures pour être éliminé.
    * **Lien CA :** CA-A9-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
La mise à jour ciblée d'un paquet à fort impact (`marked` dans ce cas) est la mesure primaire car elle élimine des CVEs précises sans risquer de casser l'application : seul le paquet ayant un correctif compatible est mis à jour, vs un `npm audit fix --force` qui ferait des montées majeures massives. Cette approche s'aligne sur le principe "do no harm" : un audit qui casse l'application en production est pire qu'un audit qui laisse certaines vulnérabilités en dérogation documentée. Le fichier `package-lock.json` doit être commité pour garantir la reproductibilité des versions installées (l'environnement de prod doit refléter exactement ce qui a été audité). Le filtre `--production` permet de prioriser les vulnérabilités à risque réel (paquets runtime) vs celles présentes uniquement en environnement de développement. En défense en profondeur, il est recommandé d'intégrer `npm audit --production` dans la pipeline CI/CD (blocage du déploiement si des vulnérabilités critiques sont détectées), de configurer Dependabot ou Renovate pour des PR automatiques de mise à jour, et d'établir une politique de dérogation documentée pour les vulnérabilités sans correctif disponible (risque accepté, mitigé par d'autres contrôles, ou planifié pour la prochaine montée majeure).

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A9-00** | La catégorie A9 du tutoriel NodeGoat est identifiée et contextualisée. | Capture [C9.1] |
| **CA-A9-01** | `npm audit` révèle des vulnérabilités critiques/hautes dans les dépendances actuelles. | Capture [C9.2] |
| **CA-A9-02** | Le paquet `marked` est mis à jour vers v4.3.0 ; `package.json` et `package-lock.json` reflètent la nouvelle version. | Capture [C9.3] |
| **CA-A9-03** | `npm audit` après correction montre une diminution mesurable des vulnérabilités (−11 total / −6 production), l'application reste fonctionnelle (HTTP 200). | Capture [C9.4] |
