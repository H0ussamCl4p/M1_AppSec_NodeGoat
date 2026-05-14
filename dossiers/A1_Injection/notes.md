# Catégorie A1 : Injection

---

## 4.1 Constats (Baseline)
> Cette section pose le diagnostic technique initial de l'application NodeGoat pour la catégorie A1.

### Étape 1 — Accès au tutoriel NodeGoat
* **URL de l'application :** http://192.168.11.109:4000
* **Identifiants utilisés :** admin / Admin_123
* **Route consultée :** /tutorial

* **Capture [C1.1] : Page tutoriel NodeGoat — A1 Injection**
    ![Capture C1.1 - Tutoriel NodeGoat](screenshots/C1.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat présentant les objectifs de sécurité pour la catégorie A1 : Injection. Cette baseline confirme l'accès initial au lab d'audit avant toute tentative d'exploitation.
    * **Lien CA :** CA-A1-00.

* **Capture [C1.2] : Élément technique mesurable — Injection NoSQL via opérateur `$where`**
    ![Capture C1.2 - Code vulnérable](screenshots/C1.2.png)
    * **Légende :** Extrait du fichier `app/data/allocations-dao.js` : la requête MongoDB utilise `$where` avec interpolation directe du paramètre `threshold` non validé : `{$where: "this.stocks > '${threshold}'"}`. Un payload comme `0';return true;'` contourne le filtre et retourne toutes les allocations de la base. Le fichier `app/data/user-dao.js` présente en complément un stockage des mots de passe en clair (`password: password`) et une comparaison directe (`fromDB === fromUser`) sans hachage.
    * **Lien CA :** CA-A1-01.

### Observations complémentaires
* **Point d'entrée testé :** Paramètre `threshold` (query string) sur la route `/allocations/:userId`.
* **Paramètre vulnérable :** `threshold` injecté directement dans le filtre `$where` de MongoDB.
* **Résultat observable :** Avec `threshold=0';return true;'` — toutes les allocations sont retournées, tous utilisateurs confondus.

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Base de données MongoDB (collection `allocations`), données financières de tous les utilisateurs.
* **Menace / Acteur :** Utilisateur authentifié malveillant manipulant les paramètres de l'URL d'allocation.
* **Impact CIA :**
    * **Confidentialité :** Critique — un attaquant peut exfiltrer les données financières de tous les utilisateurs via l'opérateur `$where`.
    * **Intégrité :** Élevé — des opérateurs JavaScript complexes dans `$where` peuvent modifier le comportement des requêtes de manière imprévisible.
    * **Disponibilité :** Moyen — un payload `$where` contenant une boucle infinie (`while(true){}`) peut bloquer le thread MongoDB.
* **Priorité :** P1 (Critique)
* **Mapping OWASP Top 10:2025 :** A03:2025 – Injection

**Analyse rédigée :**
L'application NodeGoat utilise l'opérateur MongoDB `$where` pour filtrer les allocations selon un seuil (`threshold`) fourni par l'utilisateur. Cet opérateur évalue une expression JavaScript côté serveur MongoDB, et la valeur de `threshold` est interpolée directement dans la chaîne sans validation ni échappement : `{$where: "this.userId == ${parsedUserId} && this.stocks > '${threshold}'"}`. Un attaquant peut injecter du JavaScript arbitraire dans ce paramètre — par exemple `0';return true;'` — pour court-circuiter la condition et retourner toutes les allocations de la base indépendamment de l'utilisateur connecté. En parallèle, les mots de passe sont stockés en texte clair dans la collection `users` (champ `password: password` dans `addUser`) et comparés directement (`fromDB === fromUser`), exposant tous les comptes en cas de compromission de la base.

---

## 4.3 Remédiation Applicative

* **Capture [C1.3] : Preuve de modification — Diff `allocations-dao.js` (avant/après)**
    ![Capture C1.3 - Diff de correction](screenshots/C1.3.png)
    * **Légende :** Modification de `app/data/allocations-dao.js` : remplacement du `$where` avec interpolation par un filtre MongoDB structuré avec `parseInt(threshold)` et validation de plage `[0-99]`. Si le threshold n'est pas un entier valide dans la plage, une erreur est levée. Le `$where` est supprimé — MongoDB utilise désormais des opérateurs de comparaison natifs (`$gt`) sans évaluation JavaScript.
    * **Lien CA :** CA-A1-02.

* **Capture [C1.4] : Preuve de l'efficacité du contrôle (test après correction)**
    ![Capture C1.4 - Test après correction](screenshots/C1.4.jpeg)
    * **Légende :** Test de non-régression : la tentative d'injection `threshold=0';return true;'` retourne désormais une erreur de validation (threshold invalide) ou est traitée comme un entier NaN rejeté. Seul un entier entre 0 et 99 produit un résultat valide. La requête MongoDB n'utilise plus d'opérateur `$where`.
    * **Lien CA :** CA-A1-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
La suppression de l'opérateur `$where` est la mesure primaire indispensable : cet opérateur évalue du JavaScript côté serveur MongoDB, ce qui constitue une surface d'attaque fondamentalement dangereuse pour toute entrée utilisateur. Le remplacement par un filtre MongoDB structuré (`{$gt: parsedThreshold}`) utilise un opérateur de comparaison natif qui n'évalue aucun code JavaScript. L'ajout de `parseInt(threshold, 10)` avec validation de plage (`0 <= x <= 99`) garantit que seule une valeur numérique valide est acceptée — toute chaîne malveillante est rejetée avant d'atteindre la base de données. Cette correction applique le principe OWASP de "safe API" pour les bases de données NoSQL : utiliser des opérateurs structurés plutôt que des chaînes d'évaluation dynamique. En défense en profondeur, les utilisateurs MongoDB devraient avoir des permissions minimales (lecture seule sur les collections nécessaires) et le profiling JavaScript de MongoDB devrait être désactivé en production.

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A1-00** | La catégorie A1 du tutoriel NodeGoat est identifiée et contextualisée avant les tests de sécurité. | Capture [C1.1] |
| **CA-A1-01** | Le `$where` avec interpolation de `threshold` dans `allocations-dao.js` est identifié comme point d'injection NoSQL. | Capture [C1.2] |
| **CA-A1-02** | Le `$where` est remplacé par un filtre `$gt` structuré avec `parseInt` et validation de plage. | Capture [C1.3] |
| **CA-A1-03** | Un payload d'injection (`0';return true;'`) est rejeté ; un threshold valide (ex. `10`) fonctionne normalement. | Capture [C1.4] |
