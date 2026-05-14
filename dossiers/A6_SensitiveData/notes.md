# Catégorie A6 : Sensitive Data Exposure

---

## 4.1 Constats (Baseline)
> Diagnostic technique initial de l'application NodeGoat pour la catégorie A6.

* **URL de l'application :** http://192.168.11.109:4000
* **Outil utilisé :** Accès direct à MongoDB (mongo shell) ou consultation du code source
* **Fichier analysé :** `app/data/user-dao.js`

* **Capture [C6.1] : Page tutoriel NodeGoat — A6 Sensitive Data Exposure**
    ![Capture C6.1 - Tutoriel NodeGoat A6](screenshots/C6.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat pour la catégorie A6 — Sensitive Data Exposure. Cette capture établit la baseline avant l'analyse du stockage des mots de passe et des données sensibles.
    * **Lien CA :** CA-A6-00.

* **Capture [C6.2] : Élément technique mesurable — Mot de passe en clair dans MongoDB**
    ![Capture C6.2 - Mot de passe en clair](screenshots/C6.2_technique.png)
    * **Légende :** Après désactivation du hachage dans `app/data/user-dao.js` (substitution de `password: bcrypt.hashSync(password, ...)` par `password: password`) et inscription d'un utilisateur de test `vulnuser` via le formulaire `/signup`, la requête `db.users.find({userName:"vulnuser"})` retourne le mot de passe `"Plaintext_123"` en texte clair, lisible par tout acteur ayant accès à la base. Toute compromission de la base — sauvegarde divulguée, port MongoDB 27017 exposé, injection NoSQL — expose immédiatement les credentials.
    * **Lien CA :** CA-A6-01.

### Observations complémentaires
* **Fichier source :** `app/data/user-dao.js` — champ `password` stocké en texte clair.
* **Vecteur d'exploitation :** Compromission de la base MongoDB (port 27017 sans authentification par défaut en dev), injection NoSQL, ou sauvegarde de base divulguée.
* **Données exposées :** mots de passe de tous les utilisateurs, potentiellement réutilisés sur d'autres services.

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Comptes utilisateurs (mots de passe), données financières associées, comptes externes si les mots de passe sont réutilisés.
* **Menace / Acteur :** Attaquant ayant compromis la base de données (SQLi, accès direct MongoDB non authentifié), administrateur malveillant, accès non autorisé à des sauvegardes.
* **Impact CIA :**
    * **Confidentialité :** Critique — tous les mots de passe lisibles en clair depuis la base de données.
    * **Intégrité :** Élevé — un attaquant connaissant les mots de passe peut s'authentifier et modifier des données.
    * **Disponibilité :** Faible — pas d'impact direct.
* **Priorité :** P1 (Critique)
* **Mapping OWASP Top 10:2025 :** A02:2025 – Cryptographic Failures

**Analyse rédigée :**
NodeGoat stocke les mots de passe utilisateurs en texte clair dans la collection MongoDB `users`. Cette pratique constitue une violation fondamentale des bonnes pratiques de sécurité : en cas de compromission de la base (via injection NoSQL, accès direct au port MongoDB 27017, ou fuite de sauvegarde), tous les mots de passe sont immédiatement exploitables sans aucune phase de craquage. De plus, les utilisateurs réutilisant leurs mots de passe sur d'autres services (email, banque) voient ces comptes également compromis. Les mots de passe doivent être transformés par une fonction de hachage à sens unique, adaptée aux mots de passe, avec sel aléatoire par utilisateur. `bcrypt` est la référence pour Node.js : son facteur de coût (work factor) augmente le temps de calcul par tentative de brute-force, rendant le craquage massif prohibitif même avec une base compromise.

---

## 4.3 Remédiation Applicative

* **Capture [C6.3] : Preuve de modification — `user-dao.js` après restauration de bcrypt**
    ![Capture C6.3 - Diff user-dao.js](screenshots/C6.3_diff_correctif.png)
    * **Légende :** Sortie `grep -n 'bcrypt\|password:' /home/node/app/app/data/user-dao.js` après remédiation. Ligne 1 : `const bcrypt = require("bcrypt-nodejs")` (import). Ligne 26 : `password: bcrypt.hashSync(password, bcrypt.genSaltSync())` — chaque nouveau mot de passe est haché avec un sel aléatoire avant insertion. Ligne 58 : `return bcrypt.compareSync(fromUser, fromDB)` — la comparaison à la connexion utilise bcrypt en temps constant, prévenant les timing attacks.
    * **Lien CA :** CA-A6-02.

* **Capture [C6.4] : Preuve de l'efficacité — Hashes bcrypt en base après correction**
    ![Capture C6.4 - Hash en base](screenshots/C6.4_apres_correctif.png)
    * **Légende :** Sortie `db.users.find({userName:{$in:["vulnuser","fixeduser"]}})` dans le shell MongoDB après inscription d'un nouveau test user `fixeduser`. Les deux comptes affichent désormais un champ `password` au format `$2a$10$...` (60 caractères opaques) : le préfixe `$2a$` identifie l'algorithme bcrypt, `10` le cost factor (≈100 ms de calcul par tentative), et la chaîne suivante contient sel et hash. L'authentification avec le mot de passe d'origine fonctionne normalement via `bcrypt.compareSync`.
    * **Lien CA :** CA-A6-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
`bcrypt` est la mesure primaire recommandée pour le stockage des mots de passe car il intègre nativement un sel aléatoire par hash (évitant les attaques par rainbow table) et un facteur de coût configurable qui rend le brute-force exponentiellement plus coûteux en temps et en ressources CPU. Un cost factor de 10 représente environ 100 ms de calcul par hash, négligeable pour un login légitime mais prohibitif pour un attaquant devant tester des millions de combinaisons. La fonction `bcrypt.compareSync()` compare de manière sécurisée en temps constant, prévenant les timing attacks qui pourraient autrement révéler la longueur correcte du mot de passe. En défense en profondeur, la connexion MongoDB doit être authentifiée (utilisateur/mot de passe MongoDB activés avec `--auth`) et le port 27017 ne doit pas être exposé sur les interfaces réseau publiques. Les connexions à la base doivent utiliser TLS en production, et la politique de mots de passe applicative (cf. A2) doit imposer une complexité minimale pour limiter l'efficacité d'une attaque par dictionnaire même contre des hashes.

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A6-00** | La catégorie A6 du tutoriel NodeGoat est identifiée et contextualisée. | Capture [C6.1] |
| **CA-A6-01** | Les mots de passe en clair dans MongoDB sont constatés (code source + shell MongoDB). | Capture [C6.2] |
| **CA-A6-02** | `bcrypt.hash()` et `bcrypt.compare()` sont intégrés dans `user-dao.js`. | Capture [C6.3] |
| **CA-A6-03** | Les mots de passe en base sont des hashes bcrypt (`$2a$10$...`) après inscription. | Capture [C6.4] |
