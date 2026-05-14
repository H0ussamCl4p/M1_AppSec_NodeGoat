# Catégorie A4 : Insecure Direct Object References (IDOR)

---

## 4.1 Constats (Baseline)
> Diagnostic technique initial de l'application NodeGoat pour la catégorie A4.

* **URL de l'application :** http://192.168.11.109:4000
* **Identifiants utilisés :** user1 / User1_123 (puis tentative avec userId d'un autre compte)
* **Routes consultées :** /allocations/:userId

* **Capture [C4.1] : Page tutoriel NodeGoat — A4 IDOR**
    ![Capture C4.1 - Tutoriel NodeGoat A4](screenshots/C4.1_tutorial.png)
    * **Légende :** Interface du tutoriel NodeGoat pour la catégorie A4 — Insecure Direct Object References. Cette capture établit la baseline avant l'analyse du contrôle d'accès sur les ressources utilisateurs.
    * **Lien CA :** CA-A4-00.

* **Capture [C4.2a] : Accès aux données de user2 depuis la session de user1**
    ![Capture C4.2a - IDOR vers user2](screenshots/C4.2_technique.png)
    * **Légende :** Connecté en tant que `user1` (id=2), modification manuelle de l'URL `/allocations/2` → `/allocations/3` (id de user2). Dans `app/routes/allocations.js` la ligne `const { userId } = req.params` lit l'identifiant directement depuis l'URL sans vérifier l'appartenance, et la page retourne 200 OK avec les allocations financières de `user2`.
    * **Lien CA :** CA-A4-01.

* **Capture [C4.2b] : Accès aux données admin depuis la session de user1**
    ![Capture C4.2b - IDOR vers admin](screenshots/C4.2_technique_admin.png)
    * **Légende :** Même session `user1`, URL `/allocations/1` (id de admin) : la route retourne les allocations de l'administrateur. L'énumération séquentielle des `_id` MongoDB (1, 2, 3) rend l'exploitation triviale — aucun jeton d'accès ni vérification de rôle n'est appliqué.
    * **Lien CA :** CA-A4-01.

### Observations complémentaires
* **Paramètre vulnérable :** `userId` dans l'URL `/allocations/:userId`.
* **Absence de contrôle :** la route ne compare pas `req.params.userId` avec `req.session.userId`.
* **Résultat observable :** modification manuelle de l'ID dans l'URL affiche les données d'un autre utilisateur (200 OK).

---

## 4.2 Analyse du Risque (Gouvernance)

* **Actif(s) impacté(s) :** Données financières d'allocation de tous les utilisateurs, données de profil.
* **Menace / Acteur :** Utilisateur authentifié malveillant énumérant les IDs d'autres utilisateurs.
* **Impact CIA :**
    * **Confidentialité :** Critique — un utilisateur peut lire les données financières de n'importe quel autre compte.
    * **Intégrité :** Élevé — si des routes de modification existent avec le même défaut, un utilisateur peut altérer les données d'autrui.
    * **Disponibilité :** Faible — pas d'impact direct.
* **Priorité :** P1 (Critique)
* **Mapping OWASP Top 10:2025 :** A01:2025 – Broken Access Control

**Analyse rédigée :**
La route `/allocations/:userId` de NodeGoat utilise l'identifiant de l'objet cible directement depuis l'URL (`req.params.userId`) sans vérifier que cet identifiant appartient à l'utilisateur authentifié (`req.session.userId`). Ce type de vulnérabilité, classé IDOR (Insecure Direct Object Reference), permet à tout utilisateur authentifié d'accéder aux ressources de n'importe quel autre utilisateur en devinant ou en énumérant les identifiants (les ObjectIDs MongoDB sont séquentiels ou prévisibles dans certaines configurations). Le contrôle d'accès est inexistant côté serveur : la seule protection implicite est que l'ID n'est pas affiché sur l'interface, mais cette sécurité par l'obscurité est triviale à contourner. Selon le principe OWASP "deny by default", toute ressource non publique doit exiger une vérification d'appartenance côté serveur.

---

## 4.3 Remédiation Applicative

* **Capture [C4.3] : Preuve de modification — `allocations.js` après correction**
    ![Capture C4.3 - Diff allocations.js](screenshots/C4.3_diff_correctif.png)
    * **Légende :** Sortie `cat /home/node/app/app/routes/allocations.js` après remédiation. Deux changements combinés : (1) `const { userId } = req.session` remplace `req.params` comme source d'identité ; (2) en début de handler, le contrôle `if (req.params.userId && req.params.userId !== String(req.session.userId)) return res.status(403).send("Forbidden")` rejette explicitement toute tentative d'accès croisé en HTTP 403.
    * **Lien CA :** CA-A4-02.

* **Capture [C4.4a] : Accès légitime préservé — HTTP 200**
    ![Capture C4.4a - Accès légitime](screenshots/C4.4a_legit.png)
    * **Légende :** Session `user1` (id=2) accédant à `/allocations/2` : la route retourne HTTP 200 avec ses propres allocations. La fonctionnalité utilisateur est intacte après remédiation.
    * **Lien CA :** CA-A4-03.

* **Capture [C4.4b] : Accès croisé rejeté — HTTP 403 Forbidden**
    ![Capture C4.4b - Accès rejeté](screenshots/C4.4b_forbidden.png)
    * **Légende :** Même session `user1`, URL `/allocations/3` : la route retourne HTTP 403 Forbidden avant toute requête en base. Le contrôle "deny-by-default" en début de handler bloque l'IDOR.
    * **Lien CA :** CA-A4-03.

**Pourquoi cette remédiation ? (6 à 10 lignes) :**
La mesure primaire est l'utilisation de `req.session.userId` comme référence d'autorisation côté serveur : la session est contrôlée par le serveur et ne peut pas être manipulée par le client, contrairement aux paramètres d'URL. Le vérification explicite `req.params.userId !== req.session.userId` implémente le principe "deny-by-default" : tout accès à une ressource appartenant à un autre utilisateur est rejeté avec un code HTTP 403, indépendamment de la présence ou non du paramètre dans l'URL. Cette approche s'applique à toutes les routes sensibles (allocations, profil, transactions) et doit être systématisée via un middleware d'autorisation réutilisable. En défense en profondeur, les identifiants internes (MongoDB ObjectIDs) ne doivent pas être exposés directement dans les URLs ; des identifiants opaques ou des tokens d'accès par ressource sont préférables.

---

## 4.4 Preuves & Critères d'Acceptation

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-A4-00** | La catégorie A4 du tutoriel NodeGoat est identifiée et contextualisée. | Capture [C4.1] |
| **CA-A4-01** | L'accès aux données d'un autre utilisateur via modification d'URL est démontré (user2 et admin depuis la session user1). | Captures [C4.2a], [C4.2b] |
| **CA-A4-02** | La route est modifiée pour utiliser `req.session.userId` et rejeter les accès croisés (403). | Capture [C4.3] |
| **CA-A4-03** | Un accès avec un ID étranger retourne 403 ; l'accès légitime retourne 200. | Captures [C4.4a], [C4.4b] |
