# 🛡️ Catégorie AX : [Nom de la vulnérabilité]

---

## 4.1 Constats (Baseline)
> Cette section pose le diagnostic technique initial de l'application NodeGoat.

* **Capture [ID_CAPTURE_BASE] : Page Tutoriel NodeGoat**
    * **Légende :** Présentation de l'objectif pédagogique pour la catégorie AX. Cette étape établit la baseline avant toute tentative d'exploitation.
    * **Lien CA :** N/A (Baseline).

* **Capture [ID_CAPTURE_VULN] : Élément technique mesurable**
    * **Légende :** [Décrire ici en 2 à 4 lignes le comportement anormal constaté : injection réussie, cookie non sécurisé, code source vulnérable, etc.].
    * **Lien CA :** CA-AX-01.

---

## 4.2 Analyse du Risque (Gouvernance)
> Analyse synthétique de l'impact métier et technique (Rédiger entre 6 et 10 lignes).

* **Actif(s) impacté(s) :** [Détailler les données ou services touchés].
* **Menace / Acteur :** [Interne/Externe, Authentifié/Anonyme].
* **Impact CIA :** * **Confidentialité :** [Niveau]
    * **Intégrité :** [Niveau]
    * **Disponibilité :** [Niveau]
* **Priorité :** [P1 (Critique) / P2 (Moyen) / P3 (Faible)].
* **Mapping OWASP Top 10:2025 :** [Indiquer la catégorie correspondante dans le référentiel 2025].

---

## 4.3 Remédiation Applicative
> Preuve de la correction et explication de la stratégie de défense choisie.

* **Capture [ID_CAPTURE_DIFF] : Preuve de modification (Diff de code)**
    * **Légende :** Comparaison "Avant / Après" montrant l'application du correctif (ex: utilisation d'une requête paramétrée ou ajout d'un middleware de sécurité).
    * **Lien CA :** CA-AX-02.

* **Capture [ID_CAPTURE_APRES] : Preuve de l'efficacité du contrôle**
    * **Légende :** Test de non-régression montrant que la vulnérabilité n'est plus exploitable (ex: message d'erreur propre, header de sécurité présent).
    * **Lien CA :** CA-AX-03.

**Pourquoi cette remédiation ? (Rédiger entre 6 et 10 lignes) :**
[Expliquer la logique de la correction, l'utilisation éventuelle de la défense en profondeur et comment cela répond aux critères d'acceptation].

---

## 4.4 Preuves & Critères d'Acceptation
> Tableau de synthèse validant la conformité technique de la catégorie.

| ID CA | Critère d'Acceptation | Preuve associée |
| :--- | :--- | :--- |
| **CA-AX-01** | [Description du critère de sécurité, ex: Validation des entrées] | Capture [ID] |
| **CA-AX-02** | [Description du critère, ex: Utilisation de requêtes paramétrées] | Capture [ID] |
| **CA-AX-03** | [Description du critère, ex: Protection contre le rejeu de session] | Capture [ID] |

---