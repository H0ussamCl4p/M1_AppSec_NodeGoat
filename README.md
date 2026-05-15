<div align="center">

# 🛡️ OWASP NodeGoat — Security Audit

**M1 AppSec** · by **Houssam CHOUBIK**

![Status](https://img.shields.io/badge/status-submitted-success) ![Pages](https://img.shields.io/badge/report-29%20pages-blue) ![OWASP](https://img.shields.io/badge/OWASP%20Top%2010-2025-orange) ![Stack](https://img.shields.io/badge/stack-Node.js%20%7C%20MongoDB%20%7C%20Docker-informational)

</div>

---

# 🛡️ Security Audit: OWASP NodeGoat (M1 AppSec)

End-to-end security audit of **OWASP NodeGoat** — a deliberately vulnerable Node.js application — covering the 10 NodeGoat tutorial categories (A1–A10) mapped to the **OWASP Top 10:2025** framework.

The audit method is consistent across categories: identify the vulnerability, analyze the risk (CIA, priority, mapping), apply a code-level remediation, and prove the fix with screenshots and acceptance criteria (CA).

## 📦 Deliverable

The final report is at [`report/M1_AppSec_NodeGoat_CHOUBIK_Houssam.pdf`](report/M1_AppSec_NodeGoat_CHOUBIK_Houssam.pdf) — 29 pages, all 10 categories covered, 40 acceptance criteria with linked screenshot evidence.

The original project specification is at [`Charges/ProjetOwasp.pdf`](Charges/ProjetOwasp.pdf).

## 🚀 Reproducing the lab environment

### Prerequisites
- VM running Ubuntu Server 24.04 LTS (4 GB RAM, 2 vCPU recommended)
- Network: bridged adapter
- Tooling installed by the setup script: Docker, docker-compose-v2, git, curl

### One-shot install

```bash
chmod +x setup/setup_nodegoat.sh
./setup/setup_nodegoat.sh
```

The script handles everything: APT updates, Docker install + group membership, SSH, NodeGoat clone, container build/start, `--restart unless-stopped` policy, and a 30-iteration health-check loop on port 4000. See section 1.5 of the report for a step-by-step explanation.

### Accessing the app

- **URL:** `http://<VM_IP>:4000`
- **Admin:** `admin / Admin_123`
- **Users:** `user1 / User1_123`, `user2 / User2_123`

## 🗂️ Repository layout

```
.
├── Charges/                       # Project specification (instructor brief)
├── dossiers/                      # Per-category audit notes & screenshots
│   ├── A1_Injection/
│   │   ├── notes.md               # Constats / Analyse / Remédiation / CA
│   │   └── screenshots/           # Evidence (Cn.1 → Cn.4)
│   ├── A2_Authentication/
│   ├── A3_XSS/
│   ├── A4_IDOR/
│   ├── A5_Misconfiguration/
│   ├── A6_SensitiveData/
│   ├── A7_AccessControl/
│   ├── A8_CSRF/
│   ├── A9_Components/
│   └── A10_Redirects/
├── report/                        # Final PDF deliverable
│   └── M1_AppSec_NodeGoat_CHOUBIK_Houssam.pdf
├── setup/                         # Lab provisioning
│   └── setup_nodegoat.sh
└── README.md
```

Each `dossiers/A*/notes.md` follows the same 4-section structure used in the final PDF:
1. **Constats (Baseline)** — tutorial screenshot + technical evidence of the vulnerability
2. **Analyse du Risque** — assets, threat, CIA impact, priority, OWASP 2025 mapping
3. **Remédiation Applicative** — code diff + after-fix evidence + rationale (primary measure vs defense in depth)
4. **Preuves & Critères d'Acceptation** — table of CAs linked to screenshots

## 📚 OWASP mapping summary

| NodeGoat | Title                                  | OWASP 2025 | Priority |
|:--------:|:---------------------------------------|:----------:|:--------:|
| A1       | Injection (NoSQL)                      | A03:2025   | P1       |
| A2       | Broken Authentication & Session Mgmt   | A07:2025   | P1       |
| A3       | Cross-Site Scripting (XSS)             | A03:2025   | P1       |
| A4       | Insecure Direct Object References      | A01:2025   | P1       |
| A5       | Security Misconfiguration              | A05:2025   | P2       |
| A6       | Sensitive Data Exposure                | A02:2025   | P1       |
| A7       | Missing Function Level Access Control  | A01:2025   | P1       |
| A8       | Cross-Site Request Forgery (CSRF)      | A01:2025   | P2       |
| A9       | Components with Known Vulnerabilities  | A06:2025   | P2       |
| A10      | Unvalidated Redirects & Forwards       | A01:2025   | P2       |

## 👤 Author

**Houssam CHOUBIK** — M1 AppSec, année universitaire 2025–2026
