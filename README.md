# 🛡️ Security Audit: OWASP NodeGoat (M1 Project)

---

## 📝 Project Overview
This repository contains the test environment, the audit methodology, and remediation evidence for the **OWASP NodeGoat** application. The goal is to carry out a complete audit covering all 10 vulnerability categories, moving from a theoretical approach to a practical process of “identify, analyze, fix, and prove”.

### 🎯 Deliverable Objectives
* Produce a PDF report of **25 to 45 pages**.
* Map each vulnerability to the **OWASP Top 10:2025** framework.
* Provide technical evidence (screenshots with IDs and captions of 2–4 lines).
* Justify each remediation (6–10 lines of analysis).

---

## 🚀 Quick Start Guide

### 1. Prerequisites
* Operating system: **Ubuntu Server 24.04 (Noble)**.
* Resources: At least 2 GB of RAM recommended.
* Tools: Docker, Docker Compose, Node.js.

### 2. Automated Installation
To rebuild the full environment (MongoDB 4.4, Node.js 12, Docker):
```bash
chmod +x setup/setup_nodegoat.sh
./setup/setup_nodegoat.sh
```

### 3. Application Access
* URL: http://<YOUR_VM_IP>:4000
* Admin: admin / Admin_123
* Users: user1 / User1_123, user2 / User2_123

## Directory Structure
```text
.
├── 🚀 setup/                 # Environment automation scripts
├── 🛡️ dossiers/              # The 10 audit categories (A1 to A10)
│   ├── A1_Injection/         # Audit notes, analysis, and screenshots
│   ├── A2_Auth/              # ...
│   └── A10_Redirects/        # ...
├── 📊 report/                # Summary elements for the final PDF
└── templates/                # Document templates for consistency
```

