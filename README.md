# `root@cyberlens:~#`

<div align="center">

#  CyberLens

### `See the vulnerabilities. Understand the risks.`

**An intelligent web security assessment platform.**

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-Frontend-61DAFB?style=flat-square&logo=react&logoColor=black)](https://react.dev/)
[![License](https://img.shields.io/badge/Status-Development-orange?style=flat-square)]()

`[ SYSTEM ONLINE ]` ` [ PASSIVE RECON ]` ` [ SECURITY ANALYSIS ]`

</div>

---

## `01 // SYSTEM OVERVIEW`

CyberLens is a web-based vulnerability assessment platform designed to analyze web applications, identify potential security weaknesses, and present findings through an interactive dashboard.

It combines reconnaissance, security analysis, risk scoring, and reporting into one interface.

```bash
root@cyberlens:~# ./cyberlens --initialize

[+] Loading security modules...
[+] Initializing reconnaissance engine...
[+] Connecting to database...
[+] Loading vulnerability intelligence...
[✓] CyberLens initialized successfully.
```

## `02 // FEATURES`

| Module | Description |
|---|---|
| HTTP Reconnaissance | Analyze HTTP responses and server behavior |
| DNS Analysis | Discover DNS records and configuration |
| WHOIS Intelligence | Retrieve domain registration information |
| SSL/TLS Analysis | Inspect certificate and TLS configuration |
| Security Headers | Identify missing or weak HTTP security headers |
| Technology Detection | Fingerprint publicly exposed technologies |
| OWASP Analysis | Identify potential OWASP-related security indicators |
| Risk Assessment | Calculate security risk scores |
| Scan History | Store and review previous assessments |
| Report Generation | Generate structured scan reports |

## `03 // SCREENSHOTS`

### Scanner dashboard

The main interface for selecting an assessment mode, entering a target, and monitoring the scanner overview.

![CyberLens scanner dashboard](/01-scanner-dashboard.webp)

### Assessment in progress

The assessment dialog displays the workflow stages, progress, and diagnostic events.

![CyberLens scan in progress](/02-scan-in-progress.webp)

### Assessment completed

The completed workflow confirms that processing has finished and provides access to the results dashboard.

![CyberLens scan completed](/03-scan-completed.webp)

### Assessment results

The dashboard presents the security posture, finding confidence, identified weaknesses, TLS information, severity distribution, and detailed assessment sections.

![CyberLens assessment results](/04-assessment-results.webp)

## `04 // TECH STACK`

```text
CYBERLENS/
│
├── FRONTEND
│   ├── React
│   ├── TypeScript
│   ├── Vite
│   └── Tailwind CSS
│
├── BACKEND
│   ├── Python
│   ├── FastAPI
│   ├── SQLAlchemy
│   └── HTTPX
│
├── DATABASE
│   ├── PostgreSQL
│   ├── Supabase
│   └── Alembic
│
└── SECURITY
    ├── DNS Intelligence
    ├── WHOIS
    ├── SSL/TLS
    ├── HTTP Analysis
    └── OWASP Checks
```

## `05 // INSTALLATION`

### Clone the repository

```bash
git clone https://github.com/charan-cyber-1/CyberLens.git

cd CyberLens
```

### Backend setup

```bash
cd backend

python -m venv .venv

# Linux
source .venv/bin/activate

# Windows
.venv\Scripts\activate

pip install -r requirements.txt
```

Configure your environment variables using `.env.example`.

### Start the backend

```bash
uvicorn app.main:app --reload
```

### Frontend setup

Open another terminal:

```bash
cd frontend

npm install

npm run dev
```

> **Setup note:** These commands assume the repository uses the directory structure and entry point shown below. If your current source tree uses different names, update the commands to match the actual project files.

## `06 // PROJECT STRUCTURE`

```text
CyberLens/
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── scanner/
│   │   └── main.py
│   │
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   ├── public/
│   └── package.json
│
├── docs/
│   └── screenshots/
│
├── README.md
└── .gitignore
```

## `07 // ROADMAP`

- [x] Core backend architecture
- [x] HTTP reconnaissance
- [x] DNS and WHOIS analysis
- [x] SSL/TLS inspection
- [x] Security header analysis
- [x] Risk scoring and findings
- [x] Frontend dashboard integration
- [x] Scan history integration
- [ ] Cloud deployment
- [ ] Extended vulnerability detection
- [ ] Further security testing and optimization

## `08 // SECURITY & RESPONSIBLE USE`

CyberLens is intended for authorized security assessment and educational purposes.

- Only scan systems you own or have explicit permission to assess.
- Do not use the platform for unauthorized security testing.
- Treat scan results as indicators requiring manual validation.
- Never expose API secrets, database credentials, or private keys.
- Respect target policies, rate limits, and applicable laws.

Automated assessment cannot guarantee that a target is secure. Findings may require manual verification and additional testing.

## `09 // DEVELOPER`

**Developed by [charan-cyber-1](https://github.com/charan-cyber-1)**

Cybersecurity | Artificial Intelligence | Web Security

---

<div align="center">

```text
[ CYBERLENS TERMINAL ]
> Observe.
> Analyze.
> Secure.
```

**Built with curiosity. Driven by security.**

</div>
