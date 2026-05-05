# GovShield GS-SAS: Government Security – Smart Alert System

A working real-time cybersecurity platform prototype for intrusion detection, data-leakage prevention, intelligent threat alerting, adaptive risk scoring, secure access control, and privacy-aware monitoring.

## Default Accounts

| Role | Username | Password |
|---|---|---|
| Admin | admin | Admin@12345 |
| Analyst/User | analyst | Analyst@12345 |

Change these passwords after first login in a real deployment.

## Run in VS Code / Terminal

```bash
cd govshield_gs_sas
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/Mac:
# source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

Open: http://127.0.0.1:5000

## Production-style WSGI run

```bash
waitress-serve --host=0.0.0.0 --port=8080 app:app
```

## Main Features

- Secure login/logout with role-based access control
- Admin and analyst dashboards
- Real-time system monitoring: CPU, RAM, disk, active connections, process count
- Intrusion event detection using adaptive risk scoring
- Data-leakage prevention scanner for suspicious keywords/patterns
- Intelligent alerting with severity levels and response recommendations
- Event log, alert queue, privacy log, settings page, and evaluation metrics
- Password hashing, session hardening, audit logging, and masked sensitive values

## Safe Prototype Note

This is a defensive academic prototype. It monitors the host it runs on, simulates safe intrusion indicators, scans a controlled DLP sample folder, and does not perform offensive exploitation.
