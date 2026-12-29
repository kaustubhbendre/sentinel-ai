<p align="center">
  <img src="assets/logo-512.png" alt="Sentinel AI Logo" width="128" height="128">
</p>

<h1 align="center">Sentinel AI</h1>

<p align="center">
  <strong>Intelligent Device Diagnostic, Security &amp; 3-Level Safe Repair Software</strong><br>
  <a href="https://github.com/kaustubhbendre/sentinel-ai/releases/latest"><strong>Download SentinelAI.exe for Windows (v2.0.0)</strong></a>
</p>

Sentinel AI is a lightweight, privacy-first Python application that inspects your device, explains problems in plain English, automatically handles safe minor fixes, asks your permission before moderate changes, and points you to professional repair for serious faults.

Built on top of the original BSc IT final-year multi-agent prototype (kept available via `--legacy`).

---

## Key Features

- **Cross-Platform Device Diagnostics (`scanners/`):** Profiles device type (laptop/desktop/mobile), OS, CPU, RAM, storage, battery, uptime, temp-file clutter, exposed risky network ports, Windows Firewall/Defender status, and 24-hour application/system error counts.
- **3-Level Safe Repair Engine (`actions/repair_engine.py`):**
  - **Level 1 · Minor (Safe Auto):** Allow-listed cleanup strictly inside OS temp folders (skips symlinks, locked files, and recent files < 24h; dry-run supported).
  - **Level 2 · Moderate (Approval Required):** Issues a short-lived, single-use approval token bound to the specific finding after explicit user confirmation.
  - **Level 3 · Critical (Professional Guidance):** Never modifies the system automatically; explains likely root causes and recommends qualified repair.
- **Offline AI & Knowledge Base (`rag/knowledge_store.py`, `actions/ai_advisor.py`):** Zero-bloat **SQLite FTS5** verified diagnostic patterns that work completely offline, with optional **Groq** enhancement (`llama-3.1-8b-instant`) for natural explanations.
- **Security & Privacy First (`security/`):**
  - PBKDF2-SHA256 password hashing (200,000 iterations) + HMAC-SHA256 expiring session tokens
  - Role-Based Access Control (`admin`, `technician`, `standard`, `viewer`) + brute-force rate limiting
  - **AES-256-GCM** encrypted scan report storage
  - **SHA-256 hash-chained** tamper-evident audit log with live integrity verification
  - **Ed25519** signature verification helper for secure software updates
  - Never collects personal files, filenames, command-line arguments, usernames, hostnames, MAC addresses, or serial numbers
- **Modern Local Web Dashboard (`api/server.py`, `web/`):** FastAPI + clean HTML/CSS/JS SPA (no Node/React build step, zero external CDN requests) featuring real-time SSE scan progress, radial health/security gauges, plain-English issue cards, approval dialogs, encrypted report history, printable/JSON exports, and audit-chain verification.

---

## Quick Start

```bash
git clone https://github.com/kaustubhbendre/sentinel-ai.git
cd sentinel-ai
pip install -r requirements.txt
```

Optional: copy `.env.example` to `.env` and add `GROQ_API_KEY` if you want live Groq LLM explanations (works 100% offline without it).

### Launch the Desktop App (Auto-Opens Browser)
```bash
python launcher.py
```
Or start the FastAPI server directly:
```bash
python main.py --web
```
Open **http://127.0.0.1:8000** in your browser. On first launch, you'll be prompted to create your local Admin account.

### Build Standalone Windows `.exe`
```bash
pip install pyinstaller
python build_exe.py
```
Outputs `dist/SentinelAI.exe`. When running as a packaged executable, encrypted user data is stored safely inside `%LOCALAPPDATA%\SentinelAI\data`.

### Companion Mobile / Tablet API (`POST /api/mobile/scan`)
Android, iOS, and tablet companion apps can authenticate via `/api/auth/login` and send permitted telemetry (battery %, storage/RAM %, OS version, crash count, OS security flag) to `POST /api/mobile/scan` to receive the same health score, encrypted report storage, and Level 1 / 2 / 3 plain-English guidance.

### Run a Quick Terminal Scan
```bash
python main.py
python main.py --json
```

### Run the Legacy Simulated Multi-Agent Demo
```bash
python main.py --legacy --cycles 3
```

### Run Tests
```bash
pytest tests -v
```

---

## Project Structure

```text
sentinel-ai/
├── scanners/              # Real cross-platform device profiling & health/security scanners
├── actions/               # 3-level safe RepairEngine, AIAdvisor, and legacy ActionEngine
├── rag/                   # Offline SQLite FTS5 KnowledgeStore & RAGEngine
├── security/              # PBKDF2/RBAC auth, AES-256-GCM vault, Ed25519 updates, audit chain
├── api/                   # FastAPI REST + SSE streaming backend
├── web/                   # Lightweight, offline-first HTML/CSS/JS dashboard SPA
├── agents/                # Shared BaseAgent/Anomaly/Severity/RepairLevel + legacy monitors
├── orchestrator/          # Hardened LangGraph multi-agent pipeline (legacy demo)
├── utils/                 # Incident logging helpers
├── tests/                 # Unit, security, scanner, and FastAPI end-to-end tests
├── main.py                # Unified CLI & web launcher
├── requirements.txt       # Minimal, fast-installing dependencies
└── .env.example           # Configuration template
```

---

## Platform Notes

- **Windows / Linux / macOS:** Full read-only CPU, RAM, disk, battery, uptime, temp-cache, and listening-port scanning; Windows additionally probes Firewall, Defender real-time protection, and 24-hour Application/System Event Log error counts.
- **Android / iOS / Tablets (Next Phase):** The FastAPI `/api/*` contract is ready for a thin mobile client. Because mobile OS sandboxes restrict system-level repairs, mobile builds will focus on permitted health telemetry (battery, storage, memory, connectivity, OS security posture).

---

## Author

**Kaustubh Bendre** — BSc IT, Mumbai University  
[GitHub](https://github.com/kaustubhbendre) · [LinkedIn](https://www.linkedin.com/in/kaustubh-bendre-47b0502a9/)

## License
MIT License
