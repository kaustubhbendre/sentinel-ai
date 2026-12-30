# Sentinel AI 🛡️

![Python](https://img.shields.io/badge/PYTHON-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FASTAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLITE_FTS5-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![JavaScript](https://img.shields.io/badge/JAVASCRIPT-323330?style=for-the-badge&logo=javascript&logoColor=F7DF1E)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white)
![Windows](https://img.shields.io/badge/WINDOWS-0078D4?style=for-the-badge&logo=windows&logoColor=white)

## What is this?

Sentinel AI is an intelligent, privacy-first device diagnostic, security, and 3-level safe repair software built to keep laptops, desktops, and supported devices healthy.

Download the [Windows Release (v2.1.0)](https://github.com/kaustubhbendre/sentinel-ai/releases/latest).

**This software is free and open-source under the MIT License.** You can fork, run, or customize it for your own use. Please don't forget to leave a ⭐ if you like Sentinel AI!

![Sentinel AI Dashboard Preview](assets/dashboard-preview.png)

## Features

✅ Open source (MIT licensed — free to use and customize)  
✅ Real-time device scanning + **live CPU / RAM / Storage / Battery telemetry strip**  
✅ **Health Score Trend chart** tracking device health across encrypted scans  
✅ **Installable Mobile App (PWA)** — add Sentinel AI directly to Android, iOS & tablet home screens with offline app shell & native-like bottom navigation  
✅ **Pro Cyber-Glass UI** with smooth subtle animations, radar scan indicator, count-up radial gauges & `prefers-reduced-motion` support  
✅ One-click **Copy Diagnostic Summary** for sharing cleanly with repair technicians  
✅ 3-level safe repair system (Level 1 auto-fix minor, Level 2 user-approved moderate, Level 3 expert guidance)  
✅ Dry-run preview before cleaning stale OS temporary files  
✅ Offline SQLite FTS5 knowledge base with optional Groq AI plain-English explanations  
✅ Strong security: PBKDF2-SHA256 auth, RBAC, AES-256-GCM encrypted reports & SHA-256 hash-chained audit log  
✅ Ed25519 signature verification helper for secure software updates  
✅ Privacy-first: never scans personal files, filenames, hostnames, or usernames  
✅ Standalone Windows executable (`SentinelAI.exe`) with custom logo & auto-opening browser dashboard  
✅ REST + mobile companion API (`POST /api/mobile/scan`) ready for future Android/iOS apps  

## Quick Start

### Option 1: Download Windows App (Easiest)
1. Download **`SentinelAI.exe`** from the [Latest Release](https://github.com/kaustubhbendre/sentinel-ai/releases/latest).
2. Double-click to launch — your browser opens automatically to `http://127.0.0.1:8000`.
3. Create your local Admin account and click **Scan Device**.

### Option 2: Run from Source
```bash
git clone https://github.com/kaustubhbendre/sentinel-ai.git
cd sentinel-ai
pip install -r requirements.txt
python launcher.py
```

### Other Commands
```bash
python main.py                  # Quick terminal device scan
python main.py --json           # Export scan report as JSON
python main.py --web            # Start FastAPI server only
python main.py --legacy         # Run legacy multi-agent demo loop
python build_exe.py             # Build standalone Windows SentinelAI.exe
pytest tests -v                 # Run automated test suite (48 tests)
```

Optional: copy `.env.example` to `.env` and add `GROQ_API_KEY` for live Groq LLM explanations (works 100% offline without it).

## Project Structure

```text
sentinel-ai/
├── scanners/       # Cross-platform device profiler, health, temp & security scanners
├── actions/        # 3-level RepairEngine, AIAdvisor, and legacy ActionEngine
├── rag/            # Offline SQLite FTS5 KnowledgeStore & RAGEngine
├── security/       # PBKDF2/RBAC auth, AES-256-GCM vault, Ed25519 & audit chain
├── api/            # FastAPI REST + SSE progress + mobile companion API
├── web/            # Lightweight HTML/CSS/JS dashboard SPA (no build step)
├── assets/         # Custom logo, Windows .ico & dashboard preview
├── tests/          # Unit, security, scanner & API tests (47 passing)
├── launcher.py     # Auto-opening local desktop launcher
├── build_exe.py    # PyInstaller single-file .exe builder
└── main.py         # Unified CLI & server entrypoint
```

## Mobile App Installation (Android & iOS)

Sentinel AI ships as an **installable Progressive Web App (PWA)** with full-screen standalone mode and offline shell caching:
- **Android (Chrome):** Open Sentinel AI → tap **⋮** → **Install app / Add to Home screen**.
- **iPhone / iPad (Safari):** Open Sentinel AI → tap **Share (↑)** → **Add to Home Screen**.
- **Desktop (Chrome / Edge):** Click **Install App** in the sidebar footer.

> *Platform note:* Mobile OS sandboxes (Android/iOS) only permit reading safe device telemetry (battery, storage, RAM, OS security status). Inside the **Mobile App** tab, users can run a quick permitted check connected directly to `POST /api/mobile/scan`.

## Integrity (v2.1.0)

`SentinelAI.exe` SHA-256: *(updated upon each release build — check the [latest release page](https://github.com/kaustubhbendre/sentinel-ai/releases/latest))*

## Author

**Kaustubh Bendre** — BSc IT, Mumbai University  
[GitHub](https://github.com/kaustubhbendre) · [LinkedIn](https://www.linkedin.com/in/kaustubh-bendre-47b0502a9/) · [Portfolio](https://kaustubhbendre.github.io/devdeck-portfolio/)

## License

This project is licensed under the [MIT License](LICENSE).
