"""
build_exe.py
Packages Sentinel AI into a single standalone Windows executable: dist/SentinelAI.exe

Usage:
  py -3.12 build_exe.py
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def build() -> int:
    sep = ";" if os.name == "nt" else ":"
    web_data = f"{ROOT / 'web'}{sep}web"

    hidden_imports = [
        "api.server",
        "uvicorn.logging",
        "uvicorn.loops.auto",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.lifespan.on",
        "cryptography.hazmat.primitives.ciphers.aead",
        "cryptography.hazmat.primitives.asymmetric.ed25519",
        "psutil",
        "sqlite3",
    ]

    icon_path = ROOT / "assets" / "sentinel_ai.ico"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        "SentinelAI",
        "--add-data",
        web_data,
        "--distpath",
        str(ROOT / "dist"),
        "--workpath",
        str(ROOT / "build"),
        "--specpath",
        str(ROOT / "build"),
    ]
    if icon_path.is_file():
        cmd.extend(["--icon", str(icon_path)])
    for mod in hidden_imports:
        cmd.extend(["--hidden-import", mod])
    cmd.append(str(ROOT / "launcher.py"))

    print("Building SentinelAI executable...")
    print(" ".join(cmd))
    result = subprocess.run(cmd, cwd=str(ROOT), check=False)
    if result.returncode == 0:
        exe = ROOT / "dist" / ("SentinelAI.exe" if os.name == "nt" else "SentinelAI")
        print(f"\nBuild complete! Executable: {exe}")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(build())
