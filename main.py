"""
AutoBOLA web backend.

/scan now runs the REAL evidence-based detector (scan.py -> scanner/detector.py)
against a running target API. It no longer uses the legacy two-check scanner.py,
whose hardcoded logic misreported results.

Start the target first, e.g.:  VULNERABLE=1 uvicorn target_api.app:app --port 8000
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

PROJECT_DIR = Path(__file__).resolve().parent
TARGET_URL = os.getenv("AUTOBOLA_TARGET_URL", "http://127.0.0.1:8000")
ALLOWED_TARGET_CONFIGS = {
    "own-api": ("configs/own_api.yaml", "own-api/vulnerable"),
    "own-api-secure": ("configs/own_api.yaml", "own-api/secure"),
}

app = FastAPI(title="AutoBOLA")


@app.get("/dashboard")
def dashboard():
    return FileResponse(PROJECT_DIR / "dashboard.html")


@app.post("/scan")
def run_scan(target: str = "own-api"):
    # Only predefined targets can be scanned from the UI (no arbitrary URLs).
    if target not in ALLOWED_TARGET_CONFIGS:
        raise HTTPException(400, f"Unknown target. Allowed: {sorted(ALLOWED_TARGET_CONFIGS)}")
    config, labels = ALLOWED_TARGET_CONFIGS[target]
    out = Path(tempfile.mkdtemp()) / "scan.json"

    cmd = [sys.executable, str(PROJECT_DIR / "scan.py"), "--config", str(PROJECT_DIR / config),
           "--base-url", TARGET_URL, "--labels", labels, "--out", str(out)]
    try:
        proc = subprocess.run(cmd, cwd=str(PROJECT_DIR), capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        raise HTTPException(504, "Scan timed out")

    if proc.returncode != 0 or not out.exists():
        raise HTTPException(502, "Scan failed. Is the target API running at " + TARGET_URL + "? "
                            + proc.stderr[-800:])
    report = json.loads(out.read_text())
    return {"message": "Scan completed", "report": report, "terminal_output": proc.stdout[-4000:]}

