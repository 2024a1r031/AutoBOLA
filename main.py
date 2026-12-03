"""
AutoBOLA web backend.

/scan runs the REAL evidence-based detector (scan.py -> scanner/detector.py)
against a running target API. Only predefined targets are accepted.

Public-deployment guards:
  * per-client rate limit (RATE_LIMIT scans per RATE_WINDOW seconds)
  * only one scan runs at a time (others get HTTP 409)
  * every scan has a hard timeout

Start the target first, e.g.:  VULNERABLE=1 uvicorn target_api.app:app --port 8000
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse

PROJECT_DIR = Path(__file__).resolve().parent
TARGET_URL = os.getenv("AUTOBOLA_TARGET_URL", "http://127.0.0.1:8000")
ALLOWED_TARGET_CONFIGS = {
    "own-api": ("configs/own_api.yaml", "own-api/vulnerable"),
    "own-api-secure": ("configs/own_api.yaml", "own-api/secure"),
}
RATE_LIMIT = int(os.getenv("AUTOBOLA_RATE_LIMIT", "20"))        # scans per client
RATE_WINDOW = int(os.getenv("AUTOBOLA_RATE_WINDOW", "600"))     # seconds
SCAN_TIMEOUT = 120

app = FastAPI(title="AutoBOLA")
SCAN_LOCK = threading.Lock()
ACTIVE_PROC = None  # currently running scan.py subprocess
_hits = defaultdict(deque)

_hits_lock = threading.Lock()


def client_ip(request: Request) -> str:
    # Render sits behind a proxy, so the real client is the first X-Forwarded-For entry.
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def over_rate_limit(ip: str) -> bool:
    now = time.time()
    with _hits_lock:
        q = _hits[ip]
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return True
        q.append(now)
        return False


@app.get("/dashboard")
def dashboard():
    return FileResponse(PROJECT_DIR / "dashboard.html")


@app.post("/scan")
def run_scan(request: Request, target: str = "own-api"):
    if over_rate_limit(client_ip(request)):
        raise HTTPException(429, f"Too many scans. Limit is {RATE_LIMIT} per {RATE_WINDOW // 60} minutes. Try later.")
    if target not in ALLOWED_TARGET_CONFIGS:
        raise HTTPException(400, f"Unknown target. Allowed: {sorted(ALLOWED_TARGET_CONFIGS)}")
    if not SCAN_LOCK.acquire(blocking=False):
        raise HTTPException(409, "Another scan is running. Wait for it to finish and try again.")

    try:
        config, labels = ALLOWED_TARGET_CONFIGS[target]
        out = Path(tempfile.mkdtemp()) / "scan.json"
        cmd = [sys.executable, str(PROJECT_DIR / "scan.py"), "--config", str(PROJECT_DIR / config),
               "--base-url", TARGET_URL, "--labels", labels, "--out", str(out)]
        try:
            proc = subprocess.run(cmd, cwd=str(PROJECT_DIR), capture_output=True, text=True, timeout=SCAN_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise HTTPException(504, "Scan timed out")
        if proc.returncode != 0 or not out.exists():
            raise HTTPException(502, "Scan failed. Is the target API running at " + TARGET_URL + "? "
                                + proc.stderr[-800:])
        report = json.loads(out.read_text())
        return {"message": "Scan completed", "report": report, "terminal_output": proc.stdout[-4000:]}
    finally:
        SCAN_LOCK.release()


@app.post("/scan/stream")
def scan_stream(request: Request, target: str = "own-api"):
    if over_rate_limit(client_ip(request)):
        raise HTTPException(429, f"Too many scans. Limit is {RATE_LIMIT} per {RATE_WINDOW // 60} minutes. Try later.")
    if target not in ALLOWED_TARGET_CONFIGS:
        raise HTTPException(400, f"Unknown target. Allowed: {sorted(ALLOWED_TARGET_CONFIGS)}")
    if not SCAN_LOCK.acquire(blocking=False):
        raise HTTPException(409, "Another scan is running. Wait for it to finish and try again.")

    def events():
        global ACTIVE_PROC
        config, labels = ALLOWED_TARGET_CONFIGS[target]
        out = Path(tempfile.mkdtemp()) / "scan.json"
        err = tempfile.TemporaryFile(mode="w+")
        proc = None
        try:
            cmd = [sys.executable, str(PROJECT_DIR / "scan.py"), "--config", str(PROJECT_DIR / config),
                   "--base-url", TARGET_URL, "--labels", labels, "--out", str(out), "--stream"]
            proc = subprocess.Popen(cmd, cwd=str(PROJECT_DIR), stdout=subprocess.PIPE, stderr=err, text=True)
            ACTIVE_PROC = proc
            started = time.time()
            for line in proc.stdout:
                if time.time() - started > SCAN_TIMEOUT:
                    proc.kill()
                    yield json.dumps({"type": "error", "message": "Scan timed out"}) + "\n"
                    return
                yield line if line.endswith("\n") else line + "\n"
            rc = proc.wait()
            if rc != 0 or not out.exists():
                err.seek(0)
                yield json.dumps({"type": "error", "message": "Scan failed. Is the target API running at "
                                  + TARGET_URL + "? " + err.read()[-500:]}) + "\n"
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
            ACTIVE_PROC = None
            err.close()
            SCAN_LOCK.release()

    return StreamingResponse(events(), media_type="application/x-ndjson")


@app.post("/scan/stop")
def scan_stop():
    proc = ACTIVE_PROC
    if proc is None or proc.poll() is not None:
        return {"stopping": False, "message": "No scan running"}
    proc.kill()
    # Lock release hone ka wait (max 5 second)
    for _ in range(50):
        if not SCAN_LOCK.locked():
            break
        time.sleep(0.1)
    return {"stopping": True}
