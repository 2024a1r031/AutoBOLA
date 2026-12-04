# AutoBOLA

AutoBOLA is a scanner that detects BOLA/IDOR (Broken Object Level Authorization) vulnerabilities in REST APIs.

**Live demo:** https://autobola.onrender.com/dashboard (the free plan sleeps when idle, so the first load can take 30-60 seconds)

## Problem

BOLA is one of the most common API vulnerabilities. When a server returns or changes an object based on its ID but does not check whether the requesting user owns that object, any user can read, edit, or delete another user's data. It ranks at the top of the OWASP API Security Top 10.

## Approach

For each endpoint, AutoBOLA creates two users:
- **Victim:** creates an object and sets a secret marker in its data.
- **Attacker:** uses the same object ID to try to read, edit, or delete it.

The verdict does not rely on HTTP status codes alone. The scanner also checks the resource state:
- **GET:** does the attacker's response contain the victim's marker?
- **PUT/PATCH:** the scanner re-reads the victim's object to check whether the data changed.
- **DELETE:** does the victim's object still exist?

For comparison, a **naive** detector is included. It flags any 2xx response as vulnerable. This shows how status-code-only checks produce false alarms on decoy endpoints.

## Architecture

- `scanner/detector.py`: core detector. Builds victim and attacker, runs the baseline and the attack, and verifies with resource state.
- `scanner/client.py`, `spec_parser.py`, `utils.py`: HTTP client, OpenAPI parsing, helpers.
- `scanner/metrics.py`: TP, FP, FN, TN, precision, recall, accuracy, FP rate.
- `scan.py`: CLI entry point.
- `labels.yaml`: ground truth. All metrics are calculated against it.
- `target_api/app.py`: demo API. Run with `VULNERABLE=1` or `VULNERABLE=0`.
- `main.py`: FastAPI backend (`/dashboard`, `/scan`, `/scan/stream`, `/scan/stop`).
- `dashboard.html`: single-page UI with live progress, summary cards, detector comparison, results table, and JSON/CSV download.

## Setup

```bash
git clone https://github.com/2024a1r031/AutoBOLA.git
cd AutoBOLA
git checkout fix/dashboard-uses-real-detector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Start the target API (vulnerable mode):

```bash
VULNERABLE=1 uvicorn target_api.app:app --port 8000
```

In a second terminal, start the dashboard backend:

```bash
AUTOBOLA_TARGET_URL=http://127.0.0.1:8000 uvicorn main:app --port 8001
```

Then open http://127.0.0.1:8001/dashboard in your browser.

Run a CLI scan:

```bash
python scan.py --config configs/own_api.yaml --base-url http://127.0.0.1:8000 --labels labels.yaml --out report.json
```

Run tests:

```bash
python -m pytest -q
```

## Results

Own API (7 object-level operations, compared against `labels.yaml`):

| Detector | TP | FP | FN | TN | FP rate |
|---|---|---|---|---|---|
| AutoBOLA (state-based) | 4 | 0 | 0 | 3 | 0.0 |
| Naive (status-code only) | 4 | 2 | 0 | 1 | 0.667 |

### VAmPI subset (4 endpoint checks)

| Run | Detector | TP | FP | FN | TN |
|---|---|---|---|---|---|
| Vulnerable | AutoBOLA | 2 | 0 | 0 | 2 |
| Vulnerable | Naive | 2 | 1 | 0 | 1 |
| Secure | AutoBOLA | 0 | 0 | 0 | 4 |
| Secure | Naive | 0 | 1 | 0 | 3 |

Both naive false positives come from the `/notes` decoy endpoints (PUT and DELETE). They return 200 but do not change the data.

## Limitations

- The dataset is small: 7 object-level operations, and the endpoints were designed by the team. This is not an independent benchmark.
- VAmPI was run on a subset of 4 endpoint checks (results in results/vampi_*.json). The full benchmark is still pending.- AI remediation is not built yet (requires an LLM API key).
- Docker-based fix verification is not built yet.
- The dashboard has no login. Only the demo target is allowed, but anyone who can reach the page can start a scan.
- The rate limit (20 scans per 10 minutes) is per IP. Users on a shared network share one IP and one quota.
- In-memory data resets when the server restarts.
- Free Render does not run Docker.
- No PDF report or scan history yet. JSON and CSV downloads are available.

## Future Work

- VAmPI benchmark (requires Docker)
- AI-based remediation suggestions, clearly labelled as AI or rule-based fallback
- Docker-based fix verification (re-prove the vulnerability after a patch)
- Evaluation on a larger dataset

## License

TBD: add the license chosen by the team.
