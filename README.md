# LifeShield

Privacy-preserving, local-first AI-powered endpoint security agent for Windows.
Research/prototype project — not a replacement for commercial antivirus/EDR.

> 📖 **Handover & Master Architecture Guide**: See [`docs/COLLECTIVE_STATE_AND_ROADMAP.md`](docs/COLLECTIVE_STATE_AND_ROADMAP.md) for the complete multi-week implementation status, metrics, and blueprints for all upcoming weeks.

---

## The 8-Station Pipeline

```
1. WATCH   -> collectors/ (browser, windows, filesystem, network)
2. CLEAN   -> storage/ (schema + normalizer + SQLite)
3. THINK   -> ml/ (url_model, nlp_model, behavior_model, file_model)
4. CONNECT -> correlation/
5. SCORE   -> risk/
6. DECIDE  -> decision/
7. ACT     -> decision/ (response layer)
8. EXPLAIN -> llm/ (Ollama) + frontend/ (dashboard)
```

Everything above is coordinated by `agent/` (the always-on process) and
exposed via `api/` (FastAPI backend).

---

## Implementation Progress

| Folder | Module | Status | Built in |
|---|---|---|---|
| `agent/` | FastAPI Agent + Async EventBus queue worker | ✅ Completed | Week 2 |
| `api/` | REST Endpoints (`/events`, `/health`, `/stats`, `/detections`, `/ml/*`) | ✅ Completed | Week 2 |
| `storage/` | Pydantic Event schema + SQLite Repository (`events`, `detections`) | ✅ Completed | Week 1-2 |
| `browser-extension/` | Chrome/Edge Manifest V3 collector with privacy toggle & stats | ✅ Completed | Week 3 |
| `ml/url_model/` | Phishing URL Classifier (Random Forest on 40,000 real samples, 97.71% acc) | ✅ Completed | Week 4 |
| `ml/nlp_model/` | Scam Message NLP Model (TF-IDF + Logistic Reg on 6,370 samples, 97.33% acc) | ✅ Completed | Week 5 |
| `collectors/windows/` | Windows Event Log / login / process telemetry | ✅ Completed | Week 6 |
| `collectors/filesystem/` | Filesystem creation & download watcher via watchdog | ✅ Completed | Week 7 |
| `collectors/network/` | Windows DNS query cache & active network connection monitor | ✅ Completed | Week 7 |
| `ml/behavior_model/` | Isolation Forest unsupervised behavioral anomaly detector | ✅ Completed | Week 8 |
| `ml/file_model/` | Static metadata & heuristic file risk scoring engine | ✅ Completed | Week 8 |
| `correlation/` | Cross-source attack chain correlation engine & attack graph | ✅ Completed | Week 9-10 |
| `risk/` | Multi-factor composite risk scoring engine | ✅ Completed | Week 11 |
| `decision/` | Thresholds -> ALLOW/WARN/BLOCK + response actions, toasts & quarantine | ✅ Completed | Week 12 |
| `llm/` | Local Ollama integration for plain-English explanations | ✅ Completed | Week 13 |
| `frontend/` | React + Vite security analyst dashboard | ✅ Completed | Week 13 |
| `tests/` | 75 automated pytest unit + integration tests (all passing) | ✅ Active | ongoing |
| `service.py` & `scripts/` | Windows Service wrapper (`LifeShieldService`) & end-to-end benchmark | ✅ Completed | Week 14 |

---

## Setup & Running

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run automated test suite (75 tests)
python -m pytest tests/ -v

# 3. Start the LifeShield Agent
python agent/main.py
# API running at http://127.0.0.1:8787
# Interactive Swagger docs: http://127.0.0.1:8787/docs

# 4. (Optional) Run Master telemetry collector daemon (Station 1: Watch)
python -m collectors.watcher

# 5. (Optional) Run unified Agent + Collectors in standalone mode or as Windows Service
python service.py --standalone

# 6. (Optional) Run React Security Console (in frontend/)
cd frontend && npm run dev

# 7. Run end-to-end pipeline benchmark
python scripts/benchmark.py 200
```

---

## Git Workflow

Branch off `develop` or use `feature/<module>`:

```
main
develop
feature/agent             (Week 2)
feature/browser           (Week 3)
feature/ml-url            (Week 4)
feature/ml-nlp            (Week 5)
feature/windows           (Week 6)
feature/network-file      (Week 7)
feature/ml-behavior-file  (Week 8)
feature/correlation       (Weeks 9-10)
feature/risk              (Week 11)
feature/decision          (Week 12)
feature/explain           (Week 13)
feature/packaging         (Week 14)
```
