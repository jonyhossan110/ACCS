import asyncio
import os
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from flask import Flask, jsonify, render_template, request

from core.orchestrator import Orchestrator
from core.pipeline_manager import PHASE_MODULES
from core.safety_manager import safety


PROJECT_ROOT = Path(__file__).resolve().parent.parent
os.chdir(PROJECT_ROOT)

app = Flask(
    __name__,
    template_folder=str(Path(__file__).resolve().parent / "templates"),
    static_folder=str(Path(__file__).resolve().parent / "static"),
)

JOBS: Dict[str, Dict[str, Any]] = {}
JOBS_LOCK = threading.Lock()


class ProgressLogger:
    """Small logger adapter that captures module-level progress for UI polling."""

    def __init__(self, job_id: str):
        self.job_id = job_id

    @contextmanager
    def trace(self, _trace_id: str):
        yield

    def info(self, msg: str, details: Dict[str, Any] | None = None):
        self._update_job(msg, details or {})

    def warning(self, msg: str, details: Dict[str, Any] | None = None):
        self._update_job(msg, details or {})

    def error(self, msg: str, details: Dict[str, Any] | None = None):
        self._update_job(msg, details or {}, is_error=True)

    def _update_job(self, msg: str, details: Dict[str, Any], is_error: bool = False):
        with JOBS_LOCK:
            job = JOBS.get(self.job_id)
            if not job:
                return

            if msg.startswith("Starting phase:"):
                phase_name = msg.split(":", 1)[1].strip()
                job["phase"] = phase_name
                job["status_text"] = f"Running {phase_name}"

            if msg.endswith(" completed"):
                done = int(job.get("modules_done", 0)) + 1
                total = max(int(job.get("modules_total", 1)), 1)
                job["modules_done"] = done
                job["progress"] = min(99, int((done / total) * 100))
                job["status_text"] = f"Completed module {done}/{total}"

            if is_error:
                job["events"].append(
                    {
                        "time": datetime.utcnow().isoformat(),
                        "level": "error",
                        "message": msg,
                        "details": details,
                    }
                )


def _default_flags() -> Dict[str, Any]:
    return safety.validate_flags(
        {
            "dry_run": True,
            "live_execution": False,
            "safe_mode": True,
            "aggressive": False,
            "replay_only": False,
            "traffic_intercept": False,
            "port": 8080,
            "evolution_mode": False,
            "generations": 1,
            "generate_executive_report": False,
            "rate_limit_max": 20.0,
        }
    )


def _read_client_report() -> Dict[str, Any]:
    path = PROJECT_ROOT / "reports" / "client_report.json"
    if not path.exists():
        return {}
    import json

    return json.loads(path.read_text(encoding="utf-8"))


def _run_scan(job_id: str, target_url: str, phases: List[str]):
    logger = ProgressLogger(job_id)
    try:
        orchestrator = Orchestrator(
            target_url=target_url,
            logger=logger,
            phases=phases,
            flags=_default_flags(),
        )
        results = asyncio.run(orchestrator.run_pipeline())
        report_payload = _read_client_report()

        with JOBS_LOCK:
            job = JOBS[job_id]
            job["status"] = "done"
            job["progress"] = 100
            job["status_text"] = "Scan complete"
            job["results"] = results
            job["report"] = report_payload
    except Exception as exc:
        with JOBS_LOCK:
            job = JOBS[job_id]
            job["status"] = "failed"
            job["status_text"] = str(exc)
            job["error"] = str(exc)


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/start-scan")
def start_scan():
    payload = request.get_json(silent=True) or {}
    target_url = str(payload.get("target_url", "")).strip()
    if not target_url:
        return jsonify({"ok": False, "error": "Target URL is required"}), 400

    phases = ["phase1"]
    total_modules = sum(len(PHASE_MODULES.get(phase, [])) for phase in phases)
    job_id = str(uuid.uuid4())

    with JOBS_LOCK:
        JOBS[job_id] = {
            "id": job_id,
            "status": "running",
            "status_text": "Queued",
            "target_url": target_url,
            "phase": phases[0],
            "progress": 0,
            "modules_total": total_modules,
            "modules_done": 0,
            "events": [],
            "report": {},
            "results": {},
        }

    thread = threading.Thread(target=_run_scan, args=(job_id, target_url, phases), daemon=True)
    thread.start()
    return jsonify({"ok": True, "job_id": job_id})


@app.get("/scan-status/<job_id>")
def scan_status(job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return jsonify({"ok": False, "error": "Job not found"}), 404
        return jsonify({"ok": True, "job": job})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
