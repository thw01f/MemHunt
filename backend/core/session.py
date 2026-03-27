"""
core/session.py
Persists the last active investigation session so the browser can reconnect after refresh.
Written to {workspace}/session.json after every task completion.
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from .workspace import workspace_path

logger = logging.getLogger(__name__)


def _session_file() -> Path:
    return workspace_path() / "session.json"


def save_session(task_id: str, dump_id: str, status: str, verdict: dict = None):
    """Persist the current session state to disk."""
    data = {
        "task_id": task_id,
        "dump_id": dump_id,
        "status": status,
        "verdict": verdict or {},
        "timestamp": datetime.utcnow().isoformat(),
    }
    try:
        with open(_session_file(), "w") as f:
            json.dump(data, f, indent=2)
        logger.info(f"Session saved: {task_id} [{status}]")
    except Exception as e:
        logger.error(f"Could not save session: {e}")


def load_session() -> dict:
    """Load the last persisted session, or return empty."""
    sf = _session_file()
    if sf.exists():
        try:
            with open(sf, "r") as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"Could not read session file: {e}")
    return {"task_id": None, "dump_id": None, "status": "NONE", "verdict": {}, "timestamp": None}


def clear_session():
    """Wipe session state (e.g. on graph wipe)."""
    sf = _session_file()
    if sf.exists():
        sf.unlink()
