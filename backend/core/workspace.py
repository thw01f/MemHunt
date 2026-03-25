"""
core/workspace.py
Manages the MemHunt working directory — where all tool artifacts live.
Persisted as /app/workspace.json inside the container.
"""

import json
import shutil
import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

# The config file lives at the container root so it survives volume changes
WORKSPACE_CONFIG = Path("/app/workspace.json")

# Subdirectories managed inside the workspace
MANAGED_DIRS = ["dumps", "symbols", "cases", "models"]

DEFAULT_WORKSPACE = "/app"


def _load_config() -> dict:
    if WORKSPACE_CONFIG.exists():
        try:
            with open(WORKSPACE_CONFIG, "r") as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"Could not read workspace config: {e}")
    return {"path": DEFAULT_WORKSPACE}


def _save_config(data: dict):
    try:
        with open(WORKSPACE_CONFIG, "w") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        logger.error(f"Could not write workspace config: {e}")


def get_workspace() -> dict:
    """Return current workspace path and its subdir status."""
    cfg = _load_config()
    path = Path(cfg.get("path", DEFAULT_WORKSPACE))
    subdirs = {}
    for d in MANAGED_DIRS:
        target = path / d
        target.mkdir(parents=True, exist_ok=True)
        subdirs[d] = str(target)
    return {"path": str(path), "subdirs": subdirs}


def set_workspace(new_path: str) -> dict:
    """Change workspace path without migrating files."""
    path = Path(new_path)
    path.mkdir(parents=True, exist_ok=True)
    for d in MANAGED_DIRS:
        (path / d).mkdir(parents=True, exist_ok=True)
    _save_config({"path": str(path)})
    logger.info(f"Workspace updated (no migration): {path}")
    return get_workspace()


def migrate_workspace(old_path: str, new_path: str) -> dict:
    """Move all managed subdirectories from old_path to new_path."""
    old = Path(old_path)
    new = Path(new_path)
    new.mkdir(parents=True, exist_ok=True)

    moved = []
    errors = []
    for d in MANAGED_DIRS:
        src = old / d
        dst = new / d
        dst.mkdir(parents=True, exist_ok=True)
        if src.exists():
            try:
                # Move each child file individually to merge into existing dst
                for item in src.iterdir():
                    target_item = dst / item.name
                    shutil.move(str(item), str(target_item))
                moved.append(d)
            except Exception as e:
                logger.error(f"Migration failed for {d}: {e}")
                errors.append({"dir": d, "error": str(e)})
        else:
            # Nothing in src, just ensure dst exists
            moved.append(d)

    _save_config({"path": str(new)})
    logger.info(f"Workspace migrated from {old} to {new}")
    return {"path": str(new), "moved": moved, "errors": errors}


def workspace_path(subdir: str = None) -> Path:
    """Resolve a subdir path inside the current workspace."""
    cfg = _load_config()
    base = Path(cfg.get("path", DEFAULT_WORKSPACE))
    if subdir:
        p = base / subdir
        p.mkdir(parents=True, exist_ok=True)
        return p
    return base
