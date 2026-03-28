"""
core/audit.py — Audit trail stored in Redis list (db=2).
"""
import json, logging, redis
from datetime import datetime

logger = logging.getLogger(__name__)
_redis = redis.Redis(host='redis', port=6379, db=2, decode_responses=True)
AUDIT_KEY = "memhunt:audit"


def log_event(user: str, action: str, resource: str = "", detail: str = ""):
    try:
        entry = json.dumps({"timestamp": datetime.now().isoformat(),
                            "user": user, "action": action,
                            "resource": resource, "detail": detail})
        _redis.lpush(AUDIT_KEY, entry)
        _redis.ltrim(AUDIT_KEY, 0, 999)
    except Exception as e:
        logger.error(f"Audit log failed: {e}")


def get_events(limit: int = 100) -> list:
    try:
        return [json.loads(r) for r in _redis.lrange(AUDIT_KEY, 0, limit - 1)]
    except Exception as e:
        logger.error(f"Audit fetch: {e}")
        return []
