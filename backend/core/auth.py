"""
core/auth.py
JWT authentication for MemHunt API.
Credentials configured via environment variables.
"""
import os
import logging
from datetime import datetime, timedelta
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext

logger = logging.getLogger(__name__)

SECRET_KEY = os.getenv("JWT_SECRET_KEY", "memhunt_dev_secret_change_in_production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "480"))  # 8 hours

ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "memhunt_admin")
ANALYST_PASSWORD = os.getenv("ANALYST_PASSWORD", "analyst_pass")
VIEWER_PASSWORD = os.getenv("VIEWER_PASSWORD", "viewer_pass")

ROLE_LEVELS = {"admin": 3, "analyst": 2, "viewer": 1}

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def verify_password(plain: str) -> str | None:
    """Check plain password against env-configured passwords. Returns the role or None."""
    if plain == ADMIN_PASSWORD:
        return "admin"
    if plain == ANALYST_PASSWORD:
        return "analyst"
    if plain == VIEWER_PASSWORD:
        return "viewer"
    return None


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token: str = Depends(oauth2_scheme)) -> dict:
    """FastAPI dependency — validates JWT, returns payload dict."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        return {"username": username, "role": payload.get("role", "viewer")}
    except JWTError:
        raise credentials_exception


def require_role(minimum: str):
    def dep(token: str = Depends(oauth2_scheme)) -> dict:
        payload = verify_token(token)  # reuse existing verify_token
        role = payload.get("role", "viewer")
        if ROLE_LEVELS.get(role, 0) < ROLE_LEVELS.get(minimum, 99):
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return payload
    return dep
