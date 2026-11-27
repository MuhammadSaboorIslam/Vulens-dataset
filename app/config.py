import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DB_PATH = Path(os.environ.get("VULENS_DB", BASE_DIR / "data" / "vulens.db"))
SAMPLE_DIR = Path(os.environ.get("VULENS_SAMPLE_DIR", BASE_DIR / "data" / "samples"))
SECRET_DIR = Path(os.environ.get("VULENS_SECRET_DIR", BASE_DIR / "secrets"))
MAX_UPLOAD_BYTES = int(os.environ.get("VULENS_MAX_UPLOAD_BYTES", 2 * 1024 * 1024))
LOGIN_RATE_LIMIT = int(os.environ.get("VULENS_LOGIN_RATE", 5))
ANALYZE_RATE_LIMIT = int(os.environ.get("VULENS_ANALYZE_RATE", 30))

MODEL_PATH = BASE_DIR / "models" / "model.joblib"
MODEL_SHA256 = ""
SESSION_TTL_MINUTES = 30
MAX_IMPORT_BYTES = 20 * 1024 * 1024
MAX_IMPORT_FILES = 500
RETENTION_DAYS = 0
API_DOCS = True
COOKIE_SECURE = False

DETECTION = {"phishing_threshold": 0.49, "suspicious_threshold": 0.38, "ml_weight": 0.8, "disabled_rules": []}
