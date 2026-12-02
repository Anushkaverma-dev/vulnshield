import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    # Flask
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-me")
    DEBUG = os.environ.get("FLASK_DEBUG", "0") == "1"

    # SQLite
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH", os.path.join(BASE_DIR, "vulnshield.db")
    )

    # Scanner safety limits
    REQUEST_TIMEOUT = 8              # seconds per HTTP request
    MAX_REQUESTS_PER_SCAN = 300      # hard cap on requests per scan
    REQUEST_DELAY = 0.2              # seconds between requests (rate limiting)
    USER_AGENT = "VULNSHIELD-Scanner/1.0 (authorized testing only)"

    # Session security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
