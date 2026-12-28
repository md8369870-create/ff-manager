import os
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "")
    FERNET_KEY = os.environ.get("FERNET_KEY", "")
    ACCESS_PIN = os.environ.get("ACCESS_PIN", "")
    DATABASE = os.environ.get(
        "DATABASE_PATH", os.path.join(BASE_DIR, "instance", "manager.db"))

    # আপলোড ও ZIP-bomb সীমা
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024      # 2 MB
    ZIP_MAX_MEMBERS = 50
    ZIP_MAX_UNCOMPRESSED = 5 * 1024 * 1024    # মোট 5 MB
    ZIP_MAX_RATIO = 100

    # Session ও cookie
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    @classmethod
    def validate(cls):
        if len(cls.SECRET_KEY) < 32:
            raise RuntimeError("SECRET_KEY সেট করুন (কমপক্ষে 32 অক্ষর)।")
        if not cls.FERNET_KEY:
            raise RuntimeError("FERNET_KEY সেট করুন।")
        if len(cls.ACCESS_PIN) < 4:
            raise RuntimeError("ACCESS_PIN সেট করুন (কমপক্ষে 4 অক্ষর)।")
