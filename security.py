"""এনক্রিপশন, CSRF, রেট লিমিট ও নিরাপদ ZIP পার্সিং।"""
import csv
import io
import json
import re
import secrets
import threading
import time
import zipfile
from collections import defaultdict, deque

from cryptography.fernet import Fernet
from flask import abort, current_app, request, session

from database import get_db

UID_RE = re.compile(r"^\d{6,12}$")
ACCOUNT_STATUSES = ("unverified", "active", "failed")
REQUIRED_FIELDS = ("uid", "nickname", "password")
ARCHIVE_TEXT_EXTS = (".csv", ".json")
MAX_RECORDS_PER_FILE = 200


class ArchiveError(Exception):
    """ZIP যাচাইয়ে ব্যর্থ হলে এই ব্যতিক্রম।"""


# ---------- এনক্রিপশন ----------

def encrypt_secret(plaintext: str) -> bytes:
    return Fernet(current_app.config["FERNET_KEY"].encode()).encrypt(plaintext.encode())


# ---------- CSRF ----------

def csrf_token() -> str:
    token = session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
    return token


def check_csrf() -> None:
    sent = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf", "")
    if not expected or not sent or not secrets.compare_digest(sent, expected):
        abort(400, description="Invalid or missing CSRF token.")


# ---------- রেট লিমিটার (মেমরিতে; একাধিক worker হলে Redis লাগবে) ----------

class FailureLimiter:
    def __init__(self, max_hits: int, window_seconds: int):
        self.max_hits = max_hits
        self.window = window_seconds
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key, now):
        q = self._hits[key]
        while q and now - q[0] > self.window:
            q.popleft()

    def is_blocked(self, key) -> bool:
        now = time.monotonic()
        with self._lock:
            self._prune(key, now)
            return len(self._hits[key]) >= self.max_hits

    def record(self, key) -> None:
        now = time.monotonic()
        with self._lock:
            self._prune(key, now)
            self._hits[key].append(now)

    def reset(self, key) -> None:
        with self._lock:
            self._hits.pop(key, None)


# ---------- অডিট লগ (পাসওয়ার্ড কখনো লেখা হয় না) ----------

def log_action(actor: str, action: str, detail: str = "") -> None:
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (actor, action, detail) VALUES (?, ?, ?)",
        (actor[:64], action, detail[:200]),
    )
    db.commit()


# ---------- রেকর্ড যাচাই ----------

def validate_record(rec):
    """সঠিক হলে (row, None), নইলে (None, কারণ)। কারণে পাসওয়ার্ড থাকে না।"""
    if not isinstance(rec, dict):
        return None, "রেকর্ডটি অবজেক্ট নয়"

    norm = {str(k).strip().lower(): ("" if v is None else str(v).strip())
            for k, v in rec.items()}
    missing = [f for f in REQUIRED_FIELDS if not norm.get(f)]
    if missing:
        return None, f"ফিল্ড নেই: {', '.join(missing)}"

    uid = norm["uid"]
    if not UID_RE.match(uid):
        return None, "UID ফরম্যাট ভুল (৬-১২ সংখ্যা)"

    nickname = norm["nickname"]
    if len(nickname) > 40:
        return None, "নিকনেম ৪০ অক্ষরের বেশি"

    password = norm["password"]
    if len(password) > 128:
        return None, "পাসওয়ার্ড ১২৮ অক্ষরের বেশি"

    status = (norm.get("status") or "unverified").lower()
    if status not in ACCOUNT_STATUSES:
        return None, "status-এর মান ভুল"

    return {
        "uid": uid,
        "nickname": nickname,
        "password": password,
        "status": status,
        "email": norm.get("email", "")[:120],
        "group": (norm.get("group") or "default")[:40],
    }, None


# ---------- নিরাপদ ZIP পড়া (মেমরিতে, ডিস্কে কিছু লেখা হয় না) ----------

def read_account_archive(stream):
    cfg = current_app.config
    max_bytes = cfg["MAX_CONTENT_LENGTH"]
    max_members = cfg["ZIP_MAX_MEMBERS"]
    max_total = cfg["ZIP_MAX_UNCOMPRESSED"]
    max_ratio = cfg["ZIP_MAX_RATIO"]

    blob = stream.read(max_bytes + 1)
    if len(blob) > max_bytes:
        raise ArchiveError("ফাইলের আকার অনুমোদিত সীমার বেশি।")
    if not zipfile.is_zipfile(io.BytesIO(blob)):
        raise ArchiveError("ফাইলটি বৈধ ZIP নয়।")

    rows, errors = [], []
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        members = [m for m in zf.infolist() if not m.is_dir()]
        if not members:
            raise ArchiveError("ZIP-এর ভিতরে কোনো ফাইল নেই।")
        if len(members) > max_members:
            raise ArchiveError(f"ZIP-এ {max_members}টির বেশি ফাইল আছে।")

        # পাস ১: পড়ার আগে মেটাডেটা যাচাই (ZIP-bomb ও পাথ)
        declared_total = 0
        for m in members:
            parts = m.filename.replace("\\", "/").split("/")
            if m.filename.startswith(("/", "\\")) or ".." in parts or ":" in parts[0]:
                raise ArchiveError("ZIP-এ অনিরাপদ ফাইল পাথ আছে।")
            if m.flag_bits & 0x1:
                raise ArchiveError("পাসওয়ার্ড-সুরক্ষিত ZIP সমর্থিত নয়।")
            if m.file_size > max_total:
                raise ArchiveError("ZIP-এর একটি ফাইল অনেক বড়।")
            if m.compress_size and m.file_size / m.compress_size > max_ratio:
                raise ArchiveError("সন্দেহজনক কম্প্রেশন অনুপাত (ZIP bomb হতে পারে)।")
            declared_total += m.file_size
            if declared_total > max_total:
                raise ArchiveError("ZIP খুললে আকার অনুমোদিত সীমা ছাড়িয়ে যায়।")

        # পাস ২: ঘোষিত আকার মিথ্যা হতে পারে, তাই প্রকৃত পড়ার সীমা
        actual_total = 0
        for m in members:
            name = m.filename
            if not name.lower().endswith(ARCHIVE_TEXT_EXTS):
                errors.append(f"{name}: বাদ (শুধু .csv ও .json পড়া হয়)")
                continue

            with zf.open(m) as fh:
                payload = fh.read(max_total + 1)
            actual_total += len(payload)
            if actual_total > max_total:
                raise ArchiveError("ZIP খুললে আকার অনুমোদিত সীমা ছাড়িয়ে যায়।")

            try:
                text = payload.decode("utf-8-sig")
            except UnicodeDecodeError:
                errors.append(f"{name}: UTF-8 নয়")
                continue

            try:
                if name.lower().endswith(".csv"):
                    records = list(csv.DictReader(io.StringIO(text)))
                else:
                    records = json.loads(text)
                    if not isinstance(records, list):
                        raise ValueError("JSON-এর মূল অংশ লিস্ট হতে হবে")
            except (csv.Error, ValueError):
                errors.append(f"{name}: CSV বা JSON ভুল")
                continue

            if len(records) > MAX_RECORDS_PER_FILE:
                raise ArchiveError(f"{name}-এ {MAX_RECORDS_PER_FILE}টির বেশি রেকর্ড আছে।")

            for idx, rec in enumerate(records, start=1):
                row, problem = validate_record(rec)
                if problem:
                    errors.append(f"{name} রেকর্ড {idx}: {problem}")
                else:
                    rows.append(row)

    return rows, errors
