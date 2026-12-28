import io
import secrets
import threading
import time
import uuid

from flask import (Flask, abort, flash, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config
from database import close_db, get_db, init_db
from security import (UID_RE, ArchiveError, FailureLimiter, check_csrf,
                      csrf_token, encrypt_secret, log_action,
                      read_account_archive)

app = Flask(__name__)
app.config.from_object(Config)
Config.validate()

# Railway ও অন্যান্য ক্লাউডে অ্যাপ প্রক্সির পিছনে চলে
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

app.teardown_appcontext(close_db)
app.context_processor(lambda: {"csrf_token": csrf_token})

with app.app_context():
    init_db()

request_limiter = FailureLimiter(120, 60)      # প্রতি IP-তে মিনিটে 120 POST
pin_limiter = FailureLimiter(5, 15 * 60)       # ভুল PIN: 15 মিনিটে 5 বার
JOBS = {}
JOBS_LOCK = threading.Lock()
MAX_JOBS = 200


def api_guard():
    if not session.get("unlocked"):
        abort(403)


@app.before_request
def security_gate():
    if request.endpoint == "static":
        return None
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        if request_limiter.is_blocked(ip):
            abort(429)
        request_limiter.record(ip)
        check_csrf()
    return None


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'"
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(HTTPException)
def http_error(e):
    if request.path.startswith("/api/"):
        messages = {
            400: "নিরাপত্তা টোকেন মেলেনি। পেজ রিফ্রেশ করে আবার চেষ্টা করুন।",
            403: "প্রবেশ অনুমোদিত নয়। PIN দিয়ে আবার খুলুন।",
            404: "এই তথ্য পাওয়া যায়নি।",
            413: "ফাইলের আকার 2 MB-এর বেশি। ছোট ফাইল দিন।",
            429: "অনেক বেশি অনুরোধ। একটু অপেক্ষা করে আবার চেষ্টা করুন।",
        }
        return jsonify(error=messages.get(e.code, "অজানা ত্রুটি।")), e.code
    return e


# ---------- পেজ ও PIN ----------

@app.route("/")
def index():
    if not session.get("unlocked"):
        return render_template("index.html", pin_locked=True, target=None)
    target = get_db().execute("SELECT uid, locked FROM target WHERE id = 1").fetchone()
    return render_template("index.html", pin_locked=False, target=target)


@app.post("/unlock")
def unlock():
    ip = request.remote_addr or "unknown"
    if pin_limiter.is_blocked(ip):
        flash("অনেকবার ভুল PIN দেওয়া হয়েছে। ১৫ মিনিট পরে আবার চেষ্টা করুন।", "error")
        return redirect(url_for("index"))

    pin = request.form.get("pin", "")[:64]
    if secrets.compare_digest(pin.encode(), app.config["ACCESS_PIN"].encode()):
        pin_limiter.reset(ip)
        session.clear()                 # session fixation থেকে রক্ষা
        session["unlocked"] = True
        session.permanent = True
    else:
        pin_limiter.record(ip)
        flash("PIN ভুল হয়েছে।", "error")
    return redirect(url_for("index"))


# ---------- API ----------

@app.post("/api/start")
def api_start():
    api_guard()
    uid = request.form.get("uid", "").strip()
    if not UID_RE.match(uid):
        return jsonify(error="UID ৬ থেকে ১২ সংখ্যার হতে হবে।"), 400

    upload = request.files.get("archive")
    if not upload or not upload.filename or not upload.filename.lower().endswith(".zip"):
        return jsonify(error="শুধু .zip ফাইল আপলোড করুন।"), 400

    row = get_db().execute("SELECT uid, locked FROM target WHERE id = 1").fetchone()
    if (row and row["locked"] and row["uid"] != uid
            and request.form.get("confirm_change") != "1"):
        return jsonify(error=f"টার্গেট ইতিমধ্যে লক করা আছে ({row['uid']})। "
                             "পরিবর্তন করতে নিশ্চিত করুন।"), 409

    blob = upload.read()   # ফাইল মেমরিতে থাকে, ডিস্কে লেখা হয় না
    job_id = uuid.uuid4().hex
    with JOBS_LOCK:
        if len(JOBS) >= MAX_JOBS:
            JOBS.pop(next(iter(JOBS)))
        JOBS[job_id] = {"status": "running", "percent": 0,
                        "stage": "শুরু হচ্ছে...", "result": None, "error": None}

    threading.Thread(target=run_job,
                     args=(job_id, blob, uid, upload.filename[:80]),
                     daemon=True).start()
    return jsonify(job_id=job_id), 202


@app.get("/api/job/<job_id>")
def api_job(job_id):
    api_guard()
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job is None:
            abort(404)
        return jsonify(dict(job))


@app.get("/api/accounts")
def api_accounts():
    api_guard()
    rows = get_db().execute(
        "SELECT uid, nickname, group_name, status FROM accounts ORDER BY id DESC"
    ).fetchall()
    # password_enc কখনো এখান থেকে পাঠানো হয় না
    return jsonify(accounts=[dict(r) for r in rows], total=len(rows))


# ---------- ব্যাকগ্রাউন্ড প্রসেসিং ----------

def set_job(job_id, **fields):
    with JOBS_LOCK:
        JOBS[job_id].update(fields)


def run_job(job_id, blob, uid, filename):
    with app.app_context():
        try:
            set_job(job_id, percent=15, stage="ZIP ফাইল যাচাই করা হচ্ছে...")
            rows, errors = read_account_archive(io.BytesIO(blob))

            set_job(job_id, percent=45, stage="ডুপ্লিকেট চেক করা হচ্ছে...")
            db = get_db()
            existing = {r["uid"] for r in db.execute("SELECT uid FROM accounts")}
            seen, imported, duplicates = set(), [], []
            for row in rows:
                if row["uid"] in existing or row["uid"] in seen:
                    duplicates.append(row["uid"])
                    continue
                seen.add(row["uid"])
                db.execute(
                    """INSERT INTO accounts
                       (uid, nickname, email, password_enc, status, group_name)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (row["uid"], row["nickname"], row["email"],
                     encrypt_secret(row["password"]), row["status"], row["group"]),
                )
                imported.append(row["uid"])

            set_job(job_id, percent=75, stage="টার্গেট UID লক করা হচ্ছে...")
            db.execute(
                """INSERT INTO target (id, uid, locked, updated_at)
                   VALUES (1, ?, 1, CURRENT_TIMESTAMP)
                   ON CONFLICT(id) DO UPDATE SET uid = excluded.uid,
                   locked = 1, updated_at = CURRENT_TIMESTAMP""",
                (uid,),
            )
            db.commit()
            log_action("owner", "zip_import",
                       f"file={filename} imported={len(imported)} dup={len(duplicates)}")
            log_action("owner", "target_lock", f"uid={uid}")

            set_job(job_id, percent=100, stage="সম্পন্ন", status="done", result={
                "target": uid,
                "filename": filename,
                "imported": len(imported),
                "duplicates": duplicates,
                "errors": errors[:50],
            })
        except ArchiveError as exc:
            set_job(job_id, percent=100, status="error", error=str(exc))
        except Exception:
            app.logger.exception("Import job failed")
            set_job(job_id, percent=100, status="error",
                    error="প্রসেসিং ব্যর্থ হয়েছে। ফাইলটি পরীক্ষা করে আবার চেষ্টা করুন।")


if __name__ == "__main__":
    app.run(debug=False)
