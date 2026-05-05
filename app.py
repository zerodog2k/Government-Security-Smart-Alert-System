import os
import re
import sqlite3
import secrets
import socket
import time
from datetime import datetime, timedelta
from functools import wraps
from threading import Thread, Event
from typing import Dict, List, Tuple

import psutil
from flask import Flask, jsonify, redirect, render_template, request, session, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_DIR, "govshield.db")
DLP_DIR = os.path.join(BASE_DIR, "dlp_watch")
os.makedirs(INSTANCE_DIR, exist_ok=True)
os.makedirs(DLP_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("GOVSHIELD_SECRET_KEY", secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=45),
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

stop_monitor = Event()

SENSITIVE_PATTERNS = {
    "National ID / Citizenship pattern": re.compile(r"\b\d{2}-\d{2}-\d{2}-\d{5}\b"),
    "Passport-like identifier": re.compile(r"\b[A-Z]{1,2}\d{7,8}\b"),
    "Secret keyword": re.compile(r"\b(password|secret|api[_-]?key|token|confidential|classified)\b", re.I),
    "Email address": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
}


def db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def now() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def init_db() -> None:
    with db() as con:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin','analyst')),
                full_name TEXT NOT NULL,
                email TEXT,
                phone TEXT,
                department TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY CHECK(id=1),
                org_name TEXT NOT NULL,
                alert_email TEXT,
                telegram_chat TEXT,
                risk_threshold INTEGER NOT NULL,
                dlp_enabled INTEGER NOT NULL,
                privacy_masking INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                category TEXT NOT NULL,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'open'
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                event_id INTEGER,
                channel TEXT NOT NULL,
                recipient TEXT,
                message TEXT NOT NULL,
                status TEXT NOT NULL,
                FOREIGN KEY(event_id) REFERENCES events(id)
            );
            CREATE TABLE IF NOT EXISTS metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                cpu REAL NOT NULL,
                ram REAL NOT NULL,
                disk REAL NOT NULL,
                active_connections INTEGER NOT NULL,
                process_count INTEGER NOT NULL,
                risk_score INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                ip TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS privacy_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                action TEXT NOT NULL,
                data_type TEXT NOT NULL,
                justification TEXT NOT NULL
            );
            """
        )
        if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            con.executemany(
                "INSERT INTO users(username,password_hash,role,full_name,email,phone,department,created_at) VALUES(?,?,?,?,?,?,?,?)",
                [
                    ("admin", generate_password_hash("Admin@12345"), "admin", "GS-SAS Administrator", "admin@govshield.local", "+977-9800000000", "National SOC", now()),
                    ("analyst", generate_password_hash("Analyst@12345"), "analyst", "Cybersecurity Analyst", "analyst@govshield.local", "+977-9811111111", "Incident Response", now()),
                ],
            )
        if con.execute("SELECT COUNT(*) FROM settings").fetchone()[0] == 0:
            con.execute(
                "INSERT INTO settings(id,org_name,alert_email,telegram_chat,risk_threshold,dlp_enabled,privacy_masking) VALUES(1,?,?,?,?,?,?)",
                ("GovShield GS-SAS", "soc@govshield.local", "@govshield_alerts", 65, 1, 1),
            )
        seed_demo_files()


def seed_demo_files() -> None:
    sample = os.path.join(DLP_DIR, "sample_government_record.txt")
    if not os.path.exists(sample):
        with open(sample, "w", encoding="utf-8") as f:
            f.write("This safe demo file contains confidential sample text and test email citizen@example.gov.np. Do not use real citizen data here.\n")


def audit(action: str) -> None:
    actor = session.get("username", "anonymous")
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
    with db() as con:
        con.execute("INSERT INTO audit_log(ts,actor,action,ip) VALUES(?,?,?,?)", (now(), actor, action, ip))


def get_settings() -> sqlite3.Row:
    with db() as con:
        return con.execute("SELECT * FROM settings WHERE id=1").fetchone()


def mask_detail(text: str) -> str:
    settings = get_settings()
    if not settings or not settings["privacy_masking"]:
        return text
    text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[masked-email]", text)
    text = re.sub(r"\b\d{2}-\d{2}-\d{2}-\d{5}\b", "[masked-id]", text)
    text = re.sub(r"\b[A-Z]{1,2}\d{7,8}\b", "[masked-passport]", text)
    return text


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("dashboard"))
        return fn(*args, **kwargs)
    return wrapper


def severity_from_score(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def recommendation(category: str, score: int) -> str:
    if category == "DLP":
        return "Quarantine affected file, validate business need, notify data protection officer, and review access permissions."
    if category == "Intrusion":
        return "Validate source, isolate suspicious process/session, block offending IP if confirmed, and preserve logs."
    if score >= 75:
        return "Escalate to SOC lead, start incident response playbook, and monitor response time."
    return "Monitor event, collect evidence, and review baseline thresholds."


def add_event(category: str, source: str, title: str, detail: str, score: int) -> None:
    sev = severity_from_score(score)
    detail = mask_detail(detail)
    with db() as con:
        cur = con.execute(
            "INSERT INTO events(ts,category,source,title,detail,severity,risk_score,status) VALUES(?,?,?,?,?,?,?,?)",
            (now(), category, source, title, detail, sev, score, "open"),
        )
        event_id = cur.lastrowid
        settings = con.execute("SELECT * FROM settings WHERE id=1").fetchone()
        if score >= settings["risk_threshold"]:
            msg = f"{sev.upper()} alert: {title}. Risk {score}/100. {recommendation(category, score)}"
            con.execute("INSERT INTO alerts(ts,event_id,channel,recipient,message,status) VALUES(?,?,?,?,?,?)", (now(), event_id, "email", settings["alert_email"], msg, "queued"))
            con.execute("INSERT INTO alerts(ts,event_id,channel,recipient,message,status) VALUES(?,?,?,?,?,?)", (now(), event_id, "telegram", settings["telegram_chat"], msg, "queued"))


def collect_metrics() -> Dict[str, float]:
    cpu = psutil.cpu_percent(interval=0.2)
    ram = psutil.virtual_memory().percent
    disk = psutil.disk_usage(os.path.abspath(os.sep)).percent
    try:
        active_connections = len([c for c in psutil.net_connections(kind="inet") if c.status == "ESTABLISHED"])
    except Exception:
        active_connections = 0
    process_count = len(psutil.pids())
    risk = min(100, int(cpu * 0.25 + ram * 0.35 + disk * 0.2 + min(active_connections, 100) * 0.15 + min(process_count / 4, 25) * 0.05))
    return {
        "cpu": round(cpu, 1),
        "ram": round(ram, 1),
        "disk": round(disk, 1),
        "active_connections": active_connections,
        "process_count": process_count,
        "risk_score": risk,
    }


def detect_intrusion(metrics: Dict[str, float]) -> List[Tuple[str, str, int]]:
    findings = []
    if metrics["cpu"] > 88 and metrics["ram"] > 80:
        findings.append(("Resource exhaustion anomaly", "High CPU and memory usage may indicate malware, cryptomining, or denial-of-service activity.", 78))
    if metrics["active_connections"] > 60:
        findings.append(("Unusual network connection volume", f"{metrics['active_connections']} established connections observed on host {socket.gethostname()}.", 72))
    suspicious_names = ["mimikatz", "netcat", "nc.exe", "powershell", "cmd.exe", "nmap", "sqlmap"]
    found = []
    for proc in psutil.process_iter(["name"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in suspicious_names:
                found.append(name)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    if found:
        findings.append(("Suspicious process indicator", f"Potentially risky process names observed: {', '.join(sorted(set(found)))}", 68))
    return findings


def scan_dlp() -> List[Tuple[str, str, int]]:
    settings = get_settings()
    if not settings or not settings["dlp_enabled"]:
        return []
    findings = []
    for root, _, files in os.walk(DLP_DIR):
        for filename in files:
            path = os.path.join(root, filename)
            try:
                if os.path.getsize(path) > 2_000_000:
                    continue
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except Exception:
                continue
            hits = []
            for label, pattern in SENSITIVE_PATTERNS.items():
                if pattern.search(content):
                    hits.append(label)
            if hits:
                score = min(95, 45 + len(hits) * 12)
                findings.append(("Possible data leakage exposure", f"File {filename} contains {', '.join(hits)}.", score))
                with db() as con:
                    con.execute("INSERT INTO privacy_log(ts,action,data_type,justification) VALUES(?,?,?,?)", (now(), "DLP scan", "Potential PII/secret", f"Pattern-based scan of {filename}"))
    return findings


def monitor_loop() -> None:
    seen_titles = {}
    while not stop_monitor.is_set():
        try:
            metrics = collect_metrics()
            with db() as con:
                con.execute(
                    "INSERT INTO metrics(ts,cpu,ram,disk,active_connections,process_count,risk_score) VALUES(?,?,?,?,?,?,?)",
                    (now(), metrics["cpu"], metrics["ram"], metrics["disk"], metrics["active_connections"], metrics["process_count"], metrics["risk_score"]),
                )
            for title, detail, score in detect_intrusion(metrics):
                key = title + detail[:40]
                if time.time() - seen_titles.get(key, 0) > 120:
                    add_event("Intrusion", socket.gethostname(), title, detail, score)
                    seen_titles[key] = time.time()
            for title, detail, score in scan_dlp():
                key = title + detail[:80]
                if time.time() - seen_titles.get(key, 0) > 180:
                    add_event("DLP", "DLP Watch Folder", title, detail, score)
                    seen_titles[key] = time.time()
        except Exception as exc:
            print(f"Monitor error: {exc}")
        stop_monitor.wait(8)


@app.context_processor
def inject_globals():
    return {"org_name": get_settings()["org_name"] if os.path.exists(DB_PATH) else "GovShield GS-SAS"}


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["full_name"] = user["full_name"]
            audit("login_success")
            return redirect(url_for("dashboard"))
        audit("login_failed")
        flash("Invalid username or password.", "danger")
    return render_template("login.html")




@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip().lower()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        department = request.form.get("department", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not full_name or not username or not password:
            flash("Full name, username, and password are required.", "danger")
            return render_template("register.html")
        if not re.match(r"^[a-zA-Z0-9_.-]{3,30}$", username):
            flash("Username must be 3-30 characters and can only contain letters, numbers, dot, dash, or underscore.", "danger")
            return render_template("register.html")
        if len(password) < 8:
            flash("Password must be at least 8 characters long.", "danger")
            return render_template("register.html")
        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("register.html")

        try:
            with db() as con:
                con.execute(
                    "INSERT INTO users(username,password_hash,role,full_name,email,phone,department,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (username, generate_password_hash(password), "analyst", full_name, email, phone, department or "Security Operations", now()),
                )
            audit(f"registered_user_{username}")
            flash("Account created successfully. You can now login.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("That username already exists. Please choose another username.", "danger")

    return render_template("register.html")


@app.route("/logout")
@login_required
def logout():
    audit("logout")
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    with db() as con:
        latest = con.execute("SELECT * FROM metrics ORDER BY id DESC LIMIT 1").fetchone()
        events = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 8").fetchall()
        alerts = con.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 5").fetchall()
        counts = {
            "events": con.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            "open": con.execute("SELECT COUNT(*) FROM events WHERE status='open'").fetchone()[0],
            "critical": con.execute("SELECT COUNT(*) FROM events WHERE severity='critical'").fetchone()[0],
            "alerts": con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
        }
    return render_template("dashboard.html", latest=latest, events=events, alerts=alerts, counts=counts)


@app.route("/events")
@login_required
def events():
    with db() as con:
        rows = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("events.html", events=rows)


@app.route("/event/<int:event_id>/close", methods=["POST"])
@login_required
def close_event(event_id: int):
    with db() as con:
        con.execute("UPDATE events SET status='closed' WHERE id=?", (event_id,))
    audit(f"closed_event_{event_id}")
    return redirect(url_for("events"))


@app.route("/alerts")
@login_required
def alerts():
    with db() as con:
        rows = con.execute("SELECT a.*, e.severity FROM alerts a LEFT JOIN events e ON a.event_id=e.id ORDER BY a.id DESC LIMIT 100").fetchall()
    return render_template("alerts.html", alerts=rows)


@app.route("/dlp", methods=["GET", "POST"])
@login_required
def dlp():
    if request.method == "POST":
        content = request.form.get("content", "")
        filename = request.form.get("filename", "manual_note.txt") or "manual_note.txt"
        filename = re.sub(r"[^a-zA-Z0-9_.-]", "_", filename)
        with open(os.path.join(DLP_DIR, filename), "w", encoding="utf-8") as f:
            f.write(content)
        audit("created_dlp_test_file")
        flash("DLP test file created. The monitoring engine will scan it automatically.", "success")
    files = sorted(os.listdir(DLP_DIR))
    return render_template("dlp.html", files=files)


@app.route("/simulate", methods=["POST"])
@login_required
def simulate():
    sim_type = request.form.get("type")
    if sim_type == "intrusion":
        add_event("Intrusion", "Simulation Console", "Brute-force login pattern", "Multiple failed authentication attempts from external source 203.0.113.25.", 82)
    elif sim_type == "dlp":
        add_event("DLP", "Simulation Console", "Sensitive record transfer attempt", "Confidential citizen file containing email test@example.gov.np and token value was staged for transfer.", 88)
    else:
        add_event("Monitoring", "Simulation Console", "Baseline anomaly", "Risk threshold exceeded during controlled simulation.", 55)
    audit(f"simulation_{sim_type}")
    return redirect(url_for("dashboard"))


@app.route("/metrics")
@login_required
def metrics_page():
    with db() as con:
        rows = con.execute("SELECT * FROM metrics ORDER BY id DESC LIMIT 30").fetchall()
        evals = con.execute("SELECT severity, COUNT(*) as count FROM events GROUP BY severity").fetchall()
    return render_template("metrics.html", metrics=rows, evals=evals)


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        department = request.form.get("department", "").strip()
        with db() as con:
            con.execute("UPDATE users SET full_name=?, email=?, phone=?, department=? WHERE id=?", (full_name, email, phone, department, session["user_id"]))
        session["full_name"] = full_name
        audit("updated_profile")
        flash("Profile updated successfully.", "success")
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return render_template("settings.html", user=user)


@app.route("/admin", methods=["GET", "POST"])
@login_required
@admin_required
def admin():
    if request.method == "POST":
        org_name = request.form.get("org_name", "GovShield GS-SAS")
        alert_email = request.form.get("alert_email", "soc@govshield.local")
        telegram_chat = request.form.get("telegram_chat", "@govshield_alerts")
        threshold = int(request.form.get("risk_threshold", 65))
        dlp_enabled = 1 if request.form.get("dlp_enabled") else 0
        privacy_masking = 1 if request.form.get("privacy_masking") else 0
        with db() as con:
            con.execute("UPDATE settings SET org_name=?, alert_email=?, telegram_chat=?, risk_threshold=?, dlp_enabled=?, privacy_masking=? WHERE id=1", (org_name, alert_email, telegram_chat, threshold, dlp_enabled, privacy_masking))
        audit("updated_admin_settings")
        flash("Admin settings updated.", "success")
    with db() as con:
        settings_row = con.execute("SELECT * FROM settings WHERE id=1").fetchone()
        users = con.execute("SELECT id,username,role,full_name,email,department,created_at FROM users ORDER BY id").fetchall()
        audits = con.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 30").fetchall()
        privacy = con.execute("SELECT * FROM privacy_log ORDER BY id DESC LIMIT 30").fetchall()
    return render_template("admin.html", settings=settings_row, users=users, audits=audits, privacy=privacy)


@app.route("/api/live")
@login_required
def api_live():
    m = collect_metrics()
    with db() as con:
        events_rows = [dict(r) for r in con.execute("SELECT * FROM events ORDER BY id DESC LIMIT 5").fetchall()]
        alerts_count = con.execute("SELECT COUNT(*) FROM alerts WHERE status='queued'").fetchone()[0]
    return jsonify({"metrics": m, "events": events_rows, "queued_alerts": alerts_count, "server_time": now()})


def start_background_services() -> None:
    init_db()
    if not getattr(app, "_monitor_started", False):
        app._monitor_started = True
        Thread(target=monitor_loop, daemon=True).start()


start_background_services()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
