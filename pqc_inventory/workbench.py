"""Local web application for running scoped scans and tracking remediation."""

import argparse
import base64
import fcntl
import json
import os
import re
import secrets
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import uuid
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import demo
from .network import openssl_capabilities
from .scope import load_scope

PROJECT = Path(__file__).resolve().parent.parent
STATIC = Path(__file__).with_name("ui")
ASSETS = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/style.css": ("style.css", "text/css"), "/marvin.png": ("marvin.png", "image/png")}
IDENTIFIER = r"[a-z0-9][a-z0-9-]{0,63}"
TASK_STATES = ("open", "in_progress", "blocked", "done")
TASK_PRIORITIES = ("urgent", "high", "planned")
ADVISORY_STATES = ("tracking", "reviewed", "closed")
SCAN_LIMIT = 900
REPORT_FILES = {
    "inventory.json": "application/json",
    "findings.csv": "text/csv",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, status TEXT NOT NULL, started TEXT NOT NULL,
    finished TEXT, detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS advisories (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, url TEXT NOT NULL,
    issued TEXT NOT NULL, status TEXT NOT NULL, notes TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, asset TEXT NOT NULL,
    priority TEXT NOT NULL, status TEXT NOT NULL, advisory TEXT NOT NULL,
    notes TEXT NOT NULL
);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def short_id():
    return uuid.uuid4().hex[:16]


def field(payload, key, size, required=False):
    value = payload.get(key, "")
    if not isinstance(value, str) or len(value) > size or (required and not value.strip()):
        raise ValueError(f"Check {key.replace('_', ' ')}.")
    if any(ord(character) < 32 and character not in "\n\r\t" for character in value):
        raise ValueError(f"Check {key.replace('_', ' ')}.")
    return value.strip()


def local_authorization(directory):
    path = directory / "access-key"
    try:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as file:
            file.write(secrets.token_urlsafe(32) + "\n")
    except FileExistsError:
        pass
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "r", encoding="ascii") as file:
        mode = os.fstat(file.fileno()).st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            raise ValueError("The local access key must have permissions 0600.")
        key = file.read(256).strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", key):
        raise ValueError("The local access key has an invalid format.")
    return base64.b64encode(("operator:" + key).encode()).decode("ascii")


class Workbench:
    def __init__(self, directory, scope, openssl, simulated=False, ca_file=None, lease_fd=None, source_base=None):
        self.directory = directory
        self.runs = directory / "runs"
        self.runs.mkdir(mode=0o700, exist_ok=True)
        self.database = directory / "workbench.sqlite3"
        self.scope = scope
        self.source_base = source_base
        self.openssl = openssl
        self.ca_file = ca_file
        self.lease_fd = lease_fd
        self.simulated = simulated
        self.authorization = local_authorization(directory)
        self.token = secrets.token_urlsafe(32)
        self.guard = threading.Lock()
        self.active = None
        self.process = None
        self.worker = None
        self.cancelled = False
        self.stop_event = threading.Event()
        with closing(self.connect()) as db, db:
            db.executescript(SCHEMA)
            db.execute("UPDATE runs SET status='interrupted', finished=?, detail=? WHERE status='running'",
                       (now(), "The previous workbench session ended during this scan."))
            self.import_runs(db)
            self.seed(db)

    def connect(self):
        db = sqlite3.connect(self.database)
        db.row_factory = sqlite3.Row
        return db

    def import_runs(self, db):
        for root in self.runs.iterdir():
            if not re.fullmatch(IDENTIFIER, root.name) or root.is_symlink() or not root.is_dir():
                continue
            path = root / "inventory.json"
            if not path.is_file():
                continue
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
                collected = report["collected_at_utc"]
                datetime.fromisoformat(collected)
            except (OSError, ValueError, KeyError, TypeError):
                continue
            db.execute("INSERT OR IGNORE INTO runs VALUES (?, 'complete', ?, ?, '')",
                       (root.name, collected, collected))
            db.execute("UPDATE runs SET status='complete', finished=?, detail='' "
                       "WHERE id=? AND status='interrupted'", (collected, root.name))

    def seed(self, db):
        for row in (
            ("nsa-2026", "Immediate Actions to Push Toward Post-Quantum",
             "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/",
             "2026-12-02", "tracking", "NSA inventory, TLS, PKI, firmware signing, and migration guidance."),
            ("nist-8547", "NIST IR 8547 · Transition to Post-Quantum Cryptography Standards",
             "https://csrc.nist.gov/pubs/ir/8547/final", "2026-10-27", "tracking",
             "NIST transition guidance and timelines for quantum-vulnerable public-key algorithms."),
            ("usg-pqc-2026-12-30", "USG Follow-Up Joint Statement on Post-Quantum Cryptography",
             "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/",
             "2026-12-30", "tracking",
             "Accelerated migration priorities for DSA, deprecated DH groups, pairing-based cryptography, and elliptic curves other than P-384 or P-521."),
            ("nist-crypto-transitions", "NIST Cryptographic Algorithm Transitions",
             "https://csrc.nist.gov/projects/crypto-transitions", "2026-12-30", "tracking",
             "NIST statuses and dates that supersede SP 800-131A and IR 8547, including the December 31, 2027 disallowance of curves smaller than 384 bits."),
        ):
            db.execute("INSERT OR IGNORE INTO advisories VALUES (?, ?, ?, ?, ?, ?)", row)
        seed = self.directory / "initial-tasks.json"
        if seed.is_file():
            for task in json.loads(seed.read_text(encoding="utf-8")):
                db.execute("INSERT OR IGNORE INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?)",
                           tuple(task[key] for key in ("id", "title", "asset", "priority", "status", "advisory", "notes")))

    def state(self):
        try:
            assets = load_scope(self.scope, self.source_base)
            scope_error = ""
        except (OSError, ValueError):
            assets = []
            scope_error = "The local scope is invalid or unreadable. Correct it before running a scan."
        with closing(self.connect()) as db:
            return {
                "demo": self.simulated,
                "scope_error": scope_error,
                "token": self.token,
                "scope": [{"id": asset["id"], "profile": asset["profile"], "endpoints": asset["endpoints"]}
                          for asset in assets],
                "runs": [dict(r) for r in db.execute("SELECT * FROM runs ORDER BY started DESC, id DESC")],
                "advisories": [dict(r) for r in db.execute("SELECT * FROM advisories ORDER BY issued DESC, title")],
                "tasks": [dict(r) for r in db.execute("SELECT * FROM tasks ORDER BY rowid")],
            }

    def report_path(self, run_id, filename):
        path = self.runs / run_id / filename
        with closing(self.connect()) as db:
            row = db.execute("SELECT status FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row and row["status"] == "complete" and path.is_file():
            return path
        return None

    def start(self):
        with self.guard:
            if self.active:
                raise Conflict("A scan is already running.")
            assets = load_scope(self.scope, self.source_base)
            executable = self.openssl
            if not self.simulated and any(
                endpoint["protocol"] != "ssh" for asset in assets for endpoint in asset["endpoints"]
            ):
                executable = shutil.which(executable)
                if not executable:
                    raise ValueError("OpenSSL was not found. Restart the workbench with --openssl.")
                executable = os.path.abspath(executable)
                openssl_capabilities(executable, 4)
            run_id = "scan-" + short_id()
            with closing(self.connect()) as db, db:
                db.execute("INSERT INTO runs VALUES (?, 'running', ?, NULL, '')", (run_id, now()))
            self.active = run_id
            self.cancelled = False
            self.stop_event.clear()
            self.worker = threading.Thread(target=self.execute, args=(run_id, executable), name="scanner", daemon=False)
            self.worker.start()
            return run_id

    def execute(self, run_id, executable):
        output = self.runs / run_id
        command = [
            sys.executable, "-m", "pqc_inventory", str(self.scope), "--network", "--workers", "2",
            "--timeout", "4", "--openssl", executable, "--out", str(output),
        ]
        if self.ca_file:
            command.extend(("--ca-file", str(self.ca_file)))
        if self.source_base:
            command.extend(("--source-base", str(self.source_base)))
        status, detail = "failed", "Scanner exited before completing the report."
        try:
            if self.simulated:
                if not self.stop_event.wait(3):
                    demo.write_report(output, collected=now())
                    status, detail = "complete", ""
                return
            with self.guard:
                if self.cancelled:
                    status, detail = "cancelled", ""
                    return
                inherited = () if self.lease_fd is None else (self.lease_fd,)
                lease = "-" if self.lease_fd is None else str(self.lease_fd)
                watchdog = [sys.executable, "-m", "pqc_inventory.runner", str(SCAN_LIMIT), lease]
                self.process = subprocess.Popen(
                    [*watchdog, *command], cwd=PROJECT, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True, pass_fds=inherited,
                )
                process = self.process
            try:
                if process.wait() == 124:
                    detail = "The scan exceeded its 15-minute runtime limit. Use a smaller scope."
            finally:
                process.stdin.close()
            if (output / "inventory.json").is_file():
                status, detail = "complete", ""
        except OSError:
            detail = "The local scanner process could not start."
        finally:
            with self.guard:
                if status != "complete" and self.cancelled:
                    status, detail = "cancelled", ""
                with closing(self.connect()) as db, db:
                    db.execute("UPDATE runs SET status=?, finished=?, detail=? WHERE id=?",
                               (status, now(), detail, run_id))
                self.process = self.active = None
                self.cancelled = False

    def cancel(self, run_id):
        with self.guard:
            if self.active != run_id:
                raise Conflict("This scan is no longer running.")
            self.cancelled = True
            self.stop_event.set()
            if self.process is not None:
                self.process.stdin.close()

    def shutdown(self):
        with self.guard:
            self.cancelled = True
            self.stop_event.set()
            if self.process:
                self.process.stdin.close()
        if self.worker:
            self.worker.join()

    def save_record(self, collection, payload, record_id):
        if collection == "tasks":
            columns = ("title", "asset", "priority", "status", "advisory", "notes")
            row = {key: field(payload, key, 2000 if key == "notes" else 200, key == "title") for key in columns}
            if row["priority"] not in TASK_PRIORITIES or row["status"] not in TASK_STATES:
                raise ValueError("Choose a valid priority and task status.")
        else:
            columns = ("title", "url", "issued", "status", "notes")
            row = {key: field(payload, key, 2000 if key in {"notes", "url"} else 200, key in {"title", "url"})
                   for key in columns}
            link = urlsplit(row["url"])
            if link.scheme != "https" or not link.hostname or link.username or link.password:
                raise ValueError("Advisory links must use HTTPS.")
            if row["issued"]:
                datetime.strptime(row["issued"], "%Y-%m-%d")
            if row["status"] not in ADVISORY_STATES:
                raise ValueError("Choose a valid advisory status.")
        with closing(self.connect()) as db, db:
            if collection == "tasks" and row["advisory"] and not db.execute(
                "SELECT id FROM advisories WHERE id=?", (row["advisory"],),
            ).fetchone():
                raise ValueError("Choose an existing advisory.")
            values = tuple(row[key] for key in columns)
            if record_id:
                assignments = ", ".join(key + "=?" for key in columns)
                updated = db.execute(f"UPDATE {collection} SET {assignments} WHERE id=?", (*values, record_id))
                if not updated.rowcount:
                    raise ValueError("This record no longer exists.")
            else:
                record_id = short_id()
                slots = ", ".join("?" for _ in range(len(columns) + 1))
                db.execute(f"INSERT INTO {collection} VALUES ({slots})", (record_id, *values))
        return record_id


class Conflict(ValueError):
    pass


class Handler(BaseHTTPRequestHandler):
    server_version = "PQCWorkbench"
    sys_version = ""

    def log_message(self, *_):
        pass

    def reply(self, status, body, mime="application/json", attachment=None):
        self.send_response(status)
        content_type = mime if mime.startswith("image/") else mime + "; charset=utf-8"
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="PQC Workbench", charset="UTF-8"')
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        if attachment:
            self.send_header("Content-Disposition", f'attachment; filename="{attachment}"')
        self.end_headers()
        self.wfile.write(body)

    def json(self, status, value):
        self.reply(status, json.dumps(value, ensure_ascii=True).encode())

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 1 <= length <= 32768 or self.headers.get_content_type() != "application/json":
            raise ValueError("Expected a JSON request of up to 32 KiB.")
        payload = json.loads(self.rfile.read(length))
        if not isinstance(payload, dict):
            raise ValueError("Expected a JSON object.")
        return payload

    def permitted(self, write=False):
        if self.headers.get("Host") != self.server.host_header:
            self.json(403, {"error": "Use the workbench's printed loopback URL."})
            return False
        expected = self.server.app.authorization
        scheme, _, credential = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "basic" or not credential.isascii() or not secrets.compare_digest(credential, expected):
            self.json(401, {"error": "Sign in as operator using the private workbench access key."})
            return False
        header = self.headers.get("X-Workbench-Token", "")
        if write and (
            self.headers.get("Origin") != "http://" + self.server.host_header
            or not header.isascii()
            or not secrets.compare_digest(header, self.server.app.token)
        ):
            self.json(403, {"error": "Open the workbench locally before making changes."})
            return False
        return True

    def do_GET(self):
        if not self.permitted():
            return
        try:
            path = urlsplit(self.path).path
            app = self.server.app
            if path in ASSETS:
                filename, mime = ASSETS[path]
                self.reply(200, (STATIC / filename).read_bytes(), mime)
                return
            if path == "/api/state":
                self.json(200, app.state())
                return
            requested = re.fullmatch(rf"/api/runs/({IDENTIFIER})/(inventory\.json|findings\.csv)", path)
            if requested:
                run_id, filename = requested.groups()
                report = app.report_path(run_id, filename)
                if report is not None:
                    attachment = filename if filename == "findings.csv" else None
                    self.reply(200, report.read_bytes(), REPORT_FILES[filename], attachment)
                    return
            self.json(404, {"error": "That resource was not found."})
        except (OSError, sqlite3.Error, ValueError):
            self.json(500, {"error": "Could not read the local workbench data."})

    def mutate(self, update):
        if not self.permitted(write=True):
            return
        try:
            path = urlsplit(self.path).path
            app = self.server.app
            if not update and path == "/api/runs":
                self.json(202, {"id": app.start()})
                return
            cancel = re.fullmatch(rf"/api/runs/({IDENTIFIER})/cancel", path)
            if not update and cancel:
                app.cancel(cancel[1])
                self.json(202, {"id": cancel[1]})
                return
            record = re.fullmatch(rf"/api/(tasks|advisories)(?:/({IDENTIFIER}))?", path)
            if record and bool(record[2]) == update:
                record_id = app.save_record(record[1], self.body(), record[2])
                self.json(200 if update else 201, {"id": record_id})
                return
            self.json(404, {"error": "That action was not found."})
        except Conflict as error:
            self.json(409, {"error": str(error)})
        except (ValueError, UnicodeError) as error:
            self.json(400, {"error": str(error)})
        except (OSError, sqlite3.Error):
            self.json(500, {"error": "Could not update the local workbench."})

    def do_POST(self):
        self.mutate(update=False)

    def do_PATCH(self):
        self.mutate(update=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path)
    parser.add_argument("--scope", type=Path)
    parser.add_argument("--demo", action="store_true", help="use simulated data and disable network scans")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--ca-file", type=Path, help="PEM CA bundle for live TLS certificate checks")
    parser.add_argument("--source-base", type=Path, help="approved directory containing all source roots")
    args = parser.parse_args()
    os.umask(0o077)
    if args.demo and (args.scope or args.ca_file or args.source_base):
        parser.error("Demo mode uses its bundled simulated scope.")
    source_base = Path(os.path.abspath(args.source_base)) if args.source_base else None
    ca_file = args.ca_file.resolve() if args.ca_file else None
    if ca_file and not ca_file.is_file():
        parser.error("--ca-file must point to a regular file.")
    directory = (args.data or PROJECT / (".demo-local" if args.demo else ".local")).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.stat().st_mode & 0o077:
        parser.error("Use a private data directory with permissions 0700.")
    with (directory / "workbench.lock").open("a") as lease:
        try:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("A workbench is already using this data directory.")
        mode_file = directory / ".workbench-mode"
        mode = "demo" if args.demo else "live"
        if mode_file.exists() and mode_file.read_text(encoding="utf-8") != mode:
            parser.error("Use separate data directories for demo and live mode.")
        if not mode_file.exists() and args.demo and any(path.name != "workbench.lock" for path in directory.iterdir()):
            parser.error("Start demo mode in a new data directory.")
        if args.demo:
            mode_file.write_text(mode, encoding="utf-8")
            demo.prepare(directory)
        scope = Path(os.path.abspath(args.scope or directory / "scope.json"))
        try:
            load_scope(scope, source_base)
        except (OSError, ValueError) as error:
            parser.error(f"Could not load the local scan scope: {error}")
        mode_file.write_text(mode, encoding="utf-8")
        with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
            server.host_header = f"127.0.0.1:{server.server_address[1]}"
            try:
                app = server.app = Workbench(directory, scope, args.openssl, args.demo, ca_file,
                                             lease_fd=lease.fileno(), source_base=source_base)
            except (OSError, ValueError) as error:
                parser.error(f"Could not open the private workbench: {error}")
            print(f"Local http://{server.host_header}/", flush=True)
            print(f"Sign in as operator. Read the access key from {directory / 'access-key'}", flush=True)
            def stop(*_):
                raise KeyboardInterrupt

            for sig in (signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, stop)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                app.shutdown()


if __name__ == "__main__":
    main()
