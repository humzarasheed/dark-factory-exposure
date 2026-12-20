"""HTTP API backed by a durable, ordered request journal."""
import hashlib
import json
import os
import sqlite3
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from fleet import Fleet
from validation import Failure, fields, require, reset, string, validate

DASHBOARD = Path(__file__).with_name("dashboard.html").read_text(encoding="utf8")

ROUTES = {
    ("POST", "/acceptances"): ("acceptances", ("team", "ops")),
    ("POST", "/advisories/{}/amendments"): ("amendments", ("feed",)),
    ("POST", "/advisories/{}/withdrawal"): ("withdrawal", ("feed",)),
    ("POST", "/yanks"): ("yanks", ("feed",)),
    ("POST", "/freezes"): ("freezes", ("team", "ops")),
    ("POST", "/tokens"): ("tokens", ("ops",)),
    ("POST", "/plans"): ("plans", ("ops",)),
    ("POST", "/releases"): ("releases", ("feed",)),
    ("POST", "/advisories"): ("advisories", ("feed",)),
    ("GET", "/exposures"): ("exposures", ("team", "ops")),
    ("GET", "/summary"): ("summary", ("ops",)),
    ("GET", "/deployments/{}"): ("deployment", ("team", "ops")),
    ("GET", "/advisories/{}"): ("advisory", ("ops",)),
    ("POST", "/advisories/{}/exploited"): ("exploited", ("feed",)),
    ("POST", "/deployments/{}/changes"): ("changes", ("ops",)),
    ("POST", "/deployments/{}/scans"): ("scans", ("scanner",)),
}


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)


def decode(raw):
    return json.loads(raw.decode("utf8"))


def route(fleet, method, path, token):
    caller = fleet.callers.get(token) if fleet else None
    require(caller, 401, "unauthenticated")
    parts = path.split("/")
    target = None
    if len(parts) >= 3 and parts[1] in ("deployments", "advisories"):
        target, parts[2] = parts[2], "{}"
    endpoint = ROUTES.get((method, "/".join(parts)))
    require(endpoint, 404, "not_found")
    action, roles = endpoint
    require(caller[0] in roles, 403, "forbidden")
    fleet.check_path(caller, action, target)
    return caller, action, target


def legacy_shape(value):
    """Render a Stage 1 receipt without changing the live fleet."""
    if isinstance(value, dict):
        return {k: legacy_shape(v) for k, v in value.items() if k != "ecosystem"}
    if isinstance(value, list):
        return [legacy_shape(v) for v in value]
    return value


def mutate(fleet, context, path, key, body, stage=4):
    caller, action, target = context
    validate(action, body, fleet.bulletins[target]["ecosystem"] if action == "amendments" else None)
    string(key)
    require(len(key) <= 200)
    fingerprint = path, encode(body)
    previous = fleet.retries.get((caller, key))
    if previous:
        require(previous[0] == fingerprint, 409, "idempotency_key_reuse")
        return previous[1], False
    try:
        status, response = fleet.apply(caller, action, target, body, stage)
    except Failure as exc:
        status, response = exc.reply
    if stage < 3 and action == "releases" and status == 201:
        response["release"].pop("requires")
    if stage < 4 and "advisory" in response:
        response = {"advisory": {k: v for k, v in response["advisory"].items()
                                 if k not in ("amended_day", "withdrawn_day")}}
    # Freeze before later scans or changes mutate a returned record.
    reply = status, encode(legacy_shape(response) if stage == 1 else response)
    fleet.retries[caller, key] = fingerprint, reply
    return reply, True


def replay(events):
    if not events:
        return None
    seed = json.loads(events[0])
    reset(seed)
    fleet = Fleet(seed)
    for line in events[1:]:
        event = json.loads(line)
        require(type(event) is list and len(event) in (4, 5))
        stage = event.pop() if len(event) == 5 else 1
        require(type(stage) is int and stage in (1, 2, 3, 4))
        path, token, key, body = event
        string(path)
        string(token)
        context = route(fleet, "POST", path, token)
        _, fresh = mutate(fleet, context, path, key, body, stage)
        if stage < 4:
            fleet.migration_day = fleet.day
        if stage < 3:
            fleet.floor = fleet.day
        require(fresh)
    return fleet


def checksum(events):
    return hashlib.sha256("\n".join(events).encode()).hexdigest()


class Service:
    def __init__(self, filename):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS journal (event TEXT NOT NULL)")
        self.restore()

    def restore(self):
        self.events = [row[0] for row in self.db.execute("SELECT event FROM journal ORDER BY rowid")]
        self.fleet = replay(self.events)

    def replace(self, events, fleet):
        with self.db:
            self.db.execute("DELETE FROM journal")
            self.db.executemany("INSERT INTO journal VALUES (?)", ((e,) for e in events))
        self.events, self.fleet = events, fleet
        return 204, ""

    def request(self, method, url, token=None, key=None, raw=b""):
        try:
            with self.lock:
                return self.dispatch(method, url, token, key, raw)
        except Failure as exc:
            status, error = exc.reply
            return status, encode(error)
        except (ValueError, RecursionError, OverflowError):
            return 422, encode(Failure(422, "validation_failed").reply[1])

    def dispatch(self, method, url, token, key, raw):
        parsed = urlsplit(url)
        path = unquote(parsed.path)
        if method == "GET" and path == "/dashboard":
            return 200, DASHBOARD
        if method == "GET" and path == "/health":
            return 200, "{}"
        if method == "GET" and path == "/_test/export":
            return 200, encode(dict(events=self.events, sha256=checksum(self.events)))
        if method == "POST" and path == "/_test/reset":
            seed = decode(raw)
            reset(seed)
            return self.replace([encode(seed)], Fleet(seed))
        if method == "POST" and path == "/_test/import":
            doc = decode(raw)
            fields(doc, "events sha256")
            events = doc["events"]
            require(type(events) is list and all(type(e) is str for e in events))
            require(checksum(events) == doc["sha256"])
            try:
                candidate = replay(events)
            except Failure:
                raise Failure(422, "validation_failed") from None
            return self.replace(events, candidate)

        fleet = self.fleet
        context = route(fleet, method, path, token)
        caller, action, target = context
        if method == "GET":
            require(not raw)
            if action == "deployment":
                result = {"deployment": fleet.deployment_at(target, parsed.query)}
            elif action == "advisory":
                result = {"advisory": fleet.bulletins[target]}
            elif action == "exposures":
                result = fleet.exposures(caller, parsed.query)
            else:
                result = fleet.summary(parsed.query)
            return 200, encode(result)

        body = decode(raw)
        try:
            reply, fresh = mutate(fleet, context, path, key, body)
            if fresh:
                event = encode([path, token, key, body, 4])
                with self.db:
                    self.db.execute("INSERT INTO journal VALUES (?)", (event,))
                self.events.append(event)
            return reply
        except Failure:
            raise
        except Exception:
            # No other request can see an uncommitted projection.
            self.restore()
            raise


class Handler(BaseHTTPRequestHandler):
    def handle_api(self):
        auth = self.headers.get("Authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer":
            token = None
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length >= 0 else b"!"
            status, payload = self.server.service.request(
                self.command, self.path, token, self.headers.get("Idempotency-Key"), raw)
        except Exception:
            traceback.print_exc()
            status, payload = 500, encode(Failure(500, "internal_error").reply[1])
        data = payload.encode()
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "text/html; charset=utf-8" if payload is DASHBOARD else "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = handle_api

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    service = Service(os.getenv("DATABASE", "fleet.sqlite"))
    with Server(("0.0.0.0", int(os.getenv("PORT", "8080"))), Handler) as server:
        server.service = service
        server.serve_forever()
