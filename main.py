"""Polls the AdGuard Home query log, stores state in SQLite, sends alerts."""
import base64, json, os, re, sqlite3, time, urllib.parse, urllib.request
from datetime import datetime

from detector import Detector


def parse_time(text):
    text = re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00")
    return datetime.fromisoformat(text).timestamp()


def fetch_since(url, auth, since):
    """Return entries newer than `since`, oldest first."""
    out, older = [], ""
    for _ in range(50):
        query = urllib.parse.urlencode({"limit": 500, "older_than": older})
        req = urllib.request.Request(f"{url}/control/querylog?{query}",
                                     headers={"Authorization": f"Basic {auth}"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            page = json.load(resp)
        entries = page.get("data") or []
        fresh = [e for e in entries if parse_time(e["time"]) > since]
        out += fresh
        older = page.get("oldest") or ""
        if len(fresh) < len(entries) or not entries or not older:
            break
    return sorted(out, key=lambda e: parse_time(e["time"]))


def notify(webhook, alert):
    text = f"[{alert['kind']}] {alert['client']} -> {alert['domain']}: {alert['detail']}"
    print(text, flush=True)
    if webhook:
        try:
            urllib.request.urlopen(urllib.request.Request(webhook, data=text.encode()), timeout=10)
        except OSError as err:
            print(f"webhook failed: {err}", flush=True)


def main():
    url = os.environ["ADGUARD_URL"].rstrip("/")
    auth = base64.b64encode(
        f"{os.environ['ADGUARD_USER']}:{os.environ['ADGUARD_PASS']}".encode()).decode()
    webhook = os.getenv("WEBHOOK_URL")
    interval = int(os.getenv("POLL_SECONDS", "30"))
    allow = [d.strip() for d in os.getenv("ALLOW_DOMAINS", "").split(",") if d.strip()]

    db = sqlite3.connect(os.getenv("DB_PATH", "data/sentinel.db"))
    db.executescript("""
        CREATE TABLE IF NOT EXISTS seen(client TEXT, domain TEXT, PRIMARY KEY(client, domain));
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value REAL);
        CREATE TABLE IF NOT EXISTS alerts(time REAL, kind TEXT, client TEXT, domain TEXT, detail TEXT);
    """)
    meta = dict(db.execute("SELECT key, value FROM meta"))
    learn_until = meta.get("learn_until",
                           time.time() + 3600 * float(os.getenv("LEARN_HOURS", "72")))
    last = meta.get("last", time.time() - 3600)
    seen = set(db.execute("SELECT client, domain FROM seen"))
    det = Detector(seen, learn_until, allow)
    query = "SELECT kind, client, domain, MAX(time) FROM alerts GROUP BY kind, client, domain"
    for kind, client, domain, when in db.execute(query):
        det.last_alert[(kind, client, domain)] = when

    while True:
        try:
            entries = fetch_since(url, auth, last)
            before = set(det.seen)
            for e in entries:
                q = e["question"]
                last = parse_time(e["time"])
                for a in det.process(last, e["client"], q.get("name") or q.get("host", "")):
                    db.execute("INSERT INTO alerts VALUES(:time,:kind,:client,:domain,:detail)", a)
                    notify(webhook, a)
            db.executemany("INSERT OR IGNORE INTO seen VALUES(?,?)", det.seen - before)
            db.executemany("INSERT OR REPLACE INTO meta VALUES(?,?)",
                           [("learn_until", learn_until), ("last", last)])
            db.commit()
        except (OSError, ValueError, KeyError) as err:
            print(f"poll failed: {err!r}", flush=True)
        time.sleep(interval)


if __name__ == "__main__":
    main()
