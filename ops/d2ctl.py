#!/usr/bin/env python3
"""CLI operator: status, sessions, explain <id>, unblock <id>, mode observe|enforce,
drops, labels, report [jam]."""
import http.client
import json
import os
import socket
import sqlite3
import sys
import time
from collections import Counter
from urllib.parse import quote

SOCK = os.environ.get("D2_SOCKET", "/run/d2-admin/admin.sock")
DB = os.environ.get("D2_DB", "/var/lib/d2/d2.db")


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("d2", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def call(method, path, sock=SOCK):
    conn = UnixHTTP(sock)
    conn.request(method, path)
    res = conn.getresponse()
    body = res.read()
    conn.close()
    return res.status, json.loads(body) if body else None


def report(db, hours, now=None):
    since = int((now or time.time()) - hours * 3600)
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = con.execute("SELECT data FROM events WHERE ts >= ?", (since,)).fetchall()
    con.close()
    events = [json.loads(r[0]) for r in rows]
    top = {}
    for e in events:
        top[e["session"]] = max(e["score"], top.get(e["session"], 0))
    return {
        "jam": hours,
        "tingkat": dict(Counter(e["level"] for e in events if e["kind"] == "level")),
        "canary": sum(e["kind"] == "canary" for e in events),
        "sinyal": dict(Counter(s for e in events for s in e["signals"])),
        "sesi_teratas": sorted(top.items(), key=lambda x: -x[1])[:10],
    }


def labels(db):
    """Label latih: canary = penyerang, pernah login tanpa canary = normal."""
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    bad = {r[0] for r in con.execute("SELECT session FROM events WHERE kind = 'canary'")}
    rows = con.execute("SELECT id, data FROM sessions").fetchall()
    con.close()
    for sid, data in rows:
        s = json.loads(data)
        label = "attacker" if sid in bad else "normal" if s.get("auth_at") else None
        if label:
            yield {"label": label, "source": sid.rsplit("-", 1)[0], "signals": sorted(s["signals"])}


def main(argv):
    cmd = argv[0] if argv else ""
    if cmd in ("status", "sessions") and len(argv) == 1:
        out = call("GET", f"/{cmd}")[1]
    elif cmd == "explain" and len(argv) == 2:
        out = call("GET", f"/explain/{quote(argv[1], safe='')}")[1]
    elif cmd == "unblock" and len(argv) == 2:
        code = call("POST", f"/unblock/{quote(argv[1], safe='')}")[0]
        out = {"dibuka": code == 200}
    elif cmd == "mode" and len(argv) == 2 and argv[1] in ("observe", "enforce"):
        out = {"diubah": call("POST", f"/mode/{argv[1]}")[0] == 200}
    elif cmd == "drops" and len(argv) == 1:
        with open(os.environ.get("D2_BLOCKFILE", "/var/lib/d2/block.json")) as f:
            out = [x for x in json.load(f) if x["until"] > time.time()]
    elif cmd == "labels" and len(argv) == 1:
        for row in labels(DB):
            print(json.dumps(row))
        return
    elif cmd == "report" and len(argv) <= 2:
        out = report(DB, int(argv[1]) if len(argv) == 2 else 24)
    else:
        sys.exit(__doc__)
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1:])
