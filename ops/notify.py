#!/usr/bin/env python3
"""Notifikasi Telegram (satu arah) dan detak jantung ke pemantau luar (R2, R19).

Env: D2_TG_TOKEN, D2_TG_CHAT, D2_HEARTBEAT_URL. Yang kosong dilewati.
"""
import json
import os
import sqlite3
import time
import urllib.parse
import urllib.request

import d2ctl

MAX_PER_ROUND = 5
NOTIFY_LEVELS = {"divert", "block"}


def new_events(db, last):
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    # Saring di database: kejadian ringan tidak boleh mengantre di depan canary.
    top = con.execute("SELECT MAX(id) FROM events").fetchone()[0] or 0
    rows = con.execute(
        "SELECT data FROM events WHERE id > ? AND id <= ? AND (kind != 'level' "
        "OR json_extract(data, '$.level') IN ('divert', 'block')) ORDER BY id LIMIT 5000",
        (last, top)).fetchall()
    con.close()
    return max(last, top), [json.loads(r[0]) for r in rows]


def messages(events):
    wanted = [e for e in events if e["kind"] in ("canary", "drop", "auth_suspicious") or e["level"] in NOTIFY_LEVELS]
    out = [f"D2 {e['kind']} {e['level']} skor {e['score']} sesi {e['session']}" for e in wanted[:MAX_PER_ROUND]]
    if len(wanted) > MAX_PER_ROUND:
        out.append(f"D2: {len(wanted) - MAX_PER_ROUND} kejadian lain, lihat d2ctl report")
    return out


def send(token, chat, text):
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data, timeout=10).close()


def main():
    token, chat = os.environ.get("D2_TG_TOKEN"), os.environ.get("D2_TG_CHAT")
    beat = os.environ.get("D2_HEARTBEAT_URL")
    state = os.environ.get("D2_NOTIFY_STATE", "/var/lib/d2/notify.last")
    try:
        with open(state) as f:
            last = int(f.read())
    except (FileNotFoundError, ValueError):
        last = 0
    beat_at = 0.0
    while True:
        try:
            upto, events = new_events(d2ctl.DB, last)
            if token and chat:
                for text in messages(events):
                    send(token, chat, text)
            if upto != last:
                last = upto
                with open(state, "w") as f:
                    f.write(str(last))
        except Exception as e:  # jangan cetak URL: berisi token
            print(f"notifikasi gagal: {type(e).__name__}", flush=True)
        try:
            if beat and time.time() - beat_at >= 60 and d2ctl.call("GET", "/status")[0] == 200:
                urllib.request.urlopen(beat, timeout=10).close()
                beat_at = time.time()
        except Exception as e:
            print(f"detak gagal: {type(e).__name__}", flush=True)
        time.sleep(3)


if __name__ == "__main__":
    main()
