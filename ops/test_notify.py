import unittest

import json
import os
import sqlite3
import tempfile

from notify import messages, new_events


def event(level, kind="level"):
    return {"kind": kind, "level": level, "score": 90, "session": "s"}


class MessagesTest(unittest.TestCase):
    def test_only_important_events(self):
        self.assertEqual(messages([event("slow")]), [])
        self.assertEqual(len(messages([event("divert"), event("watch", "canary")])), 2)

    def test_canary_is_not_queued_behind_minor_events(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "x.db")
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, kind TEXT, data TEXT)")
            rows = [("level", json.dumps(event("slow")))] * 9000 + [("canary", json.dumps(event("watch", "canary")))]
            con.executemany("INSERT INTO events(kind, data) VALUES (?, ?)", rows)
            con.commit()
            con.close()
            last, got = new_events(db, 0)
            self.assertEqual((last, [e["kind"] for e in got]), (9001, ["canary"]))

    def test_flood_is_summarised(self):
        out = messages([event("block")] * 100)
        self.assertEqual(len(out), 6)
        self.assertIn("95", out[-1])


if __name__ == "__main__":
    unittest.main()
