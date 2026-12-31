import unittest

from notify import messages


def event(level, kind="level"):
    return {"kind": kind, "level": level, "score": 90, "session": "s"}


class MessagesTest(unittest.TestCase):
    def test_only_important_events(self):
        self.assertEqual(messages([event("slow")]), [])
        self.assertEqual(len(messages([event("divert"), event("watch", "canary")])), 2)

    def test_flood_is_summarised(self):
        out = messages([event("block")] * 100)
        self.assertEqual(len(out), 6)
        self.assertIn("95", out[-1])


if __name__ == "__main__":
    unittest.main()
