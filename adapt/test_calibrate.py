import unittest

from calibrate import DEFAULTS, calibrate


def rows(label, n, signal, source=None):
    return [{"label": label, "source": source or f"{label}{i}", "signals": [signal]} for i in range(n)]


class CalibrateTest(unittest.TestCase):
    def test_noisy_signal_goes_down_at_most_ten_percent(self):
        new = calibrate(DEFAULTS, rows("normal", 30, "scanner"))
        self.assertEqual((new["scanner"], new["version"]), (27, 1))

    def test_one_source_cannot_poison(self):
        new = calibrate(DEFAULTS, rows("normal", 500, "scanner", source="evil"))
        self.assertEqual(new, DEFAULTS)

    def test_attacker_only_labels_change_nothing(self):
        self.assertEqual(calibrate(DEFAULTS, rows("attacker", 100, "scanner")), DEFAULTS)

    def test_stays_within_bounds(self):
        params = dict(DEFAULTS)
        for _ in range(50):
            params = calibrate(params, rows("normal", 30, "canary"))
        self.assertEqual(params["canary"], 60)


if __name__ == "__main__":
    unittest.main()
