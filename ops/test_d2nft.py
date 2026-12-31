import unittest

import d2nft


class ValidTest(unittest.TestCase):
    def test_only_public_addresses_with_bounded_ttl(self):
        never = [d2nft.ipaddress.ip_network("8.8.4.4/32")]
        bad = ["127.0.0.1", "10.0.0.1", "192.168.1.1", "::1", "fe80::1", "224.0.0.1", "0.0.0.0",
               "8.8.4.4", "1.1.1.1; flush ruleset", "x", ""]
        entries = [{"ip": ip, "until": 10**12} for ip in bad]
        entries += [{"ip": "1.1.1.1", "until": 10**12}, {"ip": "9.9.9.9", "until": 1}, {"ip": "8.8.8.8"}]
        self.assertEqual(d2nft.valid(entries, 100, never), [(4, "1.1.1.1", d2nft.MAX_TTL)])

    def test_ssh_is_never_closed(self):
        rules = d2nft.ruleset([(4, "1.1.1.1", 60)])
        self.assertIn("tcp dport { 80, 443 } drop", rules)
        self.assertNotIn("22", rules.replace("{ 1.1.1.1", ""))


if __name__ == "__main__":
    unittest.main()
