import random, unittest
from detector import Detector


def kinds(alerts):
    return {a["kind"] for a in alerts}


class DetectorTests(unittest.TestCase):
    def test_new_domain_only_after_learning(self):
        d = Detector(set(), learn_until=100)
        self.assertEqual(d.process(1, "pc", "a.example.com"), [])
        self.assertEqual(kinds(d.process(200, "pc", "other.org")), {"new_domain"})
        self.assertEqual(d.process(300, "pc", "other.org"), [])

    def test_tunneling(self):
        random.seed(1)
        d, found = Detector(set(), 1e12), set()
        for i in range(12):
            sub = "".join(random.choices("abcdefghijklmnopqrstuvwxyz234567", k=40))
            found |= kinds(d.process(i, "pc", sub + ".t.test"))
        self.assertEqual(found, {"tunneling"})

    def test_beacon_regular_vs_irregular(self):
        d, regular, irregular = Detector(set(), 1e12), set(), set()
        for i in range(10):
            regular |= kinds(d.process(i * 60, "pc", "c2.bad.test"))
        for t in [0, 25, 200, 230, 900, 940, 2000, 2030, 3000, 3900]:
            irregular |= kinds(d.process(t, "pc", "www.news.test"))
        self.assertEqual((regular, irregular), ({"beaconing"}, set()))
    def test_beacon_alerts_only_once(self):
        d, alerts = Detector(set(), 1e12), []
        for i in range(200):  # over 3 hours, one lookup a minute
            alerts += d.process(i * 60, "pc", "c2.bad.test")
        self.assertEqual(len(alerts), 1)


if __name__ == "__main__":
    unittest.main()
