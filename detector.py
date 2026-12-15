"""Detection logic. No network or disk access, so it is easy to test."""
import math
from collections import Counter, defaultdict, deque
from statistics import mean, pstdev

# Small list of two-part suffixes; the Public Suffix List would be more complete.
TWO_PART = {"co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.in", "duckdns.org"}


def base_domain(name):
    parts = name.lower().rstrip(".").split(".")
    n = 3 if ".".join(parts[-2:]) in TWO_PART else 2
    return ".".join(parts[-n:])


def entropy(text):
    if not text:
        return 0.0
    return -sum(c / len(text) * math.log2(c / len(text)) for c in Counter(text).values())


class Detector:
    def __init__(self, seen, learn_until, allow=()):
        self.seen = seen                  # set of (client, base domain)
        self.learn_until = learn_until    # epoch seconds
        self.allow = set(allow)
        self.tunnel = defaultdict(dict)   # (client, base) -> {subdomain: time}
        self.beacon = defaultdict(lambda: deque(maxlen=10))
        self.last_alert = {}

    def process(self, t, client, name):
        """Feed queries oldest first. Returns a list of alert dicts."""
        name = name.lower().rstrip(".")
        base = base_domain(name)
        if "." not in name or name.endswith((".arpa", ".local", ".ts.net")) or base in self.allow:
            return []
        alerts = []

        if (client, base) not in self.seen:
            self.seen.add((client, base))
            if t >= self.learn_until:
                self._alert(alerts, "new_domain", t, client, base, f"first lookup: {name}")

        # Tunneling: many different long, random-looking subdomains of one domain.
        sub = name[: -len(base)].rstrip(".")
        flat = sub.replace(".", "")
        if len(flat) >= 30 and entropy(flat) >= 3.5:
            recent = self.tunnel[(client, base)]
            recent[sub] = t
            for old in [s for s, ts in recent.items() if t - ts > 600]:
                del recent[old]
            if len(recent) >= 10:
                self._alert(alerts, "tunneling", t, client, base,
                            f"{len(recent)} random-looking subdomains in 10 min")

        # Beaconing: the same name at very regular intervals.
        times = self.beacon[(client, name)]
        if not times or t - times[-1] > 2:   # merges paired A/AAAA lookups
            times.append(t)
            if len(times) >= 8:
                gaps = [b - a for a, b in zip(times, list(times)[1:])]
                avg = mean(gaps)
                if 20 <= avg <= 3600 and pstdev(gaps) / avg < 0.1:
                    self._alert(alerts, "beaconing", t, client, name,
                                f"every {avg:.0f}s ({len(times)} lookups)")
        return alerts

    def _alert(self, alerts, kind, t, client, domain, detail):
        key = (kind, client, domain)
        repeat_beacon = kind == "beaconing" and key in self.last_alert
        if t - self.last_alert.get(key, float("-inf")) >= 3600 and not repeat_beacon:
            self.last_alert[key] = t
            alerts.append({"time": t, "kind": kind, "client": client,
                           "domain": domain, "detail": detail})
