# DNS Sentinel
Detects suspicious DNS behavior from AdGuard Home query logs.

| Alert | Rule |
|---|---|
| new_domain | first time a device looks up a domain, after a learning period |
| tunneling | 10+ long, high-entropy subdomains of one domain in 10 minutes |
| beaconing | 8+ lookups at intervals of 20s-1h with under 10% variation |

## Run
1. In AdGuard Home, make sure the query log is on and client IPs are not anonymized.
2. `cp .env.example .env` and fill it in (URL = the address of the AdGuard web UI).
3. `docker compose up -d --build`
4. `docker compose logs -f`

## Test
- Unit tests: `python3 -m unittest`
- Live, from another device: `python3 simulate.py PI_IP tunnel` (or `beacon`, about 10 minutes).
  `new` only alerts after the learning period; set `LEARN_HOURS=0` on a fresh volume to try it early.

## Limitations
- Sees only DNS sent to AdGuard; DNS-over-HTTPS to other resolvers bypasses it.
- Slow or jittered beacons and low-volume tunnels can evade the thresholds.
- Legitimate telemetry can look like beaconing.
- Tunnel and beacon history resets on restart.

## Results
| Scenario | Trials | Detected | False positives per day |
|---|---|---|---|
| tunneling | | | |
| beaconing | | | |
