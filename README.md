# DNS Sentinel
Detects suspicious DNS behavior from AdGuard Home query logs.

| Alert | Rule |
|---|---|
| new_domain | first time a device looks up a domain, after a learning period |
| tunneling | 10+ long, high-entropy subdomains of one domain in 10 minutes |
| beaconing | 8+ lookups at intervals of 20s-1h with under 10% variation |

## Architecture
```mermaid
flowchart LR
    D[Devices] -->|DNS queries| A[AdGuard Home]
    A -->|query log API| M[main.py]
    M --> T[detector.py]
    T -->|alerts| M
    M --> S[(SQLite)]
    M --> L[Logs / webhook]
```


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
- Tunnel and beacon history resets on restart, though past alerts are remembered.
- A device and domain that triggered a beacon alert won't alert for beaconing again.

## Container hardening
- Runs as a non-root user
- Read-only filesystem, apart from the data volume
- All Linux capabilities dropped, with no new privileges

## Results
| Scenario | Trials | Detected | False positives per day |
|---|---|---|---|
| tunneling | 1 | 1 | pending (week of Dec 16) |
| beaconing | 1 | 1 | pending (week of Dec 16) |


## Findings
### Uptime Kuma
Before i started the simulate.py script, I noticed in the docker logs that beaconing was already happening. The address was google.com, so I figured it was harmless. I remembered that when I was setting up my monitoring service, uptime kuma, one of the things I monitored for was whether my dns server was working. Sure enough, I looked in the service's dashboard and I had set the service to ping google.com for a response using my dns server. To cut the repeat noise, I changed the detector to alert only once per device and domain for beaconing. So I was able to cross that off as a false flag.
### PlayStation check-ins
An unfamiliar IP address was repeatedly pinging a playstation domain. Any repeated pinging will show up at beaconing, and since I have a playstation and I verified the address is legitimate, I was able to cross this one off as well