## Exposure (before and after)

| Service | Internet before | Internet after | LAN / Tailscale |
|---|---|---|---|
| NPMplus admin panel | Public | Removed | Yes |
| Portainer | Public | Disabled | Yes |
| Uptime Kuma | Public | Disabled | Yes |
| Beszel | Public | Disabled | Yes |
| Media service | Public | Public | Yes |
| Vaultwarden | Public | Public | Yes |

**Result:** public services reduced from 6 to 2, with no admin panels
behind a public proxy host.

**Remaining:** ports 80 and 443 are still forwarded for the two public services.

## Threats
| What could happen | Likelihood | Impact | Current defense | Next fix |
|---|---|---|---|---|
| Someone guesses the Vaultwarden login or exploits the public server | Low | High | HTTPS, master password | Move to Tailscale-only access |
| SD card fails and data is lost | Medium | High | Manual encrypted vault export, stored off the Pi | Automate backups of service data and test a restore |

## Assumptions and gaps
- Home Wi-Fi is trusted; admin ports are open to any device on it.
- Ports 80 and 443 are still forwarded.
- No automated backups yet.

