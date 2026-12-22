# WireGuard VPN Config Auditor

Offline WireGuard wg-quick config auditor: keys, AllowedIPs, DNS leaks, kill-switch. Flask UI + CLI, keys redacted, never connects.



By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --file my-config.txt --out report.md
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (34)

- [high] No PrivateKey in [Interface] (keys)
- [low] No PresharedKey on peers (keys)
- [medium] AllowedIPs routes all traffic (0.0.0.0/0) (routing)
- [medium] AllowedIPs routes all IPv6 (::/0) (routing)
- [info] Default listen port 51820 (network)
- [medium] No DNS set (possible DNS leak) (routing)
- [low] Public DNS bypass may leak queries (routing)
- [info] No PersistentKeepalive behind NAT (network)
- [low] PersistentKeepalive too frequent (network)
- [info] MTU not set (network)
- [low] MTU above 1500 (network)
- [medium] SaveConfig=true overwrites file with runtime state (ops)
- [medium] PostUp runs shell commands (ops)
- [low] PostDown runs shell commands (ops)
- [info] Table=off (manual routing) (routing)
- [info] No FwMark for policy routing (routing)
- [info] Peer without Endpoint (server-only?) (network)
- [low] Endpoint looks like a plain hostname without port (network)
- [high] Peer without PublicKey (keys)
- [high] Interface without Address (routing)
- [medium] Tunnel address is a public IP range (routing)
- [medium] AllowedIPs wider than /24 for a peer (routing)
- [critical] PrivateKey appears more than once (keys)
- [high] Comment suggests a shared/default key (keys)
- [medium] IPv6 address but no IPv6 AllowedIPs (routing)
- [low] No kill-switch enabled (routing)
- [medium] Same PresharedKey reused (keys)
- [info] Endpoint is a dynamic-DNS name (network)
- [high] AllowedIPs empty (routing)
- [medium] Duplicate Address lines (routing)
- [low] MTU very low (network)
- [info] PersistentKeepalive=0 behind NAT (network)
- [info] Only one DNS resolver (routing)
- [medium] PreUp runs shell commands (ops)

## License

MIT — see [LICENSE](LICENSE).
