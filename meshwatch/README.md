# MeshWatch

Distributed integrity mesh for your own devices (Linux, macOS, Windows, Android/Termux).
Detects new/unexpected processes, listening ports, persistence entries, watched-file changes
and suspicious command patterns, then replicates signed events across a peer-to-peer mesh so
any device's web UI shows what happened on another device — including the last known state
of a machine that has gone offline.

## Quick start

Requirements: Python 3.9+, no third-party packages.

    python -m meshwatch init                     # writes meshwatch.json with random passphrase
    # copy meshwatch.json to every device and make sure passphrase/node_name differ per node
    python -m meshwatch run                      # agent + mesh + web UI
    open http://localhost:8787/

Optional web auth: set `"web_token": "<secret>"` in meshwatch.json, then open
`http://host:8787/?token=<secret>`.

## Config (meshwatch.json)

| key | meaning |
|-----|---------|
| passphrase | shared mesh key (PBKDF2-derived HMAC key). Same on all nodes. |
| node_name | unique name per device, becomes its node id |
| seeds | list of `ip:47820` peers for cross-subnet meshing |
| gossip_port / discovery_port | TCP gossip port / UDP broadcast port |
| disable_discovery | true to disable LAN UDP beacon |
| advertise_addr | address other nodes should use to reach this node |
| web_host / web_port / web_token | dashboard bind + optional bearer token |
| scan_interval / sync_interval | seconds between scans / peer sync passes |
| watch_dirs | folders to hash-watch (e.g. `["~/Downloads","/opt/apps"]`) |
| max_file_bytes / max_files | watch limits |

## Platforms

- Linux/macOS: `python3 -m meshwatch run`. For background use systemd (`ExecStart=/usr/bin/python3 -m meshwatch run`, `WorkingDirectory=<repo>`).
- Windows: `py -m meshwatch run`, or create a Task Scheduler task at logon.
- Android: install Termux, `pkg install python`, `termux-wake-lock`, run `python -m meshwatch run`. No root needed for process/port/persistence visibility from `/proc`.
- iOS: cannot run background agents. Use iPhone/iPad as dashboard viewers (`http://<node>:8787/`); real iOS endpoint telemetry is roadmap (Shortcuts webhook ingest).

## Packaging for GitHub

    python -m meshwatch pack                     # creates ../meshwatch.zip without secrets/db
    # or
    zip -r meshwatch.zip . -x 'meshwatch.json' '*.db*' 'state.json' '__pycache__/*'

Never commit `meshwatch.json` (passphrase) or `meshwatch.db`.

## Scope limits

MeshWatch is host telemetry + change detection, not an antivirus: no signature scanning of files on disk.
Shared-key mesh means any node with the passphrase can forge events attributed to another node.
Use it over LAN or a private VPN (WireGuard/Tailscale); do not expose ports to the internet.