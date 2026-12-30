import json, os, secrets, socket

DEFAULT = {
    "passphrase": "", "node_name": "", "seeds": [], "advertise_addr": "",
    "listen_host": "0.0.0.0", "gossip_port": 47820,
    "discovery_port": 47821, "disable_discovery": False,
    "web_host": "0.0.0.0", "web_port": 8787, "web_token": "",
    "scan_interval": 20, "sync_interval": 4,
    "watch_dirs": [], "max_file_bytes": 1048576, "max_files": 5000,
    "db_path": "meshwatch.db", "state_path": "state.json",
}

def config_path(p=None):
    return p or os.environ.get("MESHWATCH_CONFIG") or "meshwatch.json"

def load(p=None):
    path = config_path(p)
    cfg = dict(DEFAULT)
    if os.path.exists(path):
        with open(path) as f:
            cfg.update(json.load(f))
    if not cfg["passphrase"]:
        raise SystemExit("passphrase missing in %s — run: python -m meshwatch init" % path)
    if not cfg["node_name"]:
        cfg["node_name"] = socket.gethostname()
    return cfg

def init(p=None):
    path = config_path(p)
    if os.path.exists(path):
        raise SystemExit("%s already exists" % path)
    cfg = dict(DEFAULT)
    cfg["passphrase"] = secrets.token_urlsafe(32)
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2)
    print("wrote %s\npassphrase=%s" % (path, cfg["passphrase"]))