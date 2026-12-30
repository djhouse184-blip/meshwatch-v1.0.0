import argparse, os, sys, threading, zipfile
from . import config as cfgmod, crypto
from .store import Store
from .mesh import Mesh
from .engine import Engine
from .web import Bus, serve

def cmd_init(a):
    cfgmod.init(a.config)

def cmd_run(a):
    cfg = cfgmod.load(a.config)
    key = crypto.master_key(cfg["passphrase"])
    nid = crypto.node_id(cfg["node_name"], key)
    store = Store(cfg["db_path"])
    bus = Bus()
    mesh = Mesh(cfg, store, key, nid, bus.publish)
    eng = Engine(cfg, store, key, nid, bus.publish, mesh)
    print("[node] id=%s name=%s platform=%s" % (nid, cfg["node_name"], cfg.get("node_name")))
    mesh.start()
    eng.start()
    serve(cfg, store, bus, nid)

def cmd_scan(a):
    cfg = cfgmod.load(a.config)
    key = crypto.master_key(cfg["passphrase"])
    nid = crypto.node_id(cfg["node_name"], key)
    store = Store(cfg["db_path"])
    mesh = Mesh(cfg, store, key, nid, lambda m: None)
    eng = Engine(cfg, store, key, nid, lambda m: None, mesh)
    alerts = eng.scan_once()
    for x in alerts:
        print("%-8s %s %s %s" % (x["severity"].upper(), x["rule"], x.get("mitre", ""), x["title"]))

def cmd_pack(a):
    root = os.getcwd()
    out = os.path.join(os.path.dirname(root.rstrip("/\\")), "meshwatch.zip")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in (".git", "__pycache__", ".venv", "venv")]
            for fn in fns:
                if fn.endswith((".db", ".db-wal", ".db-shm", ".zip")) or fn in ("meshwatch.json", "state.json"):
                    continue
                fp = os.path.join(dp, fn)
                z.write(fp, os.path.relpath(fp, root))
    print(out)

def main():
    p = argparse.ArgumentParser(prog="meshwatch")
    p.add_argument("-c", "--config", default=None)
    sp = p.add_subparsers(dest="cmd")
    sp.add_parser("init").set_defaults(fn=cmd_init)
    sp.add_parser("run").set_defaults(fn=cmd_run)
    sp.add_parser("scan").set_defaults(fn=cmd_scan)
    sp.add_parser("pack").set_defaults(fn=cmd_pack)
    a = p.parse_args()
    if not getattr(a, "fn", None):
        a.fn, a.config = cmd_run, None
    a.fn(a)

if __name__ == "__main__":
    main()