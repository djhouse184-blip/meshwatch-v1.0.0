import json, os, threading, time, uuid
from . import collectors, crypto, rules

class Engine:
    def __init__(self, cfg, store, key, node_id, hook, mesh):
        self.cfg, self.store, self.key, self.node_id, self.hook, self.mesh = \
            cfg, store, key, node_id, hook, mesh
        self.stop = False
        self.baseline = {"procs": {}, "listens": {}, "persist": {}, "files": {}, "remote": {}}
        self.first_run = True
        try:
            with open(cfg["state_path"]) as f:
                self.baseline.update(json.load(f))
            self.first_run = False
        except Exception:
            pass

    def _save_baseline(self, obs):
        for k in self.baseline:
            self.baseline[k] = obs.get(k, {})
        tmp = self.cfg["state_path"] + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.baseline, f)
        os.replace(tmp, self.cfg["state_path"])

    def scan_once(self):
        obs = collectors.collect(self.cfg, cache=self.baseline)
        alerts, snap = rules.evaluate(self.baseline, obs, first_run=self.first_run)
        self._save_baseline(obs)
        self.mesh.set_snapshot(snap)
        for a in alerts:
            ev = crypto.signed(self.key, {"id": uuid.uuid4().hex, "node": self.node_id,
                                          "ts": time.time(), "kind": "alert",
                                          "severity": a["severity"], "rule": a["rule"],
                                          "mitre": a.get("mitre", ""), "title": a["title"],
                                          "detail": a.get("detail", {})})
            if self.store.add_event(ev):
                self.hook({"type": "event", "event": ev})
        self.first_run = False
        return alerts

    def emit_system(self, title, severity="info"):
        ev = crypto.signed(self.key, {"id": uuid.uuid4().hex, "node": self.node_id,
                                      "ts": time.time(), "kind": "system", "severity": severity,
                                      "rule": "", "mitre": "", "title": title, "detail": {}})
        if self.store.add_event(ev):
            self.hook({"type": "event", "event": ev})

    def start(self):
        self.emit_system("agent online")
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                self.scan_once()
            except Exception as e:
                self.emit_system("scan error: %s" % e, "low")
            time.sleep(float(self.cfg["scan_interval"]))