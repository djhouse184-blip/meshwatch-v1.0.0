import json, sqlite3, threading, time

SEVS = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

class Store:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, node TEXT NOT NULL, ts REAL NOT NULL,
                kind TEXT, severity TEXT, rule TEXT, mitre TEXT, title TEXT, detail TEXT, sig TEXT);
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
            CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY, name TEXT, addr TEXT, platform TEXT,
                last_seen REAL, meta TEXT);
            CREATE TABLE IF NOT EXISTS sent(peer TEXT NOT NULL, event_id TEXT NOT NULL,
                PRIMARY KEY(peer, event_id));
            """)
            self.db.commit()

    @staticmethod
    def _ev(r):
        return {"id": r["id"], "node": r["node"], "ts": r["ts"], "kind": r["kind"],
                "severity": r["severity"], "rule": r["rule"], "mitre": r["mitre"],
                "title": r["title"], "detail": json.loads(r["detail"] or "{}"), "sig": r["sig"]}

    def add_event(self, ev):
        with self.lock:
            cur = self.db.execute(
                "INSERT OR IGNORE INTO events(id,node,ts,kind,severity,rule,mitre,title,detail,sig)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)",
                (ev["id"], ev["node"], ev["ts"], ev.get("kind", ""), ev.get("severity", "info"),
                 ev.get("rule", ""), ev.get("mitre", ""), ev.get("title", ""),
                 json.dumps(ev.get("detail", {}), sort_keys=True, separators=(",", ":")),
                 ev.get("sig", "")))
            self.db.commit()
            return cur.rowcount > 0

    def events(self, limit=400, min_sev="info"):
        allowed = [k for k, v in SEVS.items() if v >= SEVS.get(min_sev, 0)]
        q = ",".join("?" for _ in allowed)
        with self.lock:
            rows = self.db.execute(
                "SELECT * FROM events WHERE severity IN (%s) ORDER BY ts DESC LIMIT ?" % q,
                (*allowed, limit)).fetchall()
        return [self._ev(r) for r in rows]

    def pending_for(self, peer, limit=300):
        with self.lock:
            rows = self.db.execute(
                "SELECT e.* FROM events e WHERE NOT EXISTS(SELECT 1 FROM sent s WHERE s.peer=? AND s.event_id=e.id)"
                " ORDER BY e.ts ASC LIMIT ?", (peer, limit)).fetchall()
        return [self._ev(r) for r in rows]

    def mark_sent(self, peer, ids):
        if not ids:
            return
        with self.lock:
            self.db.executemany("INSERT OR IGNORE INTO sent(peer, event_id) VALUES(?,?)",
                                [(peer, i) for i in ids])
            self.db.commit()

    def upsert_node(self, node_id, name=None, addr=None, platform=None, last_seen=None, snap=None):
        with self.lock:
            r = self.db.execute("SELECT meta FROM nodes WHERE id=?", (node_id,)).fetchone()
            meta = json.loads(r["meta"]) if r and r["meta"] else {}
            if snap is not None:
                meta["snap"] = snap
            self.db.execute("""
                INSERT INTO nodes(id,name,addr,platform,last_seen,meta)
                VALUES(:id,:name,:addr,:platform,:last_seen,:meta)
                ON CONFLICT(id) DO UPDATE SET
                  name=CASE WHEN excluded.name!='' THEN excluded.name ELSE nodes.name END,
                  addr=CASE WHEN excluded.addr!='' THEN excluded.addr ELSE nodes.addr END,
                  platform=CASE WHEN excluded.platform!='' THEN excluded.platform ELSE nodes.platform END,
                  last_seen=MAX(nodes.last_seen, excluded.last_seen),
                  meta=excluded.meta
            """, {"id": node_id, "name": name or "", "addr": addr or "", "platform": platform or "",
                  "last_seen": float(last_seen or 0), "meta": json.dumps(meta)})
            self.db.commit()

    def nodes(self):
        with self.lock:
            rows = self.db.execute("SELECT * FROM nodes ORDER BY last_seen DESC").fetchall()
        out = []
        for r in rows:
            meta = json.loads(r["meta"] or "{}")
            snap = meta.get("snap", {}) or {}
            out.append({"id": r["id"], "name": r["name"], "addr": r["addr"], "platform": r["platform"],
                        "last_seen": r["last_seen"], "snap": snap, "snap_ts": snap.get("ts")})
        return out