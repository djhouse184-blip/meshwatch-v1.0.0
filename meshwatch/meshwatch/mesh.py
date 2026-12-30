import json, secrets, socket, sys, threading, time
from . import crypto

def platform_name():
    if sys.platform.startswith("linux"):
        return "android/linux" if "ANDROID_ROOT" in __import__("os").environ else "linux"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("win"):
        return "windows"
    return sys.platform

def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()

class Conn:
    def __init__(self, sock):
        self.s = sock
        self.buf = b""

    def send(self, obj):
        self.s.sendall((json.dumps(obj) + "\n").encode())

    def read(self, timeout):
        self.s.settimeout(timeout)
        while b"\n" not in self.buf:
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                return None
            except OSError:
                return False
            if not d:
                return False
            self.buf += d
        line, self.buf = self.buf.split(b"\n", 1)
        try:
            return json.loads(line)
        except ValueError:
            return None

class Mesh:
    def __init__(self, cfg, store, key, node_id, hook):
        self.cfg, self.store, self.key, self.node_id, self.hook = cfg, store, key, node_id, hook
        self.seeds = list(cfg.get("seeds") or [])
        self.peers = {}
        self.peer_sent_snap = {}
        self.snap = {"ts": 0}
        self.stop = False
        self._last_nodes_notify = 0
        self.advertise = cfg.get("advertise_addr") or "%s:%d" % (local_ip(), int(cfg["gossip_port"]))
        self.store.upsert_node(node_id, name=cfg["node_name"], addr=self.advertise,
                               platform=platform_name(), last_seen=time.time())

    def notify_nodes(self, force=False):
        now = time.time()
        if force or now - self._last_nodes_notify > 2:
            self._last_nodes_notify = now
            self.hook({"type": "nodes"})

    def set_snapshot(self, snap):
        self.snap = snap

    def start(self):
        threading.Thread(target=self._tcp_server, daemon=True).start()
        if not self.cfg.get("disable_discovery"):
            threading.Thread(target=self._udp_listener, daemon=True).start()
            threading.Thread(target=self._udp_beacon, daemon=True).start()
        threading.Thread(target=self._sync_loop, daemon=True).start()

    def _targets(self):
        addrs = {self.advertise}
        for p in self.peers.values():
            if p.get("addr"):
                addrs.add(p["addr"])
        addrs.update(self.seeds)
        addrs.discard("")
        return list(addrs)[:32]

    def _tcp_server(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((self.cfg["listen_host"], int(self.cfg["gossip_port"])))
        except OSError as e:
            print("[mesh] bind failed:", e)
            return
        srv.listen(32)
        while not self.stop:
            try:
                c, addr = srv.accept()
            except OSError:
                continue
            threading.Thread(target=self._session, args=(c, addr), daemon=True).start()

    def _sync_loop(self):
        while not self.stop:
            for addr in self._targets():
                if self.stop:
                    break
                host, _, port = addr.rpartition(":")
                if not host or not port.isdigit():
                    continue
                try:
                    s = socket.create_connection((host, int(port)), timeout=1.5)
                except OSError:
                    continue
                threading.Thread(target=self._session, args=(s, (host, int(port))), daemon=True).start()
            time.sleep(float(self.cfg["sync_interval"]))

    def _hello(self, c):
        h = crypto.signed(self.key, {"t": "hello", "node": self.node_id, "name": self.cfg["node_name"],
                                     "platform": platform_name(), "ts": time.time(),
                                     "nonce": secrets.token_hex(8)})
        c.send(h)
        got = c.read(timeout=4)
        if not isinstance(got, dict) or got.get("t") != "hello":
            return None
        if not crypto.verify_obj(self.key, got):
            return None
        if abs(time.time() - float(got.get("ts", 0))) > 180:
            return None
        return got

    def _learn(self, h, addr):
        pid = h["node"]
        ip, port = addr
        new = pid not in self.peers or self.peers[pid].get("addr") != "%s:%d" % (ip, port)
        self.peers[pid] = {"addr": "%s:%d" % (ip, port), "name": h.get("name", ""),
                           "platform": h.get("platform", "")}
        self.store.upsert_node(pid, name=h.get("name", ""), addr="%s:%d" % (ip, port),
                               platform=h.get("platform", ""), last_seen=time.time())
        if new:
            self.notify_nodes()

    def _session(self, sock, addr):
        try:
            c = Conn(sock)
            h = self._hello(c)
            if not h or h.get("node") == self.node_id:
                return
            self._learn(h, addr)
            self._pump(c, h["node"])
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _pump(self, c, peer):
        sent_batch = False
        deadline = time.time() + 6
        while time.time() < deadline and not self.stop:
            f = c.read(timeout=1.5)
            if f is False:
                break
            if f is None:
                if not sent_batch:
                    sent_batch = True
                    self._push(c, peer)
                    deadline = min(deadline, time.time() + 2.0)
                continue
            if isinstance(f, dict):
                self._handle(f, peer)
                deadline = max(deadline, time.time() + 1.5)

    def _push(self, c, peer):
        try:
            c.send({"t": "gossip", "nodes": [
                {"id": pid, "addr": p["addr"], "name": p["name"], "platform": p["platform"]}
                for pid, p in self.peers.items() if pid != peer and p.get("addr")]})
            c.send({"t": "hb", "node": self.node_id, "name": self.cfg["node_name"],
                    "platform": platform_name(), "ts": time.time()})
            if self.snap.get("ts", 0) > self.peer_sent_snap.get(peer, 0):
                c.send({"t": "snap", "node": self.node_id, "ts": time.time(), "snap": self.snap})
                self.peer_sent_snap[peer] = self.snap.get("ts", 0)
            evs = self.store.pending_for(peer, limit=300)
            if evs:
                c.send({"t": "events", "items": evs})
                self.store.mark_sent(peer, [e["id"] for e in evs])
        except OSError:
            pass

    def _handle(self, f, peer):
        t = f.get("t")
        if t == "events":
            for ev in f.get("items", []):
                if not isinstance(ev, dict) or not crypto.verify_obj(self.key, ev):
                    continue
                if abs(time.time() - float(ev.get("ts", 0))) > 86400 * 30:
                    continue
                if self.store.add_event(ev):
                    self.hook({"type": "event", "event": ev})
        elif t == "gossip":
            for n in f.get("nodes", []):
                nid = n.get("id")
                addr = n.get("addr", "")
                if nid and nid != self.node_id and nid not in self.peers and ":" in addr:
                    port = addr.rpartition(":")[2]
                    if port.isdigit():
                        self.peers[nid] = {"addr": addr, "name": n.get("name", ""),
                                           "platform": n.get("platform", "")}
                        self.store.upsert_node(nid, name=n.get("name", ""), addr=addr,
                                               platform=n.get("platform", ""), last_seen=0)
                        self.notify_nodes()
        elif t == "hb":
            pid = f.get("node")
            if pid and pid != self.node_id:
                p = self.peers.get(pid, {})
                self.store.upsert_node(pid, name=f.get("name", "") or p.get("name", ""),
                                       addr=p.get("addr", ""), platform=f.get("platform", ""),
                                       last_seen=time.time())
                self.notify_nodes()
        elif t == "snap":
            pid = f.get("node")
            if pid and pid != self.node_id:
                p = self.peers.get(pid, {})
                self.store.upsert_node(pid, name=p.get("name", ""), addr=p.get("addr", ""),
                                       platform=p.get("platform", ""), last_seen=time.time(),
                                       snap=f.get("snap"))
                self.notify_nodes()

    def _udp_beacon(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        while not self.stop:
            try:
                b = crypto.signed(self.key, {"t": "beacon", "node": self.node_id,
                                             "name": self.cfg["node_name"],
                                             "port": int(self.cfg["gossip_port"]),
                                             "platform": platform_name(), "ts": time.time()})
                s.sendto(json.dumps(b).encode(), ("255.255.255.255", int(self.cfg["discovery_port"])))
            except OSError:
                pass
            time.sleep(4)

    def _udp_listener(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((self.cfg["listen_host"], int(self.cfg["discovery_port"])))
        except OSError:
            return
        while not self.stop:
            try:
                data, src = s.recvfrom(2048)
                b = json.loads(data)
            except Exception:
                continue
            if not isinstance(b, dict) or b.get("t") != "beacon":
                continue
            if not crypto.verify_obj(self.key, b):
                continue
            pid = b.get("node")
            if not pid or pid == self.node_id or pid in self.peers:
                continue
            addr = "%s:%s" % (src[0], int(b.get("port", self.cfg["gossip_port"])))
            self.peers[pid] = {"addr": addr, "name": b.get("name", ""),
                               "platform": b.get("platform", "")}
            self.store.upsert_node(pid, name=b.get("name", ""), addr=addr,
                                   platform=b.get("platform", ""), last_seen=0)