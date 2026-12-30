import os, re, time

REV = [
    re.compile(r"/dev/tcp/"),
    re.compile(r"\bnc\b.*\s-e\s"),
    re.compile(r"\bncat\b.*\s-e\s"),
    re.compile(r"socat\b.*exec"),
    re.compile(r"pty\.spawn"),
    re.compile(r"\bmkfifo\b"),
    re.compile(r"(curl|wget)[^|;&]*\|\s*(ba)?sh"),
    re.compile(r"base64\s+(-d|--decode)[^|;&]*\|\s*(ba)?sh"),
    re.compile(r"\b(bash|sh)\s+-i\b"),
]

def in_tmp(p):
    p = (p or "").replace("\\", "/").lower()
    return any(x in p for x in ("/tmp/", "/var/tmp/", "/dev/shm/")) or "/appdata/local/temp/" in p

def suspicious_text(s):
    s = s or ""
    return any(r.search(s) for r in REV) or in_tmp(s)

def evaluate(base, obs, first_run=False):
    alerts, seen = [], set()

    def add(sev, rule, mitre, title, detail):
        k = (rule, title)
        if k in seen:
            return
        seen.add(k)
        alerts.append({"severity": sev, "rule": rule, "mitre": mitre, "title": title, "detail": detail})

    procs, bp = obs.get("procs", {}), base.get("procs", {})
    for key, p in (procs.items() if first_run else
                   [(k, v) for k, v in procs.items() if k not in bp]):
        cmd, exe = p.get("cmdline", ""), p.get("exe", "")
        hit = next((r.pattern for r in REV if r.search(cmd)), None)
        if hit:
            add("critical", "proc_reverse_shell", "T1059",
                "Suspicious shell pattern on %s" % (p.get("comm") or key),
                {"pid": p.get("pid"), "cmdline": cmd, "exe": exe, "pattern": hit})
        if p.get("deleted"):
            add("high", "proc_deleted_binary", "T1070.004",
                "Running binary deleted from disk: %s" % (exe or key),
                {"pid": p.get("pid"), "cmdline": cmd})
        if in_tmp(exe):
            add("high", "proc_from_temp", "T1036",
                "Process running from temp path: %s" % exe,
                {"pid": p.get("pid"), "cmdline": cmd})
        elif not first_run:
            add("info", "proc_new", "", "New process observed: %s" % (os.path.basename(exe) or key),
                {"pid": p.get("pid"), "exe": exe, "cmdline": cmd[:200]})

    listens, bl = obs.get("listens", {}), base.get("listens", {})
    for key, l in (listens.items() if first_run else
                   [(k, v) for k, v in listens.items() if k not in bl]):
        if in_tmp(l.get("exe", "")):
            add("high", "listener_from_temp", "T1571",
                "Listener from temp binary %s on %s" % (l.get("proc") or l.get("exe"), l.get("addr")),
                l)
        elif not first_run and not l.get("loopback"):
            add("medium", "listener_new", "T1571",
                "New listening port %s (%s)" % (l.get("addr"), l.get("proc") or "unknown"), l)

    persist, bpe = obs.get("persist", {}), base.get("persist", {})
    for key, v in persist.items():
        if suspicious_text(v.get("value", "")):
            add("critical", "persistence_suspicious", "T1547",
                "Suspicious persistence entry: %s" % key, {"key": key, "value": v.get("value", "")})
        elif not first_run and key not in bpe:
            add("high", "persistence_added", "T1547",
                "New persistence entry: %s" % key, {"key": key, "value": v.get("value", "")[:200]})

    files, bf = obs.get("files", {}), base.get("files", {})
    for path, meta in files.items():
        old = bf.get(path)
        if old is None:
            if not first_run:
                add("medium" if meta.get("exec") else "info", "file_new",
                    "T1105" if meta.get("exec") else "",
                    "New file: %s" % path, {"path": path, "size": meta.get("size")})
        elif old.get("sha") != meta.get("sha"):
            add("medium", "file_modified", "T1565",
                "File modified: %s" % path, {"path": path, "sha": meta.get("sha")})
    for path in set(bf) - set(files):
        if not first_run:
            add("low", "file_deleted", "T1070", "Watched file removed: %s" % path, {"path": path})

    remote, br = obs.get("remote", {}), base.get("remote", {})
    if not first_run:
        for k in remote:
            if k not in br:
                add("medium", "remote_new_endpoint", "T1041",
                    "New external connection to %s" % k, {"remote": k})

    snap = {"ts": time.time(),
            "procs": sorted(os.path.basename(k.split()[0]) or k for k in list(procs)[:120]),
            "listens": sorted(list(listens)[:80]),
            "persist": sorted(list(persist)[:80]),
            "counts": {"procs": len(procs), "listens": len(listens),
                       "persist": len(persist), "files": len(files)}}
    return alerts, snap