import hashlib, json, os, plistlib, re, shlex, shutil, socket, stat, subprocess

def run(cmd, timeout=10):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""

def proc_key(exe, cmdline):
    exe_n = (exe or "").replace("\\", "/")
    base = os.path.basename(exe_n).lower()
    try:
        argv = shlex.split(cmdline or "")
    except ValueError:
        argv = (cmdline or "").split()
    for p in ("python", "node", "ruby", "perl", "php", "bash", "sh", "zsh"):
        if base.startswith(p) and len(argv) > 1 and not argv[1].startswith("-"):
            return (exe_n or base) + " " + argv[1]
    return exe_n or base

def _linux_procs():
    out = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % pid, "rb") as f:
                st = f.read().decode("utf-8", "replace")
            rp, lp = st.rfind(")"), st.find("(")
            comm = st[lp + 1:rp]
            ppid = int(st[rp + 2:].split()[1])
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
            try:
                exe = os.readlink("/proc/%s/exe" % pid)
            except OSError:
                exe = ""
            deleted = exe.endswith(" (deleted)")
            exe = exe.replace(" (deleted)", "")
            out[proc_key(exe or comm, cmd)] = {"pid": int(pid), "ppid": ppid, "comm": comm,
                                               "exe": exe, "cmdline": cmd[:400],
                                               "deleted": deleted}
        except (OSError, IndexError, ValueError):
            continue
    return out

def _mac_procs():
    out = {}
    for line in run(["ps", "-axww", "-o", "pid=,ppid=,args="]).splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        pid, ppid, args = int(parts[0]), int(parts[1]), parts[2]
        try:
            argv0 = shlex.split(args)[0]
        except Exception:
            argv0 = args.split()[0]
        exe = argv0 if argv0.startswith("/") else ""
        comm = os.path.basename(exe or argv0)
        out[proc_key(exe or comm, args)] = {"pid": pid, "ppid": ppid, "comm": comm, "exe": exe,
                                            "cmdline": args[:400], "deleted": False}
    return out

def _win_procs():
    ps = ('powershell -NoProfile -Command "Get-CimInstance Win32_Process | '
          'Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine | ConvertTo-Json -Compress"')
    txt = run(["cmd", "/c", ps], timeout=25).strip()
    out = {}
    if txt:
        try:
            data = json.loads(txt)
            if isinstance(data, dict):
                data = [data]
            for p in data:
                exe = (p.get("ExecutablePath") or "").replace("\\", "/")
                cmd = p.get("CommandLine") or ""
                comm = os.path.basename(exe) or cmd.split()[0] if cmd or exe else ""
                out[proc_key(exe or comm, cmd)] = {"pid": p.get("ProcessId"), "ppid": p.get("ParentProcessId"),
                                                   "comm": comm, "exe": exe, "cmdline": cmd[:400],
                                                   "deleted": False}
            return out
        except ValueError:
            pass
    for line in run(["tasklist", "/fo", "csv", "/nh"]).splitlines():
        cells = [c.strip('"') for c in line.split('","')]
        if len(cells) >= 2 and cells[1].isdigit():
            out[cells[0].lower()] = {"pid": int(cells[1]), "ppid": 0, "comm": cells[0], "exe": "",
                                     "cmdline": cells[0], "deleted": False}
    return out

def collect_processes():
    try:
        if os.path.isdir("/proc") and os.path.exists("/proc/self/stat"):
            return _linux_procs()
        if os.uname().sysname == "Darwin":
            return _mac_procs()
        return _win_procs()
    except Exception:
        return {}

def _hex_ip(h):
    if len(h) == 8:
        b = bytes.fromhex(h)
        return socket.inet_ntoa(b[::-1])
    return h

def collect_listens(cfg, pidmap):
    out = {}
    by_pid = {p.get("pid"): p for p in pidmap.values()}
    if shutil.which("ss"):
        for line in run(["ss", "-ltnpH"]).splitlines():
            cols = line.split()
            if len(cols) < 4:
                continue
            ap = cols[3]
            m = re.search(r'pid=(\d+)', line)
            nm = re.search(r'\("([^"]+)"', line)
            pid = int(m.group(1)) if m else None
            exe = by_pid.get(pid, {}).get("exe", "") if pid else ""
            proc = nm.group(1) if nm else os.path.basename(exe)
            out["%s:%s %s" % (cols[3], cols[4], proc)] = {"addr": cols[3], "port": ap.rpartition(":")[2],
                                                          "proc": proc, "pid": pid, "exe": exe,
                                                          "loopback": cols[3].startswith("127.") or cols[3].startswith("[::1]")}
        if out:
            return out
    if os.path.isdir("/proc/net") and not shutil.which("ss"):
        for name in ("tcp", "tcp6"):
            try:
                with open("/proc/net/" + name) as f:
                    next(f)
                    for line in f:
                        c = line.split()
                        if len(c) > 3 and c[3] == "0A":
                            ip, _, port = c[1].partition(":")
                            addr = "%s:%d" % (_hex_ip(ip), int(port, 16))
                            out["%s unknown" % addr] = {"addr": addr, "port": str(int(port, 16)),
                                                        "proc": "", "pid": None, "exe": "",
                                                        "loopback": addr.startswith("127.")}
            except OSError:
                continue
        return out
    if shutil.which("lsof"):
        pid, proc, names = None, "", []
        for line in run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn"]).splitlines():
            if line.startswith("p"):
                pid, proc, names = int(line[1:]), "", []
            elif line.startswith("c"):
                proc = line[1:]
            elif line.startswith("n"):
                addr = line[1:]
                if addr.startswith("*:"):
                    addr = "0.0.0.0:" + addr.split(":")[1]
                out["%s %s %s" % (addr, proc, pid)] = {"addr": addr, "port": addr.rpartition(":")[2],
                                                       "proc": proc, "pid": pid,
                                                       "exe": by_pid.get(pid, {}).get("exe", ""),
                                                       "loopback": addr.startswith("127.")}
        return out
    for line in run(["netstat", "-ano"]).splitlines():
        c = line.split()
        if len(c) >= 5 and c[3].upper() == "LISTENING":
            addr, pid = c[1], int(c[4])
            proc = by_pid.get(pid, {}).get("comm", "")
            out["%s %d %s" % (addr, pid, proc)] = {"addr": addr, "port": addr.rpartition(":")[2],
                                                   "proc": proc, "pid": pid,
                                                   "exe": by_pid.get(pid, {}).get("exe", ""),
                                                   "loopback": addr.startswith("127.")}
    return out

def collect_remote(cfg, pidmap):
    out = {}
    priv = ("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "127.")
    rs = run(["ss", "-tnpH", "state", "established"]) if shutil.which("ss") else ""
    for line in rs.splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[3][0].isdigit():
            ip = cols[3].rpartition(":")[0].strip("[]")
            if not ip.startswith(priv):
                out[cols[3]] = {"remote": cols[3]}
    if not out and shutil.which("lsof"):
        for line in run(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fn"]).splitlines():
            if line.startswith("n") and "->" in line:
                r = line[1:].split("->")[1]
                if not r.startswith(priv):
                    out[r] = {"remote": r}
    if not out and sys_is_win():
        for line in run(["netstat", "-ano"]).splitlines():
            c = line.split()
            if len(c) >= 5 and c[3].upper() == "ESTABLISHED":
                ip = c[2].rpartition(":")[0]
                if not ip.startswith(priv):
                    out[c[2]] = {"remote": c[2]}
    return out

def sys_is_win():
    return os.name == "nt"

def _entries_from_dir(d):
    out = {}
    try:
        for name in os.listdir(d):
            fp = os.path.join(d, name)
            if os.path.isfile(fp):
                out["%s/%s" % (d, name)] = {"value": name}
    except OSError:
        pass
    return out

def collect_persistence(cfg):
    p = {}
    if os.name == "posix":
        for d in ("/etc/systemd/system", "/usr/lib/systemd/system",
                  os.path.expanduser("~/.config/systemd/user"),
                  os.path.expanduser("~/.config/autostart"),
                  "/etc/cron.d"):
            p.update(_entries_from_dir(d))
        for rc in ("~/.bashrc", "~/.profile", "~/.zshrc"):
            fp = os.path.expanduser(rc)
            try:
                with open(fp, errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and any(k in line for k in
                                ("curl", "wget", "/dev/tcp", "base64", "nc ", "python -c", "eval ")):
                            p["%s:%s" % (rc, hashlib.sha256(line.encode()).hexdigest()[:8])] = {"value": line[:300]}
            except OSError:
                pass
        for line in run(["crontab", "-l"]).splitlines():
            if line.strip() and not line.startswith("#"):
                p["crontab:%s" % hashlib.sha256(line.encode()).hexdigest()[:8]] = {"value": line.strip()[:300]}
        if os.path.isdir(os.path.expanduser("~/Library/LaunchAgents")):
            for d in (os.path.expanduser("~/Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"):
                for key, v in _entries_from_dir(d).items():
                    try:
                        with open(key, "rb") as f:
                            pl = plistlib.load(f)
                        v["value"] = json.dumps({"Label": pl.get("Label"),
                                                 "ProgramArguments": pl.get("ProgramArguments"),
                                                 "Program": pl.get("Program")})[:400]
                    except Exception:
                        pass
                    p[key] = v
    else:
        for hive in ("HKCU", "HKLM"):
            for sub in ("Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"):
                for line in run(["reg", "query", "%s\\%s" % (hive, sub)]).splitlines():
                    s = line.strip()
                    if "REG_" in s and s.count(" ") >= 2:
                        k, _, v = s.partition(" REG_")
                        p["%s\\%s\\%s" % (hive, sub, k)] = {"value": v.strip()[:300]}
        for d in (os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
                  os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\StartUp")):
            p.update(_entries_from_dir(d))
        for line in run(["schtasks", "/query", "/fo", "csv", "/nh"], timeout=20).splitlines():
            cells = [c.strip('"') for c in line.split('","')]
            if len(cells) >= 2:
                p["schtasks:%s" % cells[0]] = {"value": cells[1][:300]}
    return p

def collect_files(cfg, cache):
    out = {}
    limit, count = int(cfg.get("max_file_bytes", 1048576)), 0
    for root in cfg.get("watch_dirs") or []:
        root = os.path.expanduser(root)
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if not os.path.islink(os.path.join(dp, d))]
            for fn in fns:
                fp = os.path.join(dp, fn)
                if os.path.islink(fp) or count >= int(cfg.get("max_files", 5000)):
                    continue
                try:
                    st = os.stat(fp)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                        continue
                    old = cache.get(fp)
                    if old and old.get("mtime") == st.st_mtime and old.get("size") == st.st_size:
                        rec = old
                    else:
                        h = hashlib.sha256()
                        with open(fp, "rb") as f:
                            for chunk in iter(lambda: f.read(65536), b""):
                                h.update(chunk)
                        rec = {"sha": h.hexdigest(), "size": st.st_size, "mtime": st.st_mtime,
                               "exec": bool(st.st_mode & 0o111)}
                    out[fp] = rec
                    count += 1
                except OSError:
                    continue
    return out

def collect(cfg, cache=None):
    cache = cache or {}
    procs = collect_processes()
    pidmap = {p.get("pid"): p for p in procs.values()}
    return {
        "procs": procs,
        "listens": collect_listens(cfg, pidmap),
        "persist": collect_persistence(cfg),
        "files": collect_files(cfg, cache.get("files", {})),
        "remote": collect_remote(cfg, pidmap),
    }