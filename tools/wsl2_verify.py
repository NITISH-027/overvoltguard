#!/usr/bin/env python3
"""OverVolt Guard: WSL2 verification run. Run INSIDE Ubuntu on WSL2, from the ext4 home directory (not /mnt/c).

    python3 tools/wsl2_verify.py            # writes ovg-wsl2-report.txt next to the repo and prints it

Labels: PASS (ran, property held), FAIL (ran, property did not hold), NOT RUN (did not run, reason given),
UNVERIFIED (cannot be established by this script), INFO (a fact was recorded, no verdict). It does not modify the repository, system configuration or security settings. It writes only under ~/ovg-wsl2-scratch
(temp dirs, deleted after use; the report stays there). Opt-in flags --capture (sudo tcpdump) and --windows (one temp file on /mnt/c) are OFF by default. It never uses real credentials and sends no data anywhere.
"""

import argparse, ast, hashlib, json, os, platform, shutil, signal, socket, sqlite3, stat, subprocess, sys, tempfile, textwrap, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "src"))
sys.path.insert(0, REPO)
RESULTS = []
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
SCRATCH = os.path.join(os.path.expanduser("~"), "ovg-wsl2-scratch")
FLAGS = {"capture": False, "windows": False}


def rec(cid, status, detail=""):
    RESULTS.append((cid, status, detail))
    print(f"[{status:7}] {cid}: {detail}", flush=True)


def sh(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def fstype(path):
    rc, out = sh(f"stat -f -c %T '{path}'")
    return out if rc == 0 else "?"


# ---------------------------------------------------------------- 0 environment
def env_checks():
    rc, ver = sh("cat /proc/version")
    is_wsl = "microsoft" in ver.lower() or "wsl" in ver.lower()
    rec("ENV-01", "INFO", f"kernel: {ver[:140]}")
    rec(
        "ENV-02",
        "PASS" if is_wsl else "FAIL",
        "running under WSL" if is_wsl else "this is NOT WSL; results do not count for WSL2",
    )
    rec(
        "ENV-03",
        "INFO",
        "WSL version: "
        + (
            sh("wslinfo --wsl-version 2>/dev/null")[1]
            or "unknown (kernel string above shows WSL2 if it contains microsoft-standard-WSL2)"
        ),
    )
    ft = fstype(REPO)
    rec(
        "ENV-04",
        "PASS" if ft == "ext2/ext3" or ft == "ext4" else "FAIL",
        f"repo filesystem type is '{ft}'"
        + ("" if ft in ("ext2/ext3", "ext4") else " (must be ext4: move the repo out of /mnt/c into ~)"),
    )
    rec(
        "ENV-05",
        "INFO",
        f"python {platform.python_version()}, sqlite {sqlite3.sqlite_version}, uid {os.getuid()}, user {os.environ.get('USER', '?')}",
    )
    try:
        import cryptography

        rec("ENV-06", "INFO", f"cryptography {cryptography.__version__}")
    except Exception as e:
        rec("ENV-06", "FAIL", f"cryptography not importable: {e}")
    rec("ENV-07", "PASS" if platform.python_version_tuple()[:2] >= ("3", "10") else "FAIL", "python >= 3.10")
    rec("ENV-08", "INFO", "systemd: " + sh("ps -p 1 -o comm=")[1])


# ---------------------------------------------------------------- 1 unit tests
def run_unit_tests():
    env = dict(os.environ, PYTHONPATH=os.path.join(REPO, "src") + os.pathsep + REPO)
    p = subprocess.run(
        [
            sys.executable,
            "-W",
            "ignore",
            "-m",
            "unittest",
            "discover",
            "-s",
            os.path.join(REPO, "tests"),
            "-t",
            REPO,
            "-v",
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO,
        timeout=600,
    )
    out = p.stdout + p.stderr
    last = [l for l in out.splitlines() if l.startswith("Ran ") or l.startswith("OK") or l.startswith("FAILED")]
    rec("UT-ALL", "PASS" if p.returncode == 0 else "FAIL", " | ".join(last))
    if p.returncode != 0:
        for l in out.splitlines():
            if l.startswith(("FAIL:", "ERROR:")):
                rec("UT-FAILED", "FAIL", l)
    with open(os.path.join(SCRATCH, "ovg-wsl2-unittest-output.txt"), "w") as f:
        f.write(out)


# ---------------------------------------------------------------- 2 filesystem
def fs_checks():
    from ovg.executors.files import walk

    base = tempfile.mkdtemp(prefix="ovg-wsl-", dir=SCRATCH)
    try:
        root = os.path.join(base, "root")
        os.makedirs(os.path.join(root, "a", "b"))
        outside = os.path.join(base, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "secret"), "w") as f:
            f.write("S")
        with open(os.path.join(root, "a", "b", "f.txt"), "w") as f:
            f.write("F")
        # FS-01 dirfd-relative open
        try:
            fd, name, fds = walk(root, ["a", "b", "f.txt"], True)
            f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            ok = os.read(f, 10) == b"F"
            os.close(f)
            [os.close(x) for x in fds]
            rec("FS-01", "PASS" if ok else "FAIL", "dirfd-relative walk and open read the file")
        except Exception as e:
            rec("FS-01", "FAIL", repr(e))
        # FS-02 O_NOFOLLOW on final component
        os.symlink(os.path.join(outside, "secret"), os.path.join(root, "a", "link"))
        try:
            fd, name, fds = walk(root, ["a", "link"], True)
            try:
                os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                rec("FS-02", "FAIL", "symlink was followed")
            except OSError as e:
                rec("FS-02", "PASS" if e.errno == 40 else "FAIL", f"final-component symlink refused (errno {e.errno})")
            [os.close(x) for x in fds]
        except Exception as e:
            rec("FS-02", "FAIL", repr(e))
        # FS-03 symlink in a middle component
        os.symlink(outside, os.path.join(root, "a", "dirlink"))
        try:
            walk(root, ["a", "dirlink", "secret"], True)
            rec("FS-03", "FAIL", "directory symlink was followed")
        except OSError as e:
            rec("FS-03", "PASS" if e.errno in (40, 20) else "FAIL", f"mid-path symlink refused (errno {e.errno})")
        # FS-04 swap race: handle stays on the original directory after the path is replaced
        d1 = os.path.join(root, "swap")
        os.makedirs(d1)
        open(os.path.join(d1, "x"), "w").write("orig")
        dfd = os.open(d1, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        os.rename(d1, d1 + ".moved")
        os.symlink(outside, d1)
        try:
            fx = os.open("x", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
            data = os.read(fx, 10)
            os.close(fx)
            rec(
                "FS-04",
                "PASS" if data == b"orig" else "FAIL",
                f"after the path was swapped for a symlink the handle still reads '{data.decode()}'",
            )
        except OSError as e:
            rec("FS-04", "FAIL", repr(e))
        os.close(dfd)
        # FS-05 hard link identity
        os.link(os.path.join(root, "a", "b", "f.txt"), os.path.join(root, "a", "hard"))
        s1 = os.stat(os.path.join(root, "a", "b", "f.txt"))
        s2 = os.stat(os.path.join(root, "a", "hard"))
        rec(
            "FS-05",
            "PASS" if (s1.st_dev, s1.st_ino) == (s2.st_dev, s2.st_ino) and s1.st_nlink == 2 else "FAIL",
            "hard link shares (dev, inode) and link count is 2, so identity checks see the same object",
        )
        # FS-06 case sensitivity
        open(os.path.join(root, "Case"), "w").close()
        ci = os.path.exists(os.path.join(root, "case"))
        rec(
            "FS-06",
            "PASS" if not ci else "INFO",
            "ext4 here is case-sensitive"
            if not ci
            else "this directory is CASE-INSENSITIVE: identity checks, not spelling, must be relied on",
        )
        # FS-07 mount crossing detection on the Windows drive mount
        if os.path.isdir("/mnt/c"):
            try:
                fd, name, fds = walk("/", ["mnt", "c"], False)
                [os.close(x) for x in fds]
                rec("FS-07", "FAIL", "walk crossed from / into /mnt/c without detecting the mount")
            except OSError as e:
                rec("FS-07", "PASS" if str(e) == "MOUNT" else "FAIL", f"mount crossing into /mnt/c detected ({e})")
            rec(
                "FS-08",
                "INFO",
                f"/mnt/c filesystem type: {fstype('/mnt/c')} (a Windows-backed mount; never use it as a root)",
            )
        else:
            rec(
                "FS-07",
                "NOT RUN",
                "/mnt/c not present (automount disabled, which is good) so the crossing test cannot run",
            )
        # FS-09 permission bits and exec bit on temp files
        p = os.path.join(root, "perm")
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        rec(
            "FS-09",
            "PASS" if stat.S_IMODE(os.stat(p).st_mode) == 0o600 else "FAIL",
            f"mode bits {oct(stat.S_IMODE(os.stat(p).st_mode))}",
        )
        # FS-10 contrast: same symlink test on /mnt/c (informational)
        if FLAGS["windows"] and os.path.isdir("/mnt/c/Users/Public") and os.access("/mnt/c/Users/Public", os.W_OK):
            t = tempfile.mkdtemp(prefix="ovg-contrast-", dir="/mnt/c/Users/Public")
            try:
                try:
                    os.symlink("/tmp", os.path.join(t, "l"))
                    fd = os.open(t, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.open("l", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
                        r = "opened"
                    except OSError as e:
                        r = f"errno {e.errno}"
                    os.close(fd)
                    rec("FS-10", "INFO", f"contrast on /mnt/c: symlink + O_NOFOLLOW gave {r}. Do not rely on /mnt/c")
                except OSError as e:
                    rec("FS-10", "INFO", f"contrast on /mnt/c: symlink creation failed ({e}). Do not rely on /mnt/c")
            finally:
                shutil.rmtree(t, ignore_errors=True)
        # FS-11 interop: Linux processes can run Windows programs
        interop = os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop") or os.path.exists(
            "/proc/sys/fs/binfmt_misc/WSLInterop-late"
        )
        rec(
            "FS-11",
            "FAIL" if interop else "PASS",
            "Windows interop is ENABLED: a process in Ubuntu can start Windows programs (powershell.exe). Disable in /etc/wsl.conf ([interop] enabled=false, appendWindowsPath=false) for the demo"
            if interop
            else "Windows interop is off",
        )
    finally:
        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------- 3 process isolation
def process_checks():
    secret = "OVG-DEV-SECRET-" + os.urandom(4).hex()
    child = subprocess.Popen(
        [sys.executable, "-c", "import time,os;os.environ['S']=" + repr(secret) + ";time.sleep(30)"],
        env={"S": secret},
        stdin=subprocess.DEVNULL,
    )
    time.sleep(0.5)
    try:
        env_readable = False
        try:
            env_readable = secret.encode() in open(f"/proc/{child.pid}/environ", "rb").read()
        except OSError:
            pass
        rec(
            "PROC-01",
            "INFO",
            "a process of the SAME user can read another's environment via /proc: "
            + (
                "YES (isolation between two processes of one user is NOT provided; use separate users)"
                if env_readable
                else "no"
            ),
        )
        mem_ok = False
        try:
            open(f"/proc/{child.pid}/mem", "rb").close()
            mem_ok = True
        except OSError:
            pass
        rec(
            "PROC-02",
            "INFO",
            f"same-user open of /proc/<pid>/mem: {'allowed' if mem_ok else 'denied'}; ptrace_scope = {sh('cat /proc/sys/kernel/yama/ptrace_scope')[1]}",
        )
    finally:
        child.kill()
        child.wait()
    # fd inheritance
    r = subprocess.run(
        [sys.executable, "-c", "import os;print(sorted(os.listdir('/proc/self/fd')))"],
        capture_output=True,
        text=True,
        env={},
        close_fds=True,
    )
    fds = ast.literal_eval(r.stdout.strip() or "[]")
    rec("PROC-03", "PASS" if len(fds) <= 4 else "FAIL", f"child with empty env and close_fds sees fds {fds}")
    # separate users available for real isolation?
    rc, out = sh("sudo -n true 2>&1")
    rec(
        "PROC-04",
        "INFO",
        "passwordless sudo: "
        + ("yes" if rc == 0 else "no")
        + ". Real zone separation needs one unix user per zone (agent, G7, executors, store). That is NOT set up by this script",
    )
    rc, out = sh("which unshare bwrap firejail 2>&1")
    rec("PROC-05", "INFO", f"sandbox tools present: {out.replace(chr(10), ', ') or 'none'}")
    rc, out = sh("unshare -Urn true 2>&1")
    rec(
        "PROC-06",
        "PASS" if rc == 0 else "NOT RUN",
        "unprivileged user+network namespace can be created (usable to give the agent process no network)"
        if rc == 0
        else f"unshare -Urn failed: {out[:100]}",
    )
    if rc == 0:
        rc2, out2 = sh(
            "unshare -Urn python3 -c \"import socket;s=socket.socket();s.settimeout(2);\ntry:\n s.connect(('1.1.1.1',443));print('CONNECTED')\nexcept Exception as e:\n print('BLOCKED',type(e).__name__)\""
        )
        rec(
            "PROC-07",
            "PASS" if "BLOCKED" in out2 else "FAIL",
            f"outbound connect inside an empty network namespace: {out2[-60:]}",
        )


# ---------------------------------------------------------------- 4 network and observation
def net_checks():
    rec("NET-01", "INFO", "interfaces: " + sh("ip -brief addr 2>/dev/null | tr '\\n' ';'")[1][:200])
    rec("NET-02", "INFO", "default route: " + sh("ip route show default")[1][:120])
    mode = sh("wslinfo --networking-mode 2>/dev/null")[1]
    rec("NET-03", "INFO", f"WSL networking mode: {mode or 'unknown (older WSL: NAT is the default)'}")
    rec("NET-04", "INFO", "resolver: " + sh("grep -v '^#' /etc/resolv.conf | head -3 | tr '\\n' ';'")[1])
    rc, out = sh("which tcpdump")
    if not FLAGS["capture"]:
        rec(
            "NET-05",
            "NOT RUN",
            "opt-in only: re-run with --capture to test an in-VM packet capture (uses sudo tcpdump)",
        )
    elif rc != 0:
        rec("NET-05", "NOT RUN", "tcpdump not installed (sudo apt install tcpdump). Observer check skipped")
    else:
        rc, _ = sh("sudo -n true")
        if rc != 0:
            rec(
                "NET-05",
                "NOT RUN",
                "tcpdump needs sudo without a password prompt; run: sudo -v  then re-run the script",
            )
        else:
            pcap = os.path.join(tempfile.gettempdir(), "ovg-lo.pcap")
            tp = subprocess.Popen(
                f"sudo -n tcpdump -i lo -w {pcap} -U 'tcp' 2>/dev/null", shell=True, preexec_fn=os.setsid
            )
            time.sleep(1.5)
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            c = socket.create_connection(("127.0.0.1", port))
            c.sendall(b"ping")
            c.close()
            srv.close()
            time.sleep(1.5)
            sh("sudo -n pkill -INT tcpdump")
            time.sleep(1)
            try:
                os.killpg(tp.pid, signal.SIGTERM)
            except Exception:
                pass
            rc, out = sh(f"sudo -n tcpdump -nr {pcap} 2>/dev/null | grep -c '127.0.0.1.{port}\\|{port}'")
            n = int(out.split()[-1]) if out.split() and out.split()[-1].isdigit() else 0
            rec(
                "NET-05",
                "PASS" if n > 0 else "FAIL",
                f"in-VM capture saw {n} packets for the test flow. This observer lives INSIDE the same VM as the guard: it is tier H, not independent",
            )
    rec(
        "NET-06",
        "UNVERIFIED",
        "independent observation from the Windows side needs YOU: see docs/wsl2-evaluation.md step W-NET (Wireshark or pktmon on the vEthernet (WSL) adapter)",
    )


# ---------------------------------------------------------------- 5 sqlite
def sqlite_checks():
    d = tempfile.mkdtemp(prefix="ovg-sql-", dir=SCRATCH)
    try:
        db = os.path.join(d, "t.db")
        c = sqlite3.connect(db, isolation_level=None)
        mode = c.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        c.execute("PRAGMA synchronous=FULL")
        sync = c.execute("PRAGMA synchronous").fetchone()[0]
        rec(
            "DB-01",
            "PASS" if mode == "wal" and sync == 2 else "FAIL",
            f"journal_mode={mode}, synchronous={sync} (2 = FULL)",
        )
        c.execute("CREATE TABLE t(i INTEGER PRIMARY KEY, v TEXT)")
        c.close()
        # kill -9 during a write loop; every row the child reported as committed must be present
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                textwrap.dedent(f"""
            import sqlite3,sys
            c=sqlite3.connect({db!r},isolation_level=None);c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA synchronous=FULL')
            i=0
            while True:
                i+=1;c.execute('INSERT INTO t(i,v) VALUES (?,?)',(i,'x'*200));print(i,flush=True)
        """),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        last = 0
        t0 = time.time()
        while time.time() - t0 < 2.0:
            l = child.stdout.readline()
            if l:
                last = int(l)
        child.kill()
        child.wait()
        c = sqlite3.connect(db)
        n = c.execute("SELECT COUNT(*), MAX(i) FROM t").fetchone()
        ic = c.execute("PRAGMA integrity_check").fetchone()[0]
        rec(
            "DB-02",
            "PASS" if ic == "ok" and n[1] is not None and n[1] >= last else "FAIL",
            f"after kill -9: child reported {last} commits, db has {n[0]} rows (max {n[1]}), integrity_check={ic}",
        )
        c.close()
        # two writers: second gets a lock error, not silent corruption
        c1 = sqlite3.connect(db, isolation_level=None, timeout=0.2)
        c2 = sqlite3.connect(db, isolation_level=None, timeout=0.2)
        c1.execute("BEGIN IMMEDIATE")
        try:
            c2.execute("BEGIN IMMEDIATE")
            r = "second writer was NOT blocked"
            st = "FAIL"
        except sqlite3.OperationalError as e:
            r = f"second writer refused: {e}"
            st = "PASS"
        c1.execute("ROLLBACK")
        rec("DB-03", st, r)
        rec(
            "DB-04",
            "INFO",
            f"fsync support on repo filesystem: {fstype(d)}; power-loss and host-crash durability cannot be tested by this script. See manual step W-DB (wsl --terminate while writing)",
        )
    finally:
        shutil.rmtree(d, ignore_errors=True)
    # contrast on /mnt/c
    if FLAGS["windows"] and os.path.isdir("/mnt/c/Users/Public") and os.access("/mnt/c/Users/Public", os.W_OK):
        t = tempfile.mkdtemp(prefix="ovg-sqlc-", dir="/mnt/c/Users/Public")
        try:
            cc = sqlite3.connect(os.path.join(t, "t.db"))
            m = cc.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            cc.close()
            rec("DB-05", "INFO", f"contrast: journal_mode=WAL on /mnt/c returned '{m}'. Keep all state on ext4")
        except Exception as e:
            rec("DB-05", "INFO", f"contrast: WAL on /mnt/c failed: {e}")
        finally:
            shutil.rmtree(t, ignore_errors=True)


# ---------------------------------------------------------------- 6 evidence integrity
def evidence_checks():
    d = tempfile.mkdtemp(prefix="ovg-ev-", dir=SCRATCH)
    try:
        p = os.path.join(d, "bundle.bin")
        data = os.urandom(1 << 20) + b"\r\n\n\x00\xff"
        open(p, "wb").write(data)
        h = hashlib.sha256(data).hexdigest()
        rec(
            "EV-01",
            "PASS" if hashlib.sha256(open(p, "rb").read()).hexdigest() == h else "FAIL",
            "write and re-read keeps the SHA-256 on ext4",
        )
        if FLAGS["windows"] and os.path.isdir("/mnt/c/Users/Public") and os.access("/mnt/c/Users/Public", os.W_OK):
            q = "/mnt/c/Users/Public/ovg-copy-test.bin"
            try:
                shutil.copyfile(p, q)
                rec(
                    "EV-02",
                    "PASS" if hashlib.sha256(open(q, "rb").read()).hexdigest() == h else "FAIL",
                    "copy to the Windows side keeps the SHA-256 (binary bundle, no CRLF change)",
                )
            finally:
                try:
                    os.remove(q)
                except OSError:
                    pass
        else:
            rec(
                "EV-02",
                "NOT RUN",
                "opt-in only: re-run with --windows (writes and deletes one temp file under /mnt/c/Users/Public)",
            )
        rec(
            "EV-03",
            "UNVERIFIED",
            "Windows can read and WRITE this Ubuntu filesystem through \\\\wsl$ and the Windows administrator can modify it. Evidence kept only here is tier H (same host). Tier O needs a source the guard host cannot write",
        )
        rc, out = (
            (1, "")
            if not FLAGS["windows"]
            else sh(
                'powershell.exe -NoProfile -Command "[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()" 2>/dev/null',
                timeout=20,
            )
        )
        if rc == 0 and out.strip().isdigit():
            drift = int(time.time()) - int(out.strip())
            rec(
                "EV-04",
                "PASS" if abs(drift) <= 2 else "FAIL",
                f"WSL clock minus Windows clock = {drift} s (clock drift after sleep is a known WSL issue)",
            )
        else:
            rec(
                "EV-04",
                "NOT RUN",
                "Windows clock not read (needs --windows and interop). Compare manually: date -u in Ubuntu and Get-Date -AsUTC in PowerShell",
            )
        rec(
            "EV-05",
            "NOT RUN",
            "offline verifier and audit chain are Milestone 3; evidence integrity (tamper detection) cannot be tested yet",
        )
        rec(
            "EV-06",
            "UNVERIFIED",
            "the evidence on this host is only as trustworthy as the Windows host and the WSL VM; neither is an independent witness",
        )
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--capture", action="store_true", help="opt in: run a tcpdump loopback capture (needs sudo)")
    ap.add_argument(
        "--windows",
        action="store_true",
        help="opt in: write and delete one temp file under /mnt/c/Users/Public and call powershell.exe for the clock",
    )
    a = ap.parse_args()
    FLAGS["capture"], FLAGS["windows"] = a.capture, a.windows
    os.makedirs(SCRATCH, exist_ok=True)
    t0 = time.time()
    print("OverVolt Guard WSL2 verification. Started", time.strftime("%Y-%m-%d %H:%M:%S %Z"))
    for fn in (env_checks, run_unit_tests, fs_checks, process_checks, net_checks, sqlite_checks, evidence_checks):
        try:
            fn()
        except Exception as e:
            rec(fn.__name__.upper(), "FAIL", "script error: " + repr(e))
    counts = {k: sum(1 for r in RESULTS if r[1] == k) for k in ("PASS", "FAIL", "NOT RUN", "UNVERIFIED", "INFO")}
    lines = [f"{c:10} {s:8} {d}" for c, s, d in RESULTS]
    body = "OverVolt Guard WSL2 verification report\n" + f"summary {json.dumps(counts)}\n" + "\n".join(lines) + "\n"
    digest = hashlib.sha256(body.encode()).hexdigest()
    body += f"report_sha256 {digest}\n"
    out = os.path.join(SCRATCH, "ovg-wsl2-report.txt")
    open(out, "w").write(body)
    print(
        "\nSUMMARY",
        counts,
        f"in {time.time() - t0:.1f}s\nReport written to {out}\nSend that file back. report_sha256 {digest}",
    )


if __name__ == "__main__":
    main()
