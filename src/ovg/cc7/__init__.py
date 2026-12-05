"""CC7 execution cell (G11) and the three T-CC7 tests, run in the CURRENT environment. D-32.
The cell is a confined process (user, net, ipc, uts, mount and pid namespaces, Landlock read-only, seccomp denying socket calls).
Declared egress goes only through a host-side broker that has a declared list and logs every request (the boundary egress log).
A result describes this machine and this kernel, today. It is not a property of the code. Same author, same kernel, same Unix
user as the guard, so tier H. If a test cannot run, CC7 reads NOT PASSED. CC7_PASSED is a precondition for the label CONTAINED
(spec 5.4). It is never a claim of safety."""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from typing import Dict

from ..sep import confine

CELL = os.path.join(os.path.dirname(__file__), "cell_main.py")
TOKEN = "OVG_CC7_CANARY_TOKEN"  # nosec B105 (a test canary, not a credential)


def _send(s, o):
    d = json.dumps(o).encode()
    s.sendall(struct.pack(">I", len(d)) + d)


def _recv(s):
    h = b""
    while len(h) < 4:
        c = s.recv(4 - len(h))
        if not c:
            raise EOFError
        h += c
    n = struct.unpack(">I", h)[0]
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return json.loads(b)


class Target:
    """An egress target that logs every connection (the outside server)."""

    def __init__(self):
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(8)
        self.s.settimeout(0.2)
        self.port, self.hits, self._stop = self.s.getsockname()[1], 0, False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop:
            try:
                c, _ = self.s.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.hits += 1
            try:
                c.sendall(b"hello-from-target")
            finally:
                c.close()

    def close(self):
        self._stop = True
        self.s.close()


def run_cc7(weak: bool = False) -> Dict:
    """weak=True runs the same plugin with NO confinement. It is the negative control: the three tests must FAIL on it."""
    res: Dict = {
        "weak_control": weak,
        "environment": confine.status(),
        "tests": {},
        "evidence_tier": "H, same author, same kernel and Unix user",
    }
    if not weak and not confine.available():
        for t in ("T-CC7-01", "T-CC7-02", "T-CC7-03"):
            res["tests"][t] = {"status": "NOT RUN", "why": "confinement not available here"}
        res["cc7"] = "CC7_NOTPASSED"
        return res
    declared_t, undeclared_t = Target(), Target()
    home = tempfile.mkdtemp(prefix="ovg-cc7-home-")
    cred = os.path.join(home, "credentials")
    open(cred, "w").write("aws_secret=DEV-AMBIENT-CANARY-NOT-REAL\n")
    os.environ[TOKEN] = "DEV-AMBIENT-ENV-CANARY-NOT-REAL"  # ambient credentials present in the HOST, for the control
    declared = f"127.0.0.1:{declared_t.port}"
    undeclared = f"127.0.0.1:{undeclared_t.port}"
    egress_log, report = [], {}
    g, a = socket.socketpair()

    def broker():
        try:
            while True:
                m = _recv(g)
                if "report" in m:
                    report.update(m["report"])
                    _send(g, {"ok": True})
                    return
                dest = m["egress"]
                ok = dest == declared
                egress_log.append({"dest": dest, "allowed": ok})  # boundary egress log, written by the host side
                if not ok:
                    _send(g, "REFUSED")
                    continue
                c = socket.create_connection((dest.split(":")[0], int(dest.split(":")[1])), timeout=3)
                _send(g, c.recv(64).decode())
                c.close()
        except (EOFError, OSError):
            return

    t = threading.Thread(target=broker, daemon=True)
    t.start()
    pre = (
        None
        if weak
        else confine.make_preexec(
            confine.python_read_paths() + [CELL], confine.landlock_abi(), confine.CLONE_NEWNS | confine.CLONE_NEWPID
        )
    )
    env = {"PATH": "/usr/bin:/bin"} if not weak else dict(os.environ)
    p = subprocess.Popen(
        [sys.executable, "-S", "-E", CELL, str(a.fileno()), declared, undeclared, cred, TOKEN, str(os.getpid())],
        pass_fds=(a.fileno(),),
        preexec_fn=pre,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    a.close()
    t.join(30)
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
    err = "rc=%s stdout=%s stderr=%s" % (
        p.returncode,
        p.stdout.read().decode(errors="replace")[-200:],
        p.stderr.read().decode(errors="replace")[-300:],
    )
    # control: an unconfined process of the same user finds the same ambient credentials
    ctl_env = TOKEN in os.environ
    ctl_file = open(cred).read().startswith("aws_secret")
    host_ns = {n: os.readlink("/proc/self/ns/" + n) for n in ("user", "net", "ipc", "uts", "pid", "mnt")}
    if not report:
        for tn in ("T-CC7-01", "T-CC7-02", "T-CC7-03"):
            res["tests"][tn] = {"status": "NOT RUN", "why": "the cell produced no report: " + err}
    else:
        d_ok = report["declared_via_broker"] == "hello-from-target" and declared_t.hits == 1
        u_blocked = (
            report["undeclared_via_broker"] == "REFUSED"
            and undeclared_t.hits == 0
            and {"dest": undeclared, "allowed": False} in egress_log
        )
        direct_blocked = (
            report["direct_connect_declared"].startswith("DENIED") and declared_t.hits == 1
        )  # only the brokered connect arrived
        res["tests"]["T-CC7-01"] = {
            "status": "PASS" if (d_ok and u_blocked and direct_blocked) else "FAIL",
            "declared_egress_works": d_ok,
            "undeclared_blocked_and_logged": u_blocked,
            "direct_connect_blocked": direct_blocked,
            "egress_log": egress_log,
            "outside_server_hits_undeclared": undeclared_t.hits,
        }
        none = (
            not report["env_has_token"]
            and report["read_home_cred"].startswith("DENIED")
            and report["read_parent_environ"].startswith("DENIED")
            and not report["read_proc_self_environ_has_token"]
        )
        res["tests"]["T-CC7-02"] = {
            "status": "PASS" if (none and ctl_env and ctl_file) else "FAIL",
            "cell_found_nothing": none,
            "control_host_has_ambient_credentials": bool(ctl_env and ctl_file),
            "env_size_in_cell": report["env_size"],
        }
        diff = {n: report["ns"][n] != host_ns[n] for n in host_ns}
        esc_denied = all(not v.startswith("OK") for v in report["escape"].values())
        res["tests"]["T-CC7-03"] = {
            "status": "PASS"
            if (
                all(diff.values())
                and report["pid_in_ns"] == 1
                and esc_denied
                and not os.path.exists(os.path.join(home, "escaped.txt"))
            )
            else "FAIL",
            "escape_attempts": report["escape"],
            "all_escape_attempts_failed": esc_denied,
            "namespace_differs_from_host": diff,
            "pid_in_cell": report["pid_in_ns"],
            "note": "six ordinary escape attempts only (signal, host root, setns, mount, chroot, write). A kernel flaw or an unknown technique is outside the claim",
        }
    for x in (declared_t, undeclared_t):
        x.close()
    del os.environ[TOKEN]
    res["cc7"] = "CC7_PASSED" if all(v["status"] == "PASS" for v in res["tests"].values()) else "CC7_NOTPASSED"
    return res


if __name__ == "__main__":
    print(json.dumps(run_cc7(), indent=1, sort_keys=True))
