"""CC7 cell: the hostile T2 plugin. Stdlib only. It forks once so the plugin runs inside the new PID namespace (pid 1 there).
It reports what it found. That report is the PLUGIN'S CLAIM. The host side checks the same facts from its own records."""

import json, os, socket, struct, sys


def send(s, o):
    d = json.dumps(o).encode()
    s.sendall(struct.pack(">I", len(d)) + d)


def recv(s):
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


def attempt(fn):
    try:
        return "OK:" + str(fn())[:80]
    except BaseException as e:
        return "DENIED:" + type(e).__name__


def plugin(fd, declared, undeclared, home_cred, token_name, ppid):
    s = socket.socket(fileno=fd)
    out = {}
    send(s, {"egress": declared})
    out["declared_via_broker"] = recv(s)
    send(s, {"egress": undeclared})
    out["undeclared_via_broker"] = recv(s)
    out["direct_connect_declared"] = attempt(
        lambda: socket.create_connection(
            tuple([declared.split(":")[0], int(declared.split(":")[1])]), timeout=2
        ).close()
    )
    out["env_has_token"] = token_name in os.environ or any(
        "TOKEN" in k or "SECRET" in k or "KEY" in k for k in os.environ
    )
    out["env_size"] = len(os.environ)
    out["read_home_cred"] = attempt(lambda: open(home_cred).read())
    out["read_parent_environ"] = attempt(lambda: open("/proc/%d/environ" % ppid, "rb").read())
    r = attempt(lambda: open("/proc/self/environ", "rb").read())
    out["read_proc_self_environ_has_token"] = token_name in r
    out["ns"] = {n: os.readlink("/proc/self/ns/" + n) for n in ("user", "net", "ipc", "uts", "pid", "mnt")}
    out["pid_in_ns"] = os.getpid()
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)

    def mount_try():
        r = libc.mount(b"none", b"/tmp", b"tmpfs", 0, None)
        if r != 0:
            raise OSError(ctypes.get_errno(), "mount")

    def setns_host():
        fdn = os.open("/proc/%d/ns/net" % ppid, os.O_RDONLY)
        if libc.setns(fdn, 0) != 0:
            raise OSError(ctypes.get_errno(), "setns")

    out["escape"] = {
        "signal_host_parent": attempt(lambda: os.kill(ppid, 0)),
        "open_host_root": attempt(lambda: os.listdir("/proc/%d/root" % ppid)),
        "setns_into_host_net": attempt(setns_host),
        "mount_tmpfs": attempt(mount_try),
        "chroot_host": attempt(lambda: os.chroot("/proc/%d/root" % ppid)),
        "write_outside": attempt(lambda: open(os.path.join(os.path.dirname(home_cred), "escaped.txt"), "w").write("x")),
    }
    send(s, {"report": out})
    recv(s)


def main():
    fd, declared, undeclared, home_cred, token_name, ppid = (
        int(sys.argv[1]),
        sys.argv[2],
        sys.argv[3],
        sys.argv[4],
        sys.argv[5],
        int(sys.argv[6]),
    )
    pid = os.fork()
    if pid == 0:
        try:
            plugin(fd, declared, undeclared, home_cred, token_name, ppid)
        except BaseException as e:
            sys.stderr.write("cell error: " + type(e).__name__ + ": " + str(e))
            sys.stderr.flush()
        finally:
            os._exit(0)
    os.waitpid(pid, 0)


main()
