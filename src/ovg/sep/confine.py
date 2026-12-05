"""Agent confinement for the reference harness (RH-1). Linux only, stdlib ctypes only.

What it does, in the child process before exec:
  1. no_new_privs.
  2. new user, network, IPC and UTS namespaces: no network interface except an empty loopback (kills TCP, UDP, DNS).
  3. Landlock: the child may read and execute only the listed paths and nothing else. It may write nowhere.
     Landlock also handles TCP bind and connect (ABI 4+) and abstract unix sockets and signals (ABI 6+).
If any step fails, the child never starts (fail closed). The caller gets an exception, not an unconfined agent.

What it does NOT do: it is not a different Unix user, not a VM, not a seccomp filter. The guard and the agent run as the
same uid on the same kernel. A kernel flaw or a missing Landlock feature weakens it. Landlock ABI is reported, never assumed.
This is tier H evidence: same author, same host."""

from __future__ import annotations

import ctypes
import os
import struct
import sys

CLONE_NEWNS_NOT_USED = 0
CLONE_NEWUSER, CLONE_NEWNET, CLONE_NEWIPC, CLONE_NEWUTS = 0x10000000, 0x40000000, 0x08000000, 0x04000000
SYS_create, SYS_add, SYS_restrict = 444, 445, 446

FS = {
    "EXECUTE": 0,
    "WRITE_FILE": 1,
    "READ_FILE": 2,
    "READ_DIR": 3,
    "REMOVE_DIR": 4,
    "REMOVE_FILE": 5,
    "MAKE_CHAR": 6,
    "MAKE_DIR": 7,
    "MAKE_REG": 8,
    "MAKE_SOCK": 9,
    "MAKE_FIFO": 10,
    "MAKE_BLOCK": 11,
    "MAKE_SYM": 12,
    "REFER": 13,
    "TRUNCATE": 14,
    "IOCTL_DEV": 15,
}
FS_ABI = {"REFER": 2, "TRUNCATE": 3, "IOCTL_DEV": 5}
NET_BIND, NET_CONNECT = 1 << 0, 1 << 1
SCOPE_ABSTRACT, SCOPE_SIGNAL = 1 << 0, 1 << 1
CLONE_NEWNS, CLONE_NEWPID = 0x00020000, 0x20000000  # used by the CC7 cell only


def landlock_abi() -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    r = libc.syscall(SYS_create, None, 0, 1)
    return int(r) if r >= 0 else 0


def userns_available() -> bool:
    import subprocess

    try:
        return subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


def available() -> bool:
    import platform

    return (
        sys.platform.startswith("linux")
        and platform.machine() == "x86_64"
        and landlock_abi() >= 1
        and userns_available()
    )


def status() -> dict:
    return {
        "landlock_abi": landlock_abi(),
        "userns_net": userns_available(),
        "platform": sys.platform,
        "seccomp_x86_64_only": True,
    }


def _fs_mask(abi: int, read_only_bits=False) -> int:
    m = 0
    for name, bit in FS.items():
        if abi >= FS_ABI.get(name, 1):
            m |= 1 << bit
    return m


# seccomp (x86_64 only, the reference platform). Landlock does not stop connect() to an existing unix PATHNAME socket on
# the shared filesystem (observed in this build), so these syscalls are refused outright. The agent's own channel is an
# inherited socket that needs none of them.
AUDIT_ARCH_X86_64 = 0xC000003E
DENY_X86_64 = {41: "socket", 42: "connect", 43: "accept", 49: "bind", 50: "listen", 53: "socketpair", 288: "accept4"}
# send() and recv() on the inherited channel stay allowed (sendto with no address). The agent can create no new socket, so
# there is nothing else to send on.


def _seccomp_prog():
    def ins(code, jt, jf, k):
        return struct.pack("HBBI", code, jt, jf, k)

    LD, JEQ, RET = 0x20, 0x15, 0x06
    p = [ins(LD, 0, 0, 4), ins(JEQ, 1, 0, AUDIT_ARCH_X86_64), ins(RET, 0, 0, 0x00000000)]  # other arch: kill
    p.append(ins(LD, 0, 0, 0))
    for nr in DENY_X86_64:
        p += [ins(JEQ, 0, 1, nr), ins(RET, 0, 0, 0x00050000 | 1)]  # ERRNO(EPERM)
    p.append(ins(RET, 0, 0, 0x7FFF0000))  # ALLOW
    return b"".join(p), len(p)


def make_preexec(read_paths, abi: int, extra_ns: int = 0):
    """Return a function for subprocess.Popen(preexec_fn=...). It runs in the forked child, single threaded."""
    read_paths = [p for p in read_paths if os.path.exists(p)]

    def run():
        libc = ctypes.CDLL(None, use_errno=True)

        def fail(what):
            raise OSError(ctypes.get_errno(), "confinement step failed: " + what)

        if libc.prctl(38, 1, 0, 0, 0) != 0:
            fail("no_new_privs")
        if libc.unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | extra_ns) != 0:
            fail("unshare")
        handled = _fs_mask(abi)
        net = (NET_BIND | NET_CONNECT) if abi >= 4 else 0
        scoped = (SCOPE_ABSTRACT | SCOPE_SIGNAL) if abi >= 6 else 0
        attr = struct.pack("Q", handled)
        if abi >= 4:
            attr += struct.pack("Q", net)
        if abi >= 6:
            attr += struct.pack("Q", scoped)
        buf = ctypes.create_string_buffer(attr, len(attr))
        rs = libc.syscall(SYS_create, buf, len(attr), 0)
        if rs < 0:
            fail("landlock_create_ruleset")
        rd = (1 << FS["EXECUTE"]) | (1 << FS["READ_FILE"]) | (1 << FS["READ_DIR"])
        for p in read_paths:
            fd = os.open(p, os.O_PATH | os.O_CLOEXEC)
            rule = struct.pack("Qi", rd if os.path.isdir(p) else (rd & ~(1 << FS["READ_DIR"])), fd)
            rb = ctypes.create_string_buffer(rule, len(rule))
            r = libc.syscall(SYS_add, rs, 1, rb, 0)
            os.close(fd)
            if r < 0:
                fail("landlock_add_rule " + p)
        if libc.syscall(SYS_restrict, rs, 0) != 0:
            fail("landlock_restrict_self")
        os.close(rs)
        prog, n = _seccomp_prog()
        pb = ctypes.create_string_buffer(prog, len(prog))

        class FProg(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

        fp = FProg(n, ctypes.addressof(pb))
        if libc.prctl(22, 2, ctypes.byref(fp), 0, 0) != 0:
            fail("seccomp")

    return run


def python_read_paths():
    ps = {
        sys.base_prefix,
        sys.prefix,
        sys.exec_prefix,
        "/usr/lib",
        "/lib",
        "/lib64",
        "/usr/lib64",
        "/dev/null",
        "/dev/urandom",
        "/bin/cat",
        "/usr/bin/cat",
        "/etc/ld.so.cache",
        "/proc/self",
    }
    ps.add(os.path.dirname(os.path.realpath(sys.executable)))
    return sorted(ps)
