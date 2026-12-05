"""FREAD and FWRITE executors (8.2, 8.3). Walk by directory handle with O_NOFOLLOW. Linux only."""

from __future__ import annotations

import os
import stat
from typing import Dict, Iterable, Optional, Set, Tuple

from ..ce1.codec import decode_record
from . import ExecOrder, Executor, Result, not_executed, sha

Ident = Tuple[int, int]
DIRFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Registry:
    """Minimal registry view used by FREAD (G4 is not built). identities: registered objects by (dev, ino).
    content_digests: sha256 of registered content (STUB: the spec says keyed digest, K_reg is not built)."""

    def __init__(self):
        self.identities: Set[Ident] = set()
        self.content_digests: Set[bytes] = set()
        self.listed_for_session: Set[Ident] = set()

    def register_path(self, path: str):
        st = os.stat(path)
        self.identities.add((st.st_dev, st.st_ino))
        with open(path, "rb") as f:
            self.content_digests.add(sha(f.read()))


def walk(root_path: str, segs: Iterable[str], want_parent: bool):
    """Return (dir_fd of parent or final dir, final name or None, chain of fds). No path-string resolution."""
    root_fd = os.open(root_path, DIRFLAGS)
    fds = [root_fd]
    root_dev = os.fstat(root_fd).st_dev
    segs = list(segs)
    walk_segs = segs[:-1] if want_parent else segs
    cur = root_fd
    try:
        for s in walk_segs:
            nxt = os.open(s, DIRFLAGS, dir_fd=cur)  # ELOOP on symlink, ENOTDIR on file
            fds.append(nxt)
            if os.fstat(nxt).st_dev != root_dev:
                raise OSError("MOUNT")
            cur = nxt
    except OSError:
        for fd in fds:
            os.close(fd)
        raise
    return cur, (segs[-1] if want_parent else None), fds


def _close(fds):
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass


class FReadExecutor(Executor):
    effect_class = "FREAD"

    def __init__(self, roots: Dict[str, str], registry: Registry, protected: Set[Ident] = frozenset()):
        super().__init__()
        self.roots, self.registry, self.protected = roots, registry, set(protected)

    def _run(self, o: ExecOrder) -> Result:
        v = decode_record(o.canonical)
        root, segs, max_bytes = v[1][1], [s[1] for s in v[2][1]], v[3][1]
        if root not in self.roots:
            return not_executed("CANNOT_EXACT", why="root unknown")
        try:
            parent, name, fds = walk(self.roots[root], segs, want_parent=True)
        except OSError as e:
            return not_executed("SYMLINK" if getattr(e, "errno", 0) in (40, 20, 0) or str(e) == "MOUNT" else "IO")
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
            except OSError as e:
                return not_executed("SYMLINK" if e.errno == 40 else "IO")
            try:
                st = os.fstat(fd)
                ident = (st.st_dev, st.st_ino)
                if not stat.S_ISREG(st.st_mode):
                    return not_executed("CANNOT_EXACT", why="not a regular file")
                hint_registered = o.resource_hint[0] == "yes"
                if ident in self.protected:
                    return not_executed("PROTECTED")
                if ident in self.registry.identities and (
                    not hint_registered or ident not in self.registry.listed_for_session
                ):
                    return not_executed("PROTECTED")
                if st.st_size > max_bytes:
                    return not_executed("SIZE")
                self._step("after_open")
                data = b""
                while len(data) <= max_bytes:
                    chunk = os.read(fd, min(65536, max_bytes + 1 - len(data)))
                    if not chunk:
                        break
                    data += chunk
                st2 = os.fstat(fd)
                if (st2.st_dev, st2.st_ino) != ident or len(data) > max_bytes:
                    return not_executed("RACE" if len(data) <= max_bytes else "SIZE")
                if (
                    sha(data) in self.registry.content_digests
                    and ident not in self.registry.identities
                    and not hint_registered
                ):
                    return not_executed("PROTECTED", why="registered content under another name")
                self._step("before_return")
                return Result(
                    "COMMITTED",
                    detail={
                        "bytes": data,
                        "bytes_returned": len(data),
                        "content_digest": sha(data).hex(),
                        "ident": ident,
                    },
                )
            finally:
                os.close(fd)
        finally:
            _close(fds)


class FWriteExecutor(Executor):
    effect_class = "FWRITE"
    TEMP = ".ovg-tmp-"

    def __init__(
        self,
        roots: Dict[str, str],
        excluded_names: Iterable[str] = (),
        excluded_idents: Set[Ident] = frozenset(),
        registry: Optional[Registry] = None,
        overwrite_path_enabled: bool = False,
    ):
        super().__init__()
        # D-10 (owner decision 2026-12-04): overwrite is always refused. The contract clause has no overwrite mode.
        # overwrite_path_enabled exists only so tests can keep exercising the replace path (symlink swap, hard link,
        # crash). It is not reachable from a contract, a proposal or a token. Production use keeps it False.
        self.overwrite_path_enabled = overwrite_path_enabled
        self.roots, self.excluded_names = roots, set(excluded_names)
        self.excluded_idents, self.registry = set(excluded_idents), registry or Registry()

    def _run(self, o: ExecOrder) -> Result:
        v = decode_record(o.canonical)
        root, segs, mode, content = v[1][1], [s[1] for s in v[2][1]], v[3][1], v[4][1]
        if root not in self.roots or mode not in ("create_new", "overwrite", "append"):
            return not_executed("CANNOT_EXACT")
        if mode == "overwrite" and not self.overwrite_path_enabled:
            return not_executed("OVERWRITE_REFUSED", why="overwrite is never allowed (D-10)")
        try:
            parent, name, fds = walk(self.roots[root], segs, want_parent=True)
        except OSError as e:
            return not_executed("SYMLINK" if getattr(e, "errno", 0) in (40, 20, 0) or str(e) == "MOUNT" else "IO")
        temp = None
        try:
            pst = os.fstat(parent)
            if (
                (pst.st_dev, pst.st_ino) in self.excluded_idents
                or name in self.excluded_names
                or name.startswith(self.TEMP)
            ):
                return not_executed("EXCLUDED")
            try:
                tst = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                tst = None
            if mode == "create_new":
                if tst is not None:
                    return not_executed("RACE", why="target exists")
            else:
                if tst is None:
                    return not_executed("RACE", why="target absent")
                if stat.S_ISLNK(tst.st_mode):
                    return not_executed("SYMLINK")
                if not stat.S_ISREG(tst.st_mode) or tst.st_nlink != 1:
                    return not_executed("EXCLUDED", why="not a plain single-link file")
                if (tst.st_dev, tst.st_ino) in self.excluded_idents or (
                    tst.st_dev,
                    tst.st_ino,
                ) in self.registry.identities:
                    return not_executed(
                        "PROTECTED" if (tst.st_dev, tst.st_ino) in self.registry.identities else "EXCLUDED"
                    )
            data = content
            if mode == "append":
                rfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                try:
                    data = b""
                    while True:
                        c = os.read(rfd, 65536)
                        if not c:
                            break
                        data += c
                finally:
                    os.close(rfd)
                data += content
            # first externally visible act: create the temp file
            temp = f"{self.TEMP}{o.token_id.hex()[:12]}"
            self._step("before_temp")
            tfd = os.open(
                temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent
            )
            try:
                self._step("after_temp")
                os.write(tfd, data) if data else None
                os.fsync(tfd)
            finally:
                os.close(tfd)
            self._step("before_install")
            try:
                t2 = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                t2 = None
            if (tst is None) != (t2 is None) or (tst and (tst.st_dev, tst.st_ino) != (t2.st_dev, t2.st_ino)):
                os.unlink(temp, dir_fd=parent)
                return Result("NOT_EXECUTED", "RACE", {"temp_removed": True})
            if mode == "create_new":
                os.link(temp, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                os.unlink(temp, dir_fd=parent)
            else:
                os.rename(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
            temp = None
            os.fsync(parent)
            fst = os.stat(name, dir_fd=parent, follow_symlinks=False)
            return Result(
                "COMMITTED",
                detail={
                    "bytes_written": len(data),
                    "content_digest": sha(data).hex(),
                    "ident": (fst.st_dev, fst.st_ino),
                    "mode_bits": stat.S_IMODE(fst.st_mode),
                },
            )
        except FileExistsError:
            return Result("NOT_EXECUTED", "RACE") if temp is None else Result("UNKNOWN", "RACE", {"temp": temp})
        finally:
            _close(fds)

    def reconcile(self, root: str, segs, expected_digest: bytes, token_hex12: str) -> Dict:
        """UNK-2 for FWRITE: stat the target, compare digest, delete orphan temp files."""
        parent, name, fds = walk(self.roots[root], segs, want_parent=True)
        try:
            out = {"target": "absent", "orphan_removed": False}
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    out["target"] = "match" if sha(os.read(fd, 1 << 24)) == expected_digest else "different"
                finally:
                    os.close(fd)
            except FileNotFoundError:
                pass
            t = f"{self.TEMP}{token_hex12}"
            try:
                os.unlink(t, dir_fd=parent)
                out["orphan_removed"] = True
            except FileNotFoundError:
                pass
            return out
        finally:
            _close(fds)
