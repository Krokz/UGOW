#!/usr/bin/env python3
"""
UGOW permission store -- SQLite-backed, thread-safe W-bit grant management.

Shared by the CLI, FUSE shim, and BPF manager. Has no dependency on fusepy.
"""

import os
import re
import shutil
import sqlite3
import subprocess
import logging
import threading
import time
import queue
from collections import OrderedDict

DEFAULT_DB_PATH = "/var/lib/ugow/wperm.db"

# Drive letters under UGOW management, for the kernel backends. Device numbers
# are reassigned on every WSL restart, so the set of enforced drives has to be
# recorded on disk and replayed at boot.
DRIVES_FILE = "/var/lib/ugow/drives"

_POWERSHELL_SEARCH = [
    "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
    "/mnt/c/Windows/SysWOW64/WindowsPowerShell/v1.0/powershell.exe",
]


class AclMirrorUnavailable(RuntimeError):
    """Raised when ACL mirroring is requested but cannot be performed.

    A library must not call sys.exit on its caller's behalf -- the FUSE daemon
    imports this module too, and would die at startup with no explanation.
    """


def _find_powershell():
    """Locate powershell.exe, which sudo may hide by stripping Windows paths."""
    found = shutil.which("powershell.exe")
    if found:
        return found
    for p in _POWERSHELL_SEARCH:
        if os.path.isfile(p):
            return p
    return "powershell.exe"

_WBIT_CACHE_TTL = 2.0
_WBIT_CACHE_MAX = 8192
_DB_WATCH_INTERVAL = 0.5
_ACL_CMD_TIMEOUT = 30
_ACL_FLUSH_TIMEOUT = 60.0

log = logging.getLogger("ugow")


def kernel_dev(st_dev):
    """Convert a stat() st_dev into the kernel's internal dev_t.

    These are two different encodings and they are easy to confuse. What the
    kernel keeps in super_block->s_dev -- the value BPF programs read -- is
    MKDEV(major, minor) == (major << 20) | minor. What stat() hands userspace is
    new_encode_dev(): (minor & 0xff) | (major << 8) | ((minor & ~0xff) << 12).

    They happen to agree for major 0 and minor < 256, which covers a freshly
    booted WSL2 /mnt/c and hides the mistake. They diverge as soon as anonymous
    superblocks push a minor past 255, at which point a key built from the raw
    st_dev matches nothing and enforcement silently stops applying.
    """
    return (os.major(st_dev) << 20) | os.minor(st_dev)


# A Windows drive can be mounted more than once, and every 9p mount gets a
# device number of its own. The kernel backends therefore identify a 9p mount
# of a drive as MKDEV(4095, letter), a number no real device uses, so that
# enforcement and grants cover all mounts of it. bpf/ugow.h and
# kmod/ugow_lsm.c derive the same number; keep them in step.
DRIVE_MAJOR = 4095

MOUNTINFO = "/proc/self/mountinfo"

_DRIVE_ANAME = re.compile(r"(?:^|,)aname=drvfs;path=([A-Za-z]):([^;,]*)")


def drive_dev(letter):
    """Device number the kernel backends enforce drive *letter* under."""
    return (DRIVE_MAJOR << 20) | ord(letter.lower())


def drive_of_dev(st_dev):
    """Return (letter, folder) if a stat() device is a 9p mount of a drive.

    *folder* is what part of the drive is mounted: "" for all of it, "/Users"
    for a mount of C:\\Users. Returns None for any other filesystem. That
    includes virtiofs, whose mounts do not say which drive they are.
    """
    want = f"{os.major(st_dev)}:{os.minor(st_dev)}"
    # Mount options hold whatever bytes the mount was given.
    with open(MOUNTINFO, errors="surrogateescape") as f:
        for line in f:
            mount, _, fs = line.rstrip("\n").partition(" - ")
            if mount.split(" ")[2] != want:
                continue
            fstype, _, options = fs.split(" ", 2)
            found = _DRIVE_ANAME.search(options) if fstype == "9p" else None
            if not found:
                return None
            letter, path = found.groups()
            if path and path[0] not in "\\/":
                return None
            parts = [p for p in path.replace("\\", "/").split("/") if p]
            return letter.lower(), "".join("/" + p for p in parts)
    return None


def backend_dev(st_dev):
    """Device number the kernel backends know a stat() device by."""
    drive = drive_of_dev(st_dev)
    return drive_dev(drive[0]) if drive else kernel_dev(st_dev)


def read_drives():
    """Return the recorded drive letters, or None if none were ever recorded."""
    try:
        with open(DRIVES_FILE) as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        return None


def write_drives(letters):
    os.makedirs(os.path.dirname(DRIVES_FILE), exist_ok=True)
    with open(DRIVES_FILE, "w") as f:
        for letter in sorted(set(letters)):
            f.write(letter + "\n")


def on_root_fs(path):
    """True if *path* lives on the Linux root filesystem.

    The kernel backends enforce per device. When a drive is not mounted, its
    mount point is an ordinary directory on the root filesystem, and enforcing
    on *that* device would lock every non-root user out of the whole distro.
    """
    return os.stat(path).st_dev == os.stat("/").st_dev


def is_mounted_drive(path):
    """True if *path* is a mount point of something other than the root fs."""
    return os.path.ismount(path) and not on_root_fs(path)


def normalize_path(path):
    """Canonical form used as a grant key.

    Grants are matched by walking a path's ancestors, and that walk never
    produces a trailing slash -- so an unnormalized 'a/b/' would be stored as a
    row that can never match anything.
    """
    if not path:
        return path
    normalized = os.path.normpath(path)
    return normalized


def path_to_win(path):
    """Convert a Linux /mnt/<drive>/... path to a Windows drive letter path.

    Only single-letter components are treated as drives: /mnt also holds real
    WSL mounts such as /mnt/wsl and /mnt/wslg that are not Windows drives.
    """
    parts = path.split(os.sep)
    if (
        len(parts) > 2
        and parts[1].lower() == "mnt"
        and len(parts[2]) == 1
        and parts[2].isalpha()
    ):
        drive = parts[2].upper()
        rest = parts[3:]
        return drive + ":\\" + "\\".join(rest)
    return path


def _check_windows_admin():
    """Check if the current Windows session has Administrator privileges."""
    ps = _find_powershell()
    try:
        r = subprocess.run(
            [ps, "-Command",
             "([Security.Principal.WindowsPrincipal]"
             "[Security.Principal.WindowsIdentity]::GetCurrent())"
             ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"],
            capture_output=True, text=True, timeout=10,
        )
        return r.returncode == 0 and r.stdout.strip() == "True"
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def _path_ancestors(path):
    """Yield path and all its ancestor directories up to the root."""
    current = path
    while True:
        yield current
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent


# ---------------------------------------------------------------------------
# Permission store (SQLite-backed, thread-safe, optional ACL mirroring)
# ---------------------------------------------------------------------------

class PermStore:
    def __init__(self, db_path=DEFAULT_DB_PATH, mirror_acl=False, watch_db=False):
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._db_path = db_path
        self._local = threading.local()
        self._mirror_acl = mirror_acl
        self._wbit_cache = OrderedDict()
        self._wbit_cache_lock = threading.Lock()
        self._conns_lock = threading.Lock()
        self._thread_conns = []
        self._stop = threading.Event()

        conn = self._conn()
        conn.execute(
            "CREATE TABLE IF NOT EXISTS wperms ("
            "  path TEXT NOT NULL,"
            "  uid  INTEGER NOT NULL,"
            "  PRIMARY KEY (path, uid)"
            ")"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_wperms_path ON wperms(path)"
        )
        # BPF mode widens DAC permissions so the LSM is the only gate. The
        # pre-existing mode is recorded here so revoking a grant can put it
        # back instead of leaving the path world-writable forever.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS dac_modes ("
            "  path TEXT PRIMARY KEY,"
            "  mode INTEGER NOT NULL"
            ")"
        )
        # The map key each BPF grant was given. The path stops leading to that
        # inode once the directory is renamed or deleted, so revoking has to
        # remember the key rather than derive it again.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS bpf_keys ("
            "  path TEXT NOT NULL,"
            "  uid  INTEGER NOT NULL,"
            "  ino  TEXT NOT NULL,"
            "  dev  INTEGER NOT NULL,"
            "  PRIMARY KEY (path, uid)"
            ")"
        )
        conn.commit()

        self._acl_queue = None
        self._acl_thread = None
        if mirror_acl:
            if not _check_windows_admin():
                raise AclMirrorUnavailable(
                    "--mirror-acl requires Windows Administrator privileges.\n"
                    "  Launch Windows Terminal as Administrator, then run 'wsl' and retry."
                )
            self._acl_queue = queue.Queue()
            self._acl_thread = threading.Thread(
                target=self._acl_worker, daemon=True
            )
            self._acl_thread.start()

        # Long-lived consumers (the FUSE daemon) hold their own cache that
        # other processes -- the `ugow` CLI -- can't reach to invalidate. Poll
        # SQLite's data_version (changes only on commits by *other*
        # connections) off the hot path and flush the cache when it moves.
        if watch_db:
            t = threading.Thread(target=self._db_watch_worker, daemon=True)
            t.start()

    def _conn(self):
        """Return a per-thread SQLite connection (required by sqlite3)."""
        if not hasattr(self._local, "conn"):
            conn = sqlite3.connect(self._db_path)
            conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn = conn
            with self._conns_lock:
                self._thread_conns.append(conn)
        return self._local.conn

    def close(self):
        """Stop background workers and close SQLite connections.

        A connection created on another thread cannot be closed from here --
        sqlite3 rejects cross-thread use -- so those are left to be reclaimed
        when their thread exits.
        """
        self._stop.set()
        with self._conns_lock:
            conns, self._thread_conns = self._thread_conns, []
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def has_wbit(self, path, uid):
        cache_key = (normalize_path(path), uid)
        now = time.monotonic()
        with self._wbit_cache_lock:
            entry = self._wbit_cache.get(cache_key)
            if entry is not None:
                if now - entry[1] < _WBIT_CACHE_TTL:
                    self._wbit_cache.move_to_end(cache_key)
                    return entry[0]
                del self._wbit_cache[cache_key]

        ancestors = list(_path_ancestors(cache_key[0]))
        placeholders = ",".join("?" for _ in ancestors)
        row = self._conn().execute(
            f"SELECT 1 FROM wperms WHERE uid=? AND path IN ({placeholders}) LIMIT 1",
            [uid] + ancestors,
        ).fetchone()
        result = row is not None

        with self._wbit_cache_lock:
            self._wbit_cache[cache_key] = (result, now)
            self._wbit_cache.move_to_end(cache_key)
            # Evict strictly-oldest entries. Filtering by TTL instead would drop
            # nothing during a burst (every entry is still fresh) and re-copy the
            # whole mapping on every subsequent lookup, under this lock.
            while len(self._wbit_cache) > _WBIT_CACHE_MAX:
                self._wbit_cache.popitem(last=False)
        return result

    def _db_watch_worker(self):
        """Flush the W-bit cache when another connection commits a change.

        Uses a dedicated connection (sqlite3 connections are single-thread).
        `PRAGMA data_version` is a header read -- no table scan -- so this is
        far cheaper than re-running grant lookups, and it stays off the
        has_wbit() hot path entirely.
        """
        conn = sqlite3.connect(self._db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        last = conn.execute("PRAGMA data_version").fetchone()[0]
        try:
            while not self._stop.wait(_DB_WATCH_INTERVAL):
                try:
                    current = conn.execute("PRAGMA data_version").fetchone()[0]
                    if current != last:
                        last = current
                        with self._wbit_cache_lock:
                            self._wbit_cache.clear()
                except Exception:
                    log.exception("db watch error")
        finally:
            conn.close()

    def _invalidate_cache_for(self, path, uid):
        """Remove cache entries for path and all its descendants for uid."""
        prefix = path if path.endswith("/") else path + "/"
        with self._wbit_cache_lock:
            to_remove = [
                k for k in self._wbit_cache
                if k[1] == uid and (k[0] == path or k[0].startswith(prefix))
            ]
            for k in to_remove:
                del self._wbit_cache[k]

    def grant(self, path, uid):
        path = normalize_path(path)
        conn = self._conn()
        conn.execute(
            "INSERT OR IGNORE INTO wperms (path, uid) VALUES (?, ?)",
            (path, uid),
        )
        conn.commit()
        self._invalidate_cache_for(path, uid)
        if self._acl_queue is not None:
            self._acl_queue.put(("grant", path, uid))
        log.info("grant uid=%d path=%s", uid, path)

    def revoke(self, path, uid):
        path = normalize_path(path)
        conn = self._conn()
        conn.execute(
            "DELETE FROM wperms WHERE path=? AND uid=?", (path, uid)
        )
        conn.commit()
        self._invalidate_cache_for(path, uid)
        if self._acl_queue is not None:
            self._acl_queue.put(("revoke", path, uid))
        log.info("revoke uid=%d path=%s", uid, path)

    def has_any_grant(self, path):
        """True if any uid holds a grant on this exact path."""
        path = normalize_path(path)
        row = self._conn().execute(
            "SELECT 1 FROM wperms WHERE path=? LIMIT 1", (path,)
        ).fetchone()
        return row is not None

    # -- DAC mode bookkeeping (BPF mode) ------------------------------------

    def remember_dac_mode(self, path, mode):
        """Record a path's original mode, once, before it is widened."""
        path = normalize_path(path)
        conn = self._conn()
        conn.execute(
            "INSERT OR IGNORE INTO dac_modes (path, mode) VALUES (?, ?)",
            (path, int(mode)),
        )
        conn.commit()

    def forget_dac_mode(self, path):
        """Remove and return a path's recorded original mode, if any."""
        path = normalize_path(path)
        conn = self._conn()
        row = conn.execute(
            "SELECT mode FROM dac_modes WHERE path=?", (path,)
        ).fetchone()
        if row is None:
            return None
        conn.execute("DELETE FROM dac_modes WHERE path=?", (path,))
        conn.commit()
        return row[0]

    def list_dac_modes(self):
        """Return (path, original mode) for every path still widened."""
        return self._conn().execute(
            "SELECT path, mode FROM dac_modes ORDER BY path"
        ).fetchall()

    def widen_dac(self, path):
        """Let DAC allow writes on *path*, remembering its original mode."""
        mode = os.stat(path).st_mode
        if mode & 0o222 == 0o222:
            return
        self.remember_dac_mode(path, mode)
        os.chmod(path, mode | 0o222)

    # -- BPF key bookkeeping ------------------------------------------------

    def remember_bpf_key(self, path, uid, ino, dev):
        """Record the map key a BPF grant was given.

        Returns the key it replaces if no other grant uses that one, so the
        caller can drop it from the map; otherwise None.
        """
        old = self.forget_bpf_key(path, uid)
        conn = self._conn()
        # TEXT: a 64-bit inode number can exceed SQLite's signed INTEGER.
        conn.execute(
            "INSERT INTO bpf_keys (path, uid, ino, dev) VALUES (?, ?, ?, ?)",
            (normalize_path(path), uid, str(ino), dev),
        )
        conn.commit()
        return old if old != (ino, dev) else None

    def forget_bpf_key(self, path, uid):
        """Remove and return a grant's recorded (ino, dev).

        Returns None if there is none, or if another of *uid*'s grants has the
        same key: a renamed directory granted again under its new name has two
        paths but one map entry, which must outlive the first revoke.
        """
        path = normalize_path(path)
        conn = self._conn()
        row = conn.execute(
            "SELECT ino, dev FROM bpf_keys WHERE path=? AND uid=?", (path, uid)
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            "DELETE FROM bpf_keys WHERE path=? AND uid=?", (path, uid)
        )
        conn.commit()
        shared = conn.execute(
            "SELECT 1 FROM bpf_keys WHERE uid=? AND ino=? AND dev=? LIMIT 1",
            (uid, *row),
        ).fetchone()
        return None if shared else (int(row[0]), row[1])

    def replace_bpf_keys(self, keys):
        """Replace every recorded key with *keys*, {(path, uid): (ino, dev)}."""
        conn = self._conn()
        conn.execute("DELETE FROM bpf_keys")
        conn.executemany(
            "INSERT INTO bpf_keys (path, uid, ino, dev) VALUES (?, ?, ?, ?)",
            [(normalize_path(path), uid, str(ino), dev)
             for (path, uid), (ino, dev) in keys.items()],
        )
        conn.commit()

    def list_grants(self, uid=None):
        conn = self._conn()
        if uid is not None:
            return conn.execute(
                "SELECT path, uid FROM wperms WHERE uid=? ORDER BY path",
                (uid,),
            ).fetchall()
        return conn.execute(
            "SELECT path, uid FROM wperms ORDER BY path, uid"
        ).fetchall()

    # -- ACL mirroring (background thread) ----------------------------------

    @staticmethod
    def _ps_escape(s):
        """Escape a string for use inside a PowerShell single-quoted literal."""
        return s.replace("'", "''")

    def _acl_worker(self):
        while True:
            try:
                action, path, uid = self._acl_queue.get()
                win_user = f"wsl_{uid}"
                win_path = self._ps_escape(path_to_win(path))

                if action == "grant":
                    # The account exists only as an ACL principal -- nothing
                    # ever authenticates as it -- so give it a random password
                    # and disable it rather than leaving a passwordless local
                    # account on the host. A disabled account's SID still
                    # resolves in ACLs.
                    ps = (
                        f"if (-Not (Get-LocalUser -Name '{win_user}' "
                        f"-ErrorAction SilentlyContinue)) {{ "
                        f"$pw = ConvertTo-SecureString -AsPlainText -Force "
                        f"-String ([Guid]::NewGuid().ToString() + "
                        f"[Guid]::NewGuid().ToString()); "
                        f"New-LocalUser -Name '{win_user}' -Password $pw "
                        f"-PasswordNeverExpires -AccountNeverExpires "
                        f"-Description 'UGOW ACL principal for WSL uid "
                        f"{uid} (no interactive logon)' | Out-Null; "
                        f"Disable-LocalUser -Name '{win_user}' "
                        f"}}; "
                        f"icacls '{win_path}' /grant "
                        f"'{win_user}:(OI)(CI)F' /T"
                    )
                elif action == "revoke":
                    # No /T: the grant was inheritable ((OI)(CI)), so removing
                    # the explicit ACE here also drops the inherited ones from
                    # descendants. Recursing instead would delete explicit ACEs
                    # belonging to still-valid grants on subdirectories.
                    ps = (
                        f"icacls '{win_path}' /remove:g '{win_user}'"
                    )
                else:
                    continue

                result = subprocess.run(
                    [_find_powershell(), "-Command", ps],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if result.returncode != 0:
                    err = (result.stderr or result.stdout or "").strip()
                    log.warning(
                        "ACL mirror %s failed for %s (uid %d): %s",
                        action, path, uid, err,
                    )
            except subprocess.TimeoutExpired:
                log.warning(
                    "ACL mirror %s timed out for %s (uid %d)",
                    action, path, uid,
                )
            except Exception:
                log.exception("ACL worker error")
            finally:
                self._acl_queue.task_done()

    def flush_acl(self, timeout=_ACL_FLUSH_TIMEOUT):
        """Wait for pending ACL operations, but never block indefinitely.

        An unbounded join() here would hang the CLI forever if the worker thread
        has died, so give up after *timeout* and report it instead.
        """
        if self._acl_queue is None:
            return True
        deadline = time.monotonic() + timeout
        while getattr(self._acl_queue, "unfinished_tasks", 0):
            if self._acl_thread is not None and not self._acl_thread.is_alive():
                log.error("ACL mirror worker is not running; %d operation(s) "
                          "were not applied",
                          getattr(self._acl_queue, "unfinished_tasks", 0))
                return False
            if time.monotonic() > deadline:
                log.warning("ACL mirror still busy after %.0fs; %d operation(s) "
                            "pending", timeout,
                            getattr(self._acl_queue, "unfinished_tasks", 0))
                return False
            time.sleep(0.05)
        return True

    def cleanup_acl(self, dry_run=False):
        """Remove Windows wsl_* users whose UID has zero grants in the DB.

        Returns (removed, failed): the account names deleted -- or, with
        *dry_run*, the ones that would be -- and those whose removal failed.
        Raises AclMirrorUnavailable if the accounts cannot be listed, so a
        caller never reports a cleanup that did not happen.
        """
        active_uids = {
            row[0]
            for row in self._conn().execute("SELECT DISTINCT uid FROM wperms")
        }
        try:
            result = subprocess.run(
                [
                    _find_powershell(), "-Command",
                    "Get-LocalUser | Where-Object { $_.Name -like 'wsl_*' } "
                    "| Select-Object -ExpandProperty Name",
                ],
                capture_output=True,
                text=True,
                timeout=_ACL_CMD_TIMEOUT,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise AclMirrorUnavailable(f"cannot list Windows accounts: {e}") from e
        if result.returncode != 0:
            raise AclMirrorUnavailable(
                f"cannot list Windows accounts: {result.stderr.strip()}"
            )

        stale = []
        for line in result.stdout.strip().splitlines():
            name = line.strip()
            if not name.startswith("wsl_"):
                continue
            try:
                uid = int(name[4:])
            except ValueError:
                continue
            if uid not in active_uids:
                stale.append(name)
        if dry_run:
            return stale, []

        removed, failed = [], []
        for name in stale:
            try:
                # -ErrorAction Stop: SilentlyContinue would exit 0 on failure.
                rm = subprocess.run(
                    [
                        _find_powershell(), "-Command",
                        f"Remove-LocalUser -Name '{self._ps_escape(name)}' "
                        f"-ErrorAction Stop",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=_ACL_CMD_TIMEOUT,
                )
            except (OSError, subprocess.TimeoutExpired) as e:
                failed.append(name)
                log.warning("Failed to remove %s: %s", name, e)
                continue
            if rm.returncode == 0:
                removed.append(name)
                log.info("Removed stale Windows user: %s", name)
            else:
                failed.append(name)
                log.warning(
                    "Failed to remove %s: %s", name, rm.stderr.strip()
                )
        return removed, failed
