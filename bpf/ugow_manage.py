#!/usr/bin/env python3
"""
UGOW BPF LSM manager -- loads the BPF program and manages the grant maps.

Resolves filesystem paths to (inode, device, uid) triples for the BPF
program so the kernel-side code never touches strings.  Persists grants
in the same SQLite database used by the FUSE shim so both enforcement
layers share a single source of truth.

Requires: bpftool, clang (for initial compilation)
"""

import os
import sys
import json
import struct
import argparse
import subprocess
import sqlite3
import logging

for _p in [os.path.join(os.path.dirname(__file__), ".."), "/opt/ugow/lib"]:
    if os.path.isfile(os.path.join(_p, "permstore.py")):
        sys.path.insert(0, _p)
        break
from permstore import (  # noqa: E402
    DEFAULT_DB_PATH,
    DRIVE_MAJOR,
    DRIVES_FILE,
    PermStore,
    backend_dev,
    drive_dev,
    is_mounted_drive,
    on_root_fs,
    read_drives,
    write_drives,
)

log = logging.getLogger("ugow-bpf")

_BPF_SEARCH = [
    os.path.join(os.path.dirname(__file__), "ugow.bpf.o"),
    "/opt/ugow/bpf/ugow.bpf.o",
]
BPF_OBJ = next((p for p in _BPF_SEARCH if os.path.isfile(p)), _BPF_SEARCH[0])
PIN_PATH = "/sys/fs/bpf/ugow"
KERNEL_BTF = "/sys/kernel/btf/vmlinux"

def _letter_of(mount_path):
    return os.path.basename(os.path.normpath(mount_path)).lower()


def run(cmd, check=True):
    log.debug("$ %s", " ".join(cmd))
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def stat_path(path):
    """Return (inode, device) for a filesystem path, as the BPF program sees it.

    The device is the drive's for a 9p mount of a Windows drive, and otherwise
    super_block->s_dev, whose layout differs from stat()'s st_dev. See
    permstore.backend_dev().
    """
    st = os.stat(path)
    return st.st_ino, backend_dev(st.st_dev)


def dev_major_minor(dev):
    """Split a *kernel-encoded* dev_t. os.major/os.minor decode stat()'s
    encoding instead, so they are wrong for the values stat_path() returns."""
    return dev >> 20, dev & 0xFFFFF


# -- Map operations via bpftool -------------------------------------------

def grant_key_bytes(ino, dev, uid):
    """Encode a grant_key struct matching the BPF map layout."""
    return struct.pack("=QII", ino, dev, uid)


def grant_key_hex(ino, dev, uid):
    """Hex-string representation for bpftool."""
    raw = grant_key_bytes(ino, dev, uid)
    return " ".join(f"0x{b:02x}" for b in raw)


def _u32_hex(value):
    return " ".join(f"0x{b:02x}" for b in struct.pack("=I", value))


def map_update(map_path, key_hex, value_hex="0x01"):
    r = run([
        "bpftool", "map", "update", "pinned", map_path,
        "key", "hex"] + key_hex.split() + [
        "value", "hex"] + value_hex.split(), check=False)
    if r.returncode != 0:
        log.error("bpftool map update failed (rc=%d): %s",
                  r.returncode, r.stderr.strip())
        raise subprocess.CalledProcessError(r.returncode, r.args)


def map_delete(map_path, key_hex):
    run([
        "bpftool", "map", "delete", "pinned", map_path,
        "key", "hex"] + key_hex.split(),
        check=False,
    )


def map_dump(map_path):
    r = run(["bpftool", "map", "dump", "pinned", map_path, "-j"], check=False)
    if r.returncode != 0:
        return []
    return json.loads(r.stdout)


def entry_key(entry):
    """Return a dumped map entry's key as bytes.

    bpftool prints each byte as a hex string ("0x1f"), not a number.
    """
    return bytes(int(b, 16) if isinstance(b, str) else b
                 for b in entry.get("key", []))


# -- High-level commands ---------------------------------------------------

def _ensure_bpffs():
    """Mount bpffs at /sys/fs/bpf if not already mounted."""
    if os.path.ismount("/sys/fs/bpf"):
        return
    r = subprocess.run(
        ["mount", "-t", "bpf", "bpffs", "/sys/fs/bpf"],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        log.error("Failed to mount bpffs: %s", r.stderr.strip())
        sys.exit(1)
    log.info("Mounted bpffs at /sys/fs/bpf")


def _set_home_distro():
    """Tell the programs, which see every distro's tasks, which are ours."""
    home = os.stat("/proc/self/ns/pid").st_ino
    map_update(f"{PIN_PATH}/home_pidns", _u32_hex(0), _u32_hex(home))


def cmd_load(args):
    """Load the BPF program and pin maps."""
    _ensure_bpffs()

    maps_pinned = all(
        os.path.exists(f"{PIN_PATH}/{m}")
        for m in ("target_devs", "grants", "home_pidns")
    )
    if maps_pinned:
        _set_home_distro()
        log.info("BPF programs already pinned at %s", PIN_PATH)
        return

    if os.path.exists(PIN_PATH):
        log.info("Cleaning stale pin directory %s", PIN_PATH)
        run(["rm", "-rf", PIN_PATH], check=False)

    os.makedirs(PIN_PATH, exist_ok=True)

    r = run([
        "bpftool", "prog", "loadall", BPF_OBJ, PIN_PATH,
        "type", "lsm", "autoattach",
        "pinmaps", PIN_PATH,
    ], check=False)
    if r.returncode != 0:
        log.error("Failed to load/attach BPF program: %s", r.stderr.strip())
        run(["rm", "-rf", PIN_PATH], check=False)
        sys.exit(1)
    try:
        _set_home_distro()
    except subprocess.CalledProcessError:
        run(["rm", "-rf", PIN_PATH], check=False)
        sys.exit(1)
    log.info("BPF LSM programs loaded, pinned, and attached at %s", PIN_PATH)


def cmd_unload(args):
    """Unpin the BPF programs, which detaches their LSM hooks.

    `load` pins the link autoattach made for each program. The pin holds the
    only reference, so removing it detaches and frees the program. Programs are
    not looked up by name: all WSL distros share one kernel, so another
    distro's UGOW would match as well.
    """
    if not os.path.exists(PIN_PATH):
        log.info("Nothing pinned at %s", PIN_PATH)
        return

    run(["rm", "-rf", PIN_PATH], check=False)
    log.info("BPF programs unpinned from %s", PIN_PATH)


def _kernel_has_9p():
    """True if the BPF programs can read a 9p mount's options.

    They need the type information of the 9p driver, which WSL's kernels have
    built in. On a kernel without it they cannot tell which drive a mount is,
    and would leave every 9p drive unenforced.
    """
    try:
        with open(KERNEL_BTF, "rb") as f:
            return b"\0v9fs_session_info\0" in f.read()
    except OSError:
        return False


def _add_device(path):
    _, dev = stat_path(path)
    if dev_major_minor(dev)[0] == DRIVE_MAJOR and not _kernel_has_9p():
        raise OSError("this kernel does not have the 9p driver built in, so "
                      "UGOW cannot recognise the drive")
    map_update(f"{PIN_PATH}/target_devs", _u32_hex(dev))
    major, minor = dev_major_minor(dev)
    log.info("Added target device %d:%d (%s)", major, minor, path)


def cmd_add_device(args):
    """Register a mount's device as a target for enforcement."""
    path = os.path.abspath(args.mount_path)
    if not is_mounted_drive(path):
        log.error("%s is not a mounted drive; enforcing on it would lock "
                  "non-root users out of the root filesystem", path)
        sys.exit(1)
    try:
        _add_device(path)
    except OSError as e:
        log.error("Could not enforce %s: %s", path, e)
        sys.exit(1)
    write_drives((read_drives() or []) + [_letter_of(path)])


def cmd_remove_device(args):
    """Remove a mount's device from enforcement."""
    path = os.path.abspath(args.mount_path)
    letter = _letter_of(path)
    if len(letter) == 1:
        # Registered even while nothing is mounted at the path.
        map_delete(f"{PIN_PATH}/target_devs", _u32_hex(drive_dev(letter)))
    try:
        _, dev = stat_path(path)
    except OSError as e:
        # An unplugged drive must still be removable from the recorded set.
        log.warning("No device to remove for %s: %s", path, e)
    else:
        map_delete(f"{PIN_PATH}/target_devs", _u32_hex(dev))
        major, minor = dev_major_minor(dev)
        log.info("Removed target device %d:%d (%s)", major, minor, path)
    write_drives([l for l in read_drives() or [] if l != letter])


def cmd_restore_devices(args):
    """Re-register every recorded drive (run at boot, after `load`)."""
    letters = read_drives()
    if not letters:
        log.info("No drives recorded in %s; nothing to enforce", DRIVES_FILE)
        return
    restored, missing = 0, []
    for letter in letters:
        path = f"/mnt/{letter}"
        if not is_mounted_drive(path):
            # Unplugged or not mounted yet. Failing here would stop the unit
            # before it syncs the grants of the drives that are present.
            # Enforce on the letter, which covers a mount made later, there or
            # elsewhere; its grants need the drive present to be loaded.
            map_update(f"{PIN_PATH}/target_devs",
                       _u32_hex(drive_dev(letter)))
            log.warning("%s is not mounted; run 'ugow mount %s' once it is, "
                        "to load its grants", path, letter)
            continue
        try:
            _add_device(path)
            restored += 1
        except OSError as e:
            # Fail loudly: a drive that is mounted but unregistered is
            # unenforced, and `ugow allow` has already widened its permissions.
            missing.append(f"{path} ({e})")
    if missing:
        log.error("Could not enforce recorded drives: %s", ", ".join(missing))
    log.info("Restored %d of %d recorded drives", restored, len(letters))
    if missing:
        sys.exit(1)


def cmd_grant(args):
    """Grant W-bit for a UID on a path."""
    path = os.path.abspath(args.path)
    uid = args.uid
    ino, dev = stat_path(path)

    key_hex = grant_key_hex(ino, dev, uid)
    map_update(f"{PIN_PATH}/grants", key_hex)

    store = PermStore(db_path=args.db, mirror_acl=False)
    store.grant(path, uid)
    old = store.remember_bpf_key(path, uid, ino, dev)
    if old:
        map_delete(f"{PIN_PATH}/grants", grant_key_hex(*old, uid))

    log.info("Granted: uid=%d path=%s (ino=%d dev=%d)", uid, path, ino, dev)


def cmd_revoke(args):
    """Revoke W-bit for a UID on a path."""
    path = os.path.abspath(args.path)
    uid = args.uid

    store = PermStore(db_path=args.db, mirror_acl=False)
    store.revoke(path, uid)

    # The path may have been renamed or deleted since the grant, so drop the
    # recorded key as well as whatever the path leads to now.
    keys = {store.forget_bpf_key(path, uid)}
    try:
        keys.add(stat_path(path))
    except OSError:
        pass
    for key in keys - {None}:
        map_delete(f"{PIN_PATH}/grants", grant_key_hex(*key, uid))

    log.info("Revoked: uid=%d path=%s", uid, path)


def cmd_sync(args):
    """Make the BPF map match the grants in SQLite.

    Wanted entries go in before stale ones come out, so a sync on a live
    system never refuses a write that is granted.
    """
    grants_path = f"{PIN_PATH}/grants"
    store = PermStore(db_path=args.db, mirror_acl=False)

    keys = {}
    for path, uid in store.list_grants():
        try:
            if on_root_fs(path):
                raise OSError("its drive is not mounted")
            keys[path, uid] = stat_path(path)
        except OSError as e:
            log.warning("Skipping %s: %s", path, e)
            continue
        map_update(grants_path, grant_key_hex(*keys[path, uid], uid))
        try:
            store.widen_dac(path)
        except OSError as e:
            log.warning("Could not relax permissions on %s: %s", path, e)

    wanted = {grant_key_bytes(ino, dev, uid)
              for (_, uid), (ino, dev) in keys.items()}
    stale = {entry_key(entry) for entry in map_dump(grants_path)} - wanted
    for key in stale:
        map_delete(grants_path, " ".join(f"0x{b:02x}" for b in key))
    store.replace_bpf_keys(keys)

    log.info("Removed %d stale entries from BPF grants map", len(stale))
    log.info("Synced %d grants from %s into BPF map", len(keys), args.db)


def cmd_restore_modes(args):
    """Put back every mode `ugow allow` widened (run when uninstalling)."""
    store = PermStore(db_path=args.db, mirror_acl=False)
    failed = 0
    for path, mode in store.list_dac_modes():
        try:
            if on_root_fs(path):
                raise OSError("its drive is not mounted")
            os.chmod(path, mode & 0o7777)
        except OSError as e:
            log.warning("Could not restore mode %o on %s: %s",
                        mode & 0o7777, path, e)
            failed += 1
            continue
        store.forget_dac_mode(path)
        log.info("Restored mode %o on %s", mode & 0o7777, path)
    if failed:
        sys.exit(1)


def cmd_check(args):
    """Check if a UID has W-bit on a path (queries SQLite, not the BPF map)."""
    path = os.path.abspath(args.path)
    uid = args.uid if args.uid is not None else os.getuid()
    store = PermStore(db_path=args.db, mirror_acl=False)
    has = store.has_wbit(path, uid)
    status = "GRANTED" if has else "DENIED"
    print(f"W-bit {status} for uid={uid} on {path}")
    sys.exit(0 if has else 1)


def cmd_list(args):
    """List entries in the BPF grants map."""
    entries = map_dump(f"{PIN_PATH}/grants")
    if not entries:
        print("No grants in BPF map.")
        return
    for entry in entries:
        key_bytes = entry_key(entry)
        if len(key_bytes) >= 16:
            ino, dev, uid = struct.unpack("=QII", key_bytes[:16])
            print(f"  uid={uid}\tino={ino}\tdev={dev}")


def main():
    parser = argparse.ArgumentParser(
        description="UGOW BPF LSM manager"
    )
    parser.add_argument(
        "--db", default=DEFAULT_DB_PATH,
        help="SQLite DB path (default: %(default)s)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("load", help="Load BPF programs and pin maps")
    sub.add_parser("unload", help="Unpin and detach BPF programs")

    p = sub.add_parser("add-device", help="Register a mount for enforcement")
    p.add_argument("mount_path", help="Mount path (e.g. /mnt/c)")

    p = sub.add_parser("remove-device", help="Remove a mount from enforcement")
    p.add_argument("mount_path", help="Mount path (e.g. /mnt/d)")

    sub.add_parser("restore-devices",
                   help="Re-register all recorded drives (boot-time)")

    p = sub.add_parser("grant", help="Grant W-bit")
    p.add_argument("uid", type=int)
    p.add_argument("path")

    p = sub.add_parser("revoke", help="Revoke W-bit")
    p.add_argument("uid", type=int)
    p.add_argument("path")

    p = sub.add_parser("sync", help="Sync SQLite grants into BPF map")
    sub.add_parser("restore-modes",
                   help="Restore permissions widened for grants (uninstall)")
    sub.add_parser("list", help="List BPF map entries")

    p = sub.add_parser("check", help="Check if a UID has W-bit on a path")
    p.add_argument("path")
    p.add_argument("--uid", type=int, default=None,
                   help="UID to check (default: current user)")

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    handler = {
        "load": cmd_load,
        "unload": cmd_unload,
        "add-device": cmd_add_device,
        "remove-device": cmd_remove_device,
        "restore-devices": cmd_restore_devices,
        "grant": cmd_grant,
        "revoke": cmd_revoke,
        "sync": cmd_sync,
        "restore-modes": cmd_restore_modes,
        "list": cmd_list,
        "check": cmd_check,
    }
    handler[args.command](args)


if __name__ == "__main__":
    main()
