# UGOW BPF LSM

Kernel-level W-bit enforcement using eBPF LSM hooks on the **stock WSL2
kernel** -- no kernel rebuild required.

## How it works

```
                     ┌────────────────────────────────┐
                     │          WSL2 Kernel            │
                     │                                 │
   open("/mnt/c/x") │  VFS -> LSM hooks -> BPF progs  │
   ──────────────────┤       |                         │
                     │  grants map: (ino,dev,uid)?     │
                     │       |                         │
                     │  ALLOW or -EACCES               │
                     └────────────────────────────────┘
                                 ^
                     ┌───────────┴───────────┐
                     │   ugow_manage.py      │
                     │   resolves paths ->   │
                     │   (ino, dev) via stat  │
                     │   updates BPF maps    │
                     │   persists in SQLite  │
                     └───────────────────────┘
```

The BPF programs hook into the kernel's LSM framework and check every
write-class VFS operation against a hash map keyed by `(inode, device, uid)`.
The userspace manager resolves human-readable paths to inode numbers and
keeps the BPF maps in sync with the SQLite grant database (shared with the
FUSE shim).

Key advantage over the FUSE shim: **cannot be bypassed from userspace**.
Every syscall path to the filesystem passes through the LSM hooks.

**Root (uid 0) is always exempt** from enforcement to prevent system lockout.
That includes containers: Docker runs a container as root unless it is started
with `--user`, and such a container can write anywhere on an enforced drive.

---

## Prerequisites

The stock WSL2 kernel (6.6+) ships with `CONFIG_BPF_LSM=y`, but BPF LSM
is not activated by default. You need to add `bpf` to the LSM boot list.

### 1. Enable BPF LSM

Edit `%USERPROFILE%\.wslconfig` on the Windows side:

```ini
[wsl2]
kernelCommandLine = lsm=landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,apparmor,tomoyo,bpf
```

Then restart WSL:

```powershell
wsl --shutdown
```

Verify it worked:

```bash
cat /sys/kernel/security/lsm
# Should include "bpf" in the comma-separated list
```

### 2. Install build dependencies

`clang` and `libbpf-dev` are hard requirements -- `ugow.bpf.c` includes
`<bpf/bpf_helpers.h>`, and `setup.sh` checks for both before building. The rest
of this list is what building `bpftool` needs:

```bash
sudo apt install -y clang llvm libbpf-dev build-essential libelf-dev libssl-dev
```

`bpftool` is required too. The WSL2 kernel is custom-built by Microsoft, so
there's no matching `linux-tools` package. Build it from source:

```bash
git clone --depth 1 https://github.com/libbpf/bpftool.git
cd bpftool
git submodule update --init --depth 1
cd src && make && sudo make install
hash -r
bpftool version   # should show v7.x.x
```

### 3. Install via setup.sh

```bash
sudo ./setup.sh --mode bpf
```

This builds the BPF program, installs all components, creates a systemd
service, and enables enforcement on `/mnt/c` by default.

### Add more drives

The `ugow` CLI auto-detects BPF mode -- the same commands work for both FUSE
and BPF:

```bash
sudo ugow mount d         # enable UGOW enforcement on D:
sudo ugow drives          # list enforced drives
sudo ugow unmount d       # stop enforcing on D:
```

Only devices registered this way are subject to W-bit checks. Other
filesystems (ext4, tmpfs, etc.) are completely unaffected.

### Grant / revoke write access

```bash
sudo ugow allow 9500 /mnt/c/data
sudo ugow deny  9500 /mnt/c/data
```

The CLI automatically syncs grants to both SQLite and the BPF map.

---

## Manual usage

If you prefer to manage the BPF program directly (without the installer):

```bash
cd bpf/
make                                              # build ugow.bpf.o
sudo python3 ugow_manage.py load                  # load and attach LSM hooks
sudo python3 ugow_manage.py add-device /mnt/c     # register a drive
sudo python3 ugow_manage.py restore-devices       # re-register all recorded drives
sudo python3 ugow_manage.py grant 9500 /mnt/c/data
sudo python3 ugow_manage.py revoke 9500 /mnt/c/data
sudo python3 ugow_manage.py remove-device /mnt/d  # stop enforcing a drive
sudo python3 ugow_manage.py sync                  # sync SQLite -> BPF map
sudo python3 ugow_manage.py list                  # show BPF map entries
sudo python3 ugow_manage.py restore-modes         # undo permissions widened by grants
sudo python3 ugow_manage.py unload                # detach and unpin
```

---

## Architecture notes

- **No string operations in kernel** -- the BPF program uses `(inode, device,
  uid)` integer keys, avoiding BPF's string limitations entirely. The
  userspace loader resolves paths via `stat()`.

- **Inheritance** -- the BPF program walks up the dentry tree (bounded to 64
  levels, `MAX_PATH_DEPTH` in `ugow.h`) checking each ancestor, so a grant on
  `/mnt/c/data` covers `/mnt/c/data/sub/file.txt`.

- **Filesystem UID, not real UID** -- the hooks read `cred->fsuid` rather than
  the real UID from `bpf_get_current_uid_gid()`. The two diverge whenever a task
  has called `setfsuid()`, and `fsuid` is the identity the kernel's own DAC
  check uses.

- **Device filtering** -- only mounts registered via `add-device` trigger
  enforcement. This prevents accidental lockouts on system filesystems.
  Registered drive letters are recorded in `/var/lib/ugow/drives`, and
  `restore-devices` re-registers them at boot: pins and maps are lost on
  every `wsl --shutdown`, so a drive left out would come back unenforced while still carrying the permissions `ugow allow` widened
  for it.

- **Root exemption** -- uid 0 is always allowed through all hooks, preventing
  root lockout if the BPF maps are empty or misconfigured.

- **Every mount of a drive counts as the drive** -- each 9p mount gets its own
  device number, and WSL mounts every drive a second time for administrator
  terminals. The hooks read the drive letter from the mount's options and use
  `4095:<letter>` as the device, so enforcement and grants cover all mounts of
  a managed drive. This applies to the distro running UGOW and its containers,
  not to other distros. virtiofs mounts and UNC paths do not name their drive
  and still go by device number, so a second one of those is not enforced.

- **Cross-device rename protection** -- the rename hook checks both the source
  and destination directories against `target_devs`, preventing files from
  being renamed into a protected directory from an unprotected one.

- **Hard links are checked on both ends** -- `inode_link` requires the W-bit on
  the destination's parent *and* on the existing file, so a link created inside
  a granted directory cannot expose a protected file through its second name.

- **One object for 6.6 and 6.18 kernels** -- Linux 6.9 added a leading
  `struct mnt_idmap *` to `inode_setattr`, so WSL's 6.6 and 6.18 kernels pass
  it different arguments. The program reads `dentry` and `attr` as the last
  two arguments via `bpf_get_func_arg()` instead of by fixed position; a
  hard-coded prototype would read the wrong slots on one of them and let
  `chmod`/`chown`/`truncate` through. CI checks every hook's prototype against
  both kernel series.

- **Shared database** -- grants live in the same SQLite DB as the FUSE shim
  (`/var/lib/ugow/wperm.db`), so you can switch between enforcement layers
  without re-creating grants.

---

## Deployment tiers

| Tier | Setup | Bypass resistance | Overhead |
|------|-------|-------------------|----------|
| FUSE shim only | `sudo ./setup.sh` | Mountpoint only | Userspace context switch |
| BPF LSM only | `.wslconfig` + `sudo ./setup.sh --mode bpf` | Full (kernel-level) | Near-zero (inline BPF) |
