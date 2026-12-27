# UGOW Kernel LSM

A Linux Security Module that enforces W-bit permissions directly in the kernel
VFS layer, on the mounted filesystems userspace has registered for enforcement
-- in practice the Windows drives WSL2 mounts under `/mnt`. Unlike the FUSE
shim, this cannot be bypassed from userspace.

> **Experimental:** this backend is not covered by `setup.sh` and has never been
> run on WSL2 itself. CI compiles it into WSL's 6.6 and 6.18 kernel trees, and
> `ugow-verify.sh` passes on both kernels in QEMU, with 9p and virtiofs shares
> standing in for Windows drives.

> **Note:** This requires a custom WSL2 kernel build. For stock kernels, use
> the [BPF mode](../bpf/README.md) instead -- it provides the same kernel-level
> enforcement without a custom build.

---

## Building

### 1. Clone the WSL2 kernel

```bash
git clone https://github.com/microsoft/WSL2-Linux-Kernel.git
cd WSL2-Linux-Kernel
git checkout linux-msft-wsl-6.6.y   # or linux-msft-wsl-6.18.y
```

### 2. Copy the UGOW LSM source

```bash
cp -r /path/to/UGOW/kmod/ security/ugow/
```

### 3. Wire it into the kernel build

Add to `security/Makefile`:

```makefile
subdir-$(CONFIG_SECURITY_UGOW) += ugow
obj-$(CONFIG_SECURITY_UGOW) += ugow/
```

Add to `security/Kconfig`:

```kconfig
source "security/ugow/Kconfig"
```

On WSL's 6.18 series (and any kernel from 6.12 on), also count UGOW in the
kernel's fixed LSM total:

```bash
patch -p1 < security/ugow/lsm_count.patch
```

Those kernels size their LSM tables from the list in
`include/linux/lsm_count.h`. An LSM missing from it is dropped at boot whenever
every other built-in LSM is active, so the build stops with an `#error` until
the patch is applied. 6.6 has no such list and needs no patch.

### 4. Enable in kernel config

```bash
# Start from the WSL2 default config
cp Microsoft/config-wsl .config

# Enable the LSM (depends on SECURITY and SECURITYFS)
scripts/config --enable CONFIG_SECURITY_UGOW

# Optional: gate root as well. CONFIG_SECURITY_UGOW_ROOT_EXEMPT defaults to y,
# which exempts uid 0 exactly as the BPF backend does.
# scripts/config --disable CONFIG_SECURITY_UGOW_ROOT_EXEMPT

# Add "ugow" to the LSM order so it loads at boot, keeping the WSL2 defaults
scripts/config --set-str CONFIG_LSM "landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,bpf,ugow"

make -j$(nproc)
```

**`CONFIG_LSM` is ignored if the kernel command line sets `lsm=`.** A
`kernelCommandLine = lsm=...` entry in `%USERPROFILE%\.wslconfig` -- which the
BPF setup instructions tell you to add -- supersedes `CONFIG_LSM` completely,
so `ugow` is skipped and nothing is enforced. The kmod then does not create
`/sys/kernel/security/ugow/` (and logs `ugow: not in the active LSM list`), so
the CLI stops detecting it instead of accepting grants no hook checks. Either
drop that line or
append `,ugow` to it, keeping `apparmor` (snapd and Docker confinement need it)
and `bpf`. Verify with `cat /sys/kernel/security/lsm`.

### 5. Install the custom kernel

Copy the built kernel to Windows and point WSL at it:

```powershell
# From PowerShell
Copy-Item \\wsl$\Ubuntu\path\to\WSL2-Linux-Kernel\vmlinux C:\Users\you\wsl-kernel\vmlinux
```

Create or edit `%USERPROFILE%\.wslconfig`:

```ini
[wsl2]
kernel=C:\\Users\\you\\wsl-kernel\\vmlinux
```

Restart WSL:

```powershell
wsl --shutdown
```

---

## Usage

Once booted with the custom kernel, everything is driven through five files
under `/sys/kernel/security/ugow/`. All writes require `CAP_SYS_ADMIN`.

| File | Mode | Purpose |
|------|------|---------|
| `devices` | `0600` | Write `+major:minor` to enforce a device, `-major:minor` to stop. Read to list enforced devices |
| `grant` | `0200` | Write `uid major:minor path` to add a grant |
| `revoke` | `0200` | Write `uid major:minor path` to remove one |
| `grants` | `0400` | Read to list all current grants |
| `features` | `0400` | Read to list what this module supports; `drive-letters` means drives are identified as described below |

Two properties of the format matter:

- **Enforcement is opt-in per device.** Nothing is gated until a device is
  registered via `devices`, so enabling the LSM cannot by itself make a
  filesystem read-only. This mirrors the BPF backend's `target_devs` map and
  avoids guessing at filesystem type names, which have changed across WSL
  releases (`9p`, `drvfs`, `virtiofs`).
- **Paths are superblock-relative, not absolute.** `dentry_path_raw()` stops at
  the filesystem root, so the file a user calls `/mnt/c/docker/f` is `/docker/f`
  here. Pairing it with the superblock's device keeps `/docker` on C: distinct
  from `/docker` on D:. Userspace does the mountpoint arithmetic and sends both
  halves.

A 9p mount of a Windows drive goes by its drive letter instead of its device
number: `4095:<ASCII code of the lower-case letter>` (C: is `4095:99`), with
paths relative to the root of the drive. Every mount of a drive gets a new
device number, and WSL mounts each one twice (again for administrator
terminals), so this is what makes enforcement and grants cover all of them. The
letter counts for the distro that registered it and its containers, not for
other distros. virtiofs mounts and UNC paths do not name their drive; they go
by device number, and a second one of those is not enforced.

C: is device `4095:99`:

```bash
# Enforce the device backing /mnt/c
echo "+4095:99" | sudo tee /sys/kernel/security/ugow/devices

# Grant UID 9500 write access to /mnt/c/data
echo "9500 4095:99 /data" | sudo tee /sys/kernel/security/ugow/grant

# Revoke it
echo "9500 4095:99 /data" | sudo tee /sys/kernel/security/ugow/revoke

# List all grants and enforced devices
cat /sys/kernel/security/ugow/grants
cat /sys/kernel/security/ugow/devices
```

The `ugow` CLI auto-detects the kmod backend, resolves the mountpoint and
device for you, registers the device on the first grant, and writes the
relative path -- so you can also use:

```bash
sudo ugow allow 9500 /mnt/c/data
sudo ugow deny  9500 /mnt/c/data
```

Because the device is resolved with `stat()`, granting through the CLI needs the
path to exist even though the grant itself is stored as a string; `ugow deny`
does not. `ugow mount <letter>` enforces a drive before it has any grants.

---

## Persistence across reboots

The kmod's grant table lives in kernel memory and is lost on every
`wsl --shutdown` or reboot. The `ugow` CLI stores all grants in SQLite
(`/var/lib/ugow/wperm.db`), so they survive reboots -- but the kernel
needs to be re-populated on startup.

### Option A: systemd service (default)

`setup.sh` installs and enables `ugow-sync.service` in both modes, so this is
already in place after a normal install. To wire it up by hand:

```bash
sudo cp /path/to/UGOW/kmod/ugow-sync.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable ugow-sync.service
```

This runs `ugow sync` on every boot, replaying all SQLite grants into whichever
kernel backend is present, and does nothing if there is none. WSL's systemd does
not mount securityfs, so `ugow sync` mounts it first if needed. It also
re-registers the drives recorded by `ugow mount` and `ugow allow`. Grants whose
path is missing or whose drive is not mounted are skipped and reported; they
apply the next time `sync` runs.

### Option B: manual sync

After any reboot, run:

```bash
sudo ugow sync
```

---

## How it works

The LSM hooks into the kernel's VFS layer at these points:

| Hook | Enforces |
|------|----------|
| `inode_permission` | W-bit on any write-access permission check |
| `file_open` | W-bit when opening a file for writing |
| `inode_create` | Parent W-bit for file creation |
| `inode_link` | Destination parent W-bit **and** W-bit on the existing file |
| `inode_unlink` | Parent W-bit for file deletion |
| `inode_symlink` | Parent W-bit for symlink creation |
| `inode_mkdir` | Parent W-bit for directory creation |
| `inode_rmdir` | Parent W-bit for directory removal |
| `inode_rename` | Source parent W-bit + destination parent W-bit |
| `inode_setattr` | W-bit for `chmod`, `chown`, `truncate`, and explicit timestamp changes |
| `inode_setxattr`, `inode_removexattr` | W-bit for changing extended attributes |
| `inode_set_acl`, `inode_remove_acl` | W-bit for changing POSIX ACLs |

`inode_link` checks both ends because the ancestor walk starts from whichever
name is used: without the source check, linking a protected file into a granted
directory would make it writable through its second name.

Enforcement only activates on devices registered through the `devices` file. All
other filesystems are unaffected, and a freshly booted system is fully writable
until grants have been replayed.

Grants are stored in a kernel hash table with RCU-based read access for
lock-free lookups on the hot path. Inheritance walks up the superblock-relative
path, so a grant on `/data` covers `/data/sub/file.txt`, and a grant on `/`
covers the whole device.

The hooks are armed at LSM init, and the securityfs interface is created later
from an initcall, since securityfs cannot be used that early in boot. Arming
first is harmless: nothing is enforced until a device is registered through
that interface. The interface is only created if the hooks were armed, so an
LSM left out of the boot order shows no control files rather than ones that
accept grants nothing enforces.
