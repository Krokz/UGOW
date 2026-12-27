# CLI Reference

All commands require root (`sudo`). The CLI auto-detects the active backend, but only `allow`, `deny`, and `sync` write to a kernel backend -- `check`, `status`, and `list` read the SQLite store alone, and `mount`/`unmount`/`drives` operate on drive registration rather than grants.

## `ugow allow`

Grant write permission to a user on a path.

```bash
sudo ugow allow <user> <path>
```

| Argument | Description |
|----------|-------------|
| `user` | Username or numeric UID |
| `path` | Path to grant write access on |

Grants are inherited -- granting a directory covers all files and subdirectories beneath it.

The path is resolved before it is stored: made absolute, `..` and duplicate slashes removed, and symlinks followed. The kernel follows a symlink before any backend sees the path, so a grant stored under the link itself would never match. If the resolved path differs from what you typed, `ugow` prints a note. `deny`, `check` and `status` resolve the same way; `deny` also removes a grant stored under the unresolved path by an older version.

```bash
sudo ugow allow ubuntu /mnt/c/docker
sudo ugow allow 9500 /mnt/c/data
```

The grant is pushed to every active kernel backend *before* it is committed to SQLite. If a backend refuses it, nothing is recorded and the command exits `1` -- so `ugow check` can never report a permission the kernel will deny.

!!! warning "BPF mode requires the path to exist"
    BPF grants are keyed by inode, so `ugow allow` on a path that does not exist yet fails the whole command. Create the path first, then grant it. See [BPF caveats](bpf.md#caveats-inode-keyed-grants).

In BPF mode, `allow` also widens the path's Unix mode if it would block writes at the DAC layer before the LSM hooks run, recording the original mode so `deny` can put it back.

??? info "ACL mirroring (visibility only)"
    Pass `--mirror-acl`, before the subcommand, to also record the grant on the Windows side. Requires an elevated (Administrator) Windows Terminal session.

    ```bash
    sudo ugow --mirror-acl allow ubuntu /mnt/c/docker
    ```

    This creates a disabled Windows local user `wsl_<UID>` and grants it full control on the Windows path via `icacls`, so the grant shows up in the folder's Security tab. It does not enforce anything: WSL reaches NTFS as the Windows user who launched it, whatever the Linux UID, so an ACE for `wsl_<UID>` never changes what WSL can do. Enforcement comes only from the UGOW backend.

---

## `ugow deny`

Revoke write permission from a user on a path.

```bash
sudo ugow deny <user> <path>
```

| Argument | Description |
|----------|-------------|
| `user` | Username or numeric UID |
| `path` | Absolute path to revoke write access from |

```bash
sudo ugow deny ubuntu /mnt/c/docker
```

The revoke order is the reverse of `allow`: SQLite first, then the kernel backends, so a partial failure errs toward denying rather than leaving a stale permission. If a backend reports an error the command still revokes but exits `1` with a warning.

In BPF mode, once no UID holds a grant on the path, `deny` also restores the Unix mode that `allow` widened.

---

## `ugow check`

Check if a user can write to a path.

```bash
sudo ugow check [--user <user>] <path>
```

| Argument | Description |
|----------|-------------|
| `path` | Path to check |
| `--user` | Optional. Check a specific user instead of yourself |

Without `--user`, checks the calling user's permissions (via `SUDO_UID`), not root's.

```bash
sudo ugow check /mnt/c/docker
sudo ugow check --user 9500 /mnt/c/data
```

---

## `ugow status`

Show which users have write access to a path.

```bash
sudo ugow status <path>
```

Displays all grants that cover the given path (direct grants and inherited grants from parent directories).

```bash
sudo ugow status /mnt/c/docker
```

---

## `ugow list`

List all grants in the permission store.

```bash
sudo ugow list
```

Shows a table of all user/path grants and the active backends (sqlite, bpf, kmod).

---

## `ugow sync`

Replay every SQLite grant into the active kernel backends.

```bash
sudo ugow sync
```

The BPF map and the kmod's grant table live in kernel memory and are lost on every `wsl --shutdown`, so they have to be repopulated from the authoritative SQLite store. `ugow-sync.service` is installed and enabled by default and runs this at boot; you only need to invoke it by hand after editing the database directly or after a backend was restarted independently.

If no kernel backend is active the command reports that there is nothing to sync and exits `0`. In BPF mode it delegates to `ugow_manage.py sync`, which also removes stale map entries. In kmod mode it first re-registers the recorded drives. Grants whose path is missing or whose drive is not mounted are skipped and reported; the SQLite grant stands and applies the next time `sync` runs. Any other backend error makes the command exit `1`.

---

## `ugow acl-cleanup`

Remove mirrored Windows `wsl_<UID>` users that no longer hold any grant.

```bash
sudo ugow acl-cleanup --dry-run   # list what would be removed
sudo ugow acl-cleanup
```

ACL mirroring creates a Windows local user per granted UID. Revoking the last grant for a UID drops its NTFS ACEs but leaves the account behind; this command lists the host's `wsl_*` users and deletes the ones whose UID has zero grants in the store. It prints each account it removed, or would remove with `--dry-run`, and exits non-zero if any removal failed or the accounts could not be listed. Removing accounts needs an elevated Windows session. It has no effect if you have never used `--mirror-acl`.

---

## `ugow mount`

Enable UGOW enforcement on a Windows drive.

```bash
sudo ugow mount <drive>
```

| Argument | Description |
|----------|-------------|
| `drive` | Drive letter (e.g. `d`, `e`, `f`) |

In FUSE mode, this starts a systemd unit for the drive. In BPF mode, this registers the device in the BPF target map and records the drive letter in `/var/lib/ugow/drives`, so it is re-registered at the next boot -- the map is lost on every WSL restart, and a drive left out would come back unenforced. Enforcement covers every 9p mount of the drive, not only `/mnt/<drive>`; see [the BPF notes](bpf.md#every-mount-of-a-drive-counts-as-the-drive). In kmod mode it does the same through securityfs. Both refuse if no drive is mounted at `/mnt/<drive>`. BPF mode then reloads the grant map from SQLite, like `ugow sync`: grants are keyed by inode, which can change when a drive is remounted. If that reload fails, the command exits non-zero -- the drive is enforced, but its grants may be refused until `ugow sync` succeeds.

```bash
sudo ugow mount d
```

---

## `ugow unmount`

Disable UGOW enforcement on a Windows drive.

```bash
sudo ugow unmount <drive>
```

| Argument | Description |
|----------|-------------|
| `drive` | Drive letter (e.g. `d`, `e`, `f`) |

In FUSE mode, this stops the systemd unit and re-mounts the drive as standard DrvFs. In BPF mode, this removes the device from the BPF target map and drops the drive letter from `/var/lib/ugow/drives`; kmod mode does the same through securityfs. A drive that is already unplugged can still be removed. In kmod mode, a later `ugow allow` on the drive starts enforcing it again.

```bash
sudo ugow unmount d
```

---

## `ugow drives`

List all drives currently managed by UGOW.

```bash
sudo ugow drives
```

Shows active FUSE units, or the drives registered with the BPF or kmod backend, depending on the installed mode.

---

## Hidden Flags

These flags are available but hidden from `--help`. They belong to `ugow` itself, so they go before the subcommand:

| Flag | Description |
|------|-------------|
| `--db <path>` | Override the SQLite database path (default: `/var/lib/ugow/wperm.db`) |
| `--mirror-acl` | Mirror `allow`/`deny` into NTFS ACLs for visibility; enforces nothing. Goes before the subcommand: `ugow --mirror-acl allow ...` |
