import os
import sys
import types
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cli import resolve_user, _validate_drive, _active_backends, require_root
from permstore import PermStore


# ---------------------------------------------------------------------------
# resolve_user
# ---------------------------------------------------------------------------

class TestResolveUser:
    def test_numeric_uid_existing(self):
        uid, name = resolve_user("0")
        assert uid == 0
        assert isinstance(name, str)

    def test_numeric_uid_nonexistent(self):
        uid, name = resolve_user("99999")
        assert uid == 99999
        assert name == "99999"

    def test_name_root(self):
        uid, name = resolve_user("root")
        assert uid == 0
        assert name == "root"

    def test_unknown_name_exits(self):
        with pytest.raises(SystemExit) as exc:
            resolve_user("__no_such_user_ever__")
        assert exc.value.code == 1


# ---------------------------------------------------------------------------
# _validate_drive
# ---------------------------------------------------------------------------

class TestValidateDrive:
    def test_single_letter(self):
        assert _validate_drive("c") == "c"

    def test_uppercase(self):
        assert _validate_drive("D") == "d"

    def test_with_colon(self):
        assert _validate_drive("E:") == "e"

    def test_invalid_multi_char(self):
        with pytest.raises(SystemExit):
            _validate_drive("cd")

    def test_invalid_number(self):
        with pytest.raises(SystemExit):
            _validate_drive("1")


# ---------------------------------------------------------------------------
# _active_backends
# ---------------------------------------------------------------------------

class TestActiveBackends:
    def test_always_includes_sqlite(self, monkeypatch):
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: False)
        assert _active_backends() == ["sqlite"]

    def test_includes_bpf(self, monkeypatch):
        monkeypatch.setattr("cli._bpf_active", lambda: True)
        monkeypatch.setattr("cli._kmod_active", lambda: False)
        assert _active_backends() == ["sqlite", "bpf"]

    def test_includes_kmod(self, monkeypatch):
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: True)
        assert _active_backends() == ["sqlite", "kmod"]

    def test_includes_both(self, monkeypatch):
        monkeypatch.setattr("cli._bpf_active", lambda: True)
        monkeypatch.setattr("cli._kmod_active", lambda: True)
        assert _active_backends() == ["sqlite", "bpf", "kmod"]


# ---------------------------------------------------------------------------
# require_root
# ---------------------------------------------------------------------------

class TestRequireRoot:
    def test_non_root_exits(self, monkeypatch):
        monkeypatch.setattr("os.getuid", lambda: 1000)
        with pytest.raises(SystemExit) as exc:
            require_root("allow")
        assert exc.value.code == 1

    def test_root_passes(self, monkeypatch):
        monkeypatch.setattr("os.getuid", lambda: 0)
        require_root("allow")


# ---------------------------------------------------------------------------
# cmd_allow / cmd_deny / cmd_check / cmd_list (integration via PermStore)
# ---------------------------------------------------------------------------

class TestCommandIntegration:
    @pytest.fixture()
    def tmp_db(self, tmp_path):
        return str(tmp_path / "test.db")

    @pytest.fixture()
    def fake_args(self, tmp_db):
        def _make(**kwargs):
            defaults = {"db": tmp_db, "mirror_acl": False}
            defaults.update(kwargs)
            return types.SimpleNamespace(**defaults)
        return _make

    def test_allow_and_check(self, monkeypatch, fake_args, tmp_path, capsys):
        from cli import cmd_allow, cmd_check

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: False)

        target = str(tmp_path / "data")
        os.makedirs(target, exist_ok=True)

        cmd_allow(fake_args(user="0", path=target))
        captured = capsys.readouterr()
        assert "Allowed" in captured.out

        with pytest.raises(SystemExit) as exc:
            cmd_check(fake_args(path=target))
        assert exc.value.code == 0

    def test_deny_removes_grant(self, monkeypatch, fake_args, tmp_path, capsys):
        from cli import cmd_allow, cmd_deny, cmd_check

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: False)

        target = str(tmp_path / "data")
        os.makedirs(target, exist_ok=True)

        cmd_allow(fake_args(user="0", path=target))
        cmd_deny(fake_args(user="0", path=target))

        with pytest.raises(SystemExit) as exc:
            cmd_check(fake_args(path=target))
        assert exc.value.code == 1

    def test_list_shows_grants(self, monkeypatch, fake_args, tmp_path, capsys):
        from cli import cmd_allow, cmd_list

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: False)

        target = str(tmp_path / "data")
        os.makedirs(target, exist_ok=True)

        cmd_allow(fake_args(user="0", path=target))
        cmd_list(fake_args())
        captured = capsys.readouterr()
        assert target in captured.out

    def test_list_empty(self, monkeypatch, fake_args, capsys):
        from cli import cmd_list

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: False)

        cmd_list(fake_args())
        captured = capsys.readouterr()
        assert "No grants" in captured.out

    def test_check_uses_sudo_uid(self, monkeypatch, fake_args, tmp_path, capsys):
        """cmd_check should use SUDO_UID when running as root via sudo."""
        from cli import cmd_allow, cmd_check

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setenv("SUDO_UID", "1000")
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: False)

        target = str(tmp_path / "chkdata")
        os.makedirs(target, exist_ok=True)

        cmd_allow(fake_args(user="1000", path=target))

        with pytest.raises(SystemExit) as exc:
            cmd_check(fake_args(path=target))
        assert exc.value.code == 0
        captured = capsys.readouterr()
        assert "uid=1000" in captured.out
        assert "CAN write" in captured.out

    def test_check_user_flag(self, monkeypatch, fake_args, tmp_path, capsys):
        """cmd_check --user should check the specified user."""
        from cli import cmd_allow, cmd_check

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: False)

        target = str(tmp_path / "chkuser")
        os.makedirs(target, exist_ok=True)

        cmd_allow(fake_args(user="0", path=target))

        with pytest.raises(SystemExit) as exc:
            cmd_check(fake_args(path=target, user="0"))
        assert exc.value.code == 0

        with pytest.raises(SystemExit) as exc:
            cmd_check(fake_args(path=target, user="99999"))
        assert exc.value.code == 1

    def test_status_shows_covering_grant(self, monkeypatch, fake_args, tmp_path, capsys):
        from cli import cmd_allow, cmd_status

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: False)

        parent = str(tmp_path / "parent")
        os.makedirs(parent, exist_ok=True)
        child = os.path.join(parent, "child")

        cmd_allow(fake_args(user="0", path=parent))
        cmd_status(fake_args(path=child))
        captured = capsys.readouterr()
        assert "via" in captured.out


class TestBackendOrdering:
    """A grant must not land in SQLite unless the active kernel backend took it."""

    @pytest.fixture()
    def tmp_db(self, tmp_path):
        return str(tmp_path / "order.db")

    @pytest.fixture()
    def fake_args(self, tmp_db):
        def _make(**kwargs):
            defaults = {"db": tmp_db, "mirror_acl": False}
            defaults.update(kwargs)
            return types.SimpleNamespace(**defaults)
        return _make

    def test_failed_backend_aborts_the_grant(
        self, monkeypatch, fake_args, tmp_db, tmp_path, capsys
    ):
        from cli import cmd_allow

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: True)
        monkeypatch.setattr("cli._kmod_active", lambda: False)
        monkeypatch.setattr("cli._bpf_grant", lambda uid, path: "BPF grant failed: nope")

        target = str(tmp_path / "data")
        os.makedirs(target, exist_ok=True)

        with pytest.raises(SystemExit) as exc:
            cmd_allow(fake_args(user="0", path=target))
        assert exc.value.code == 1

        # Nothing was written, so `check` cannot claim a permission that the
        # kernel would refuse.
        assert PermStore(db_path=tmp_db, mirror_acl=False).has_wbit(target, 0) is False

    def test_successful_backend_commits_the_grant(
        self, monkeypatch, fake_args, tmp_db, tmp_path
    ):
        from cli import cmd_allow

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: True)
        monkeypatch.setattr("cli._kmod_active", lambda: False)
        monkeypatch.setattr("cli._bpf_grant", lambda uid, path: None)
        monkeypatch.setattr("cli._relax_dac_for_bpf", lambda store, path: None)

        target = str(tmp_path / "data")
        os.makedirs(target, exist_ok=True)
        cmd_allow(fake_args(user="0", path=target))
        assert PermStore(db_path=tmp_db, mirror_acl=False).has_wbit(target, 0) is True

    def test_deny_still_revokes_when_backend_errors(
        self, monkeypatch, fake_args, tmp_db, tmp_path
    ):
        """A backend error on revoke must not leave the permission in place."""
        from cli import cmd_deny

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: True)
        monkeypatch.setattr("cli._kmod_active", lambda: False)
        monkeypatch.setattr("cli._bpf_revoke", lambda uid, path: "BPF revoke failed")
        monkeypatch.setattr("cli._restore_dac_after_bpf", lambda store, path: None)

        target = str(tmp_path / "data")
        os.makedirs(target, exist_ok=True)
        PermStore(db_path=tmp_db, mirror_acl=False).grant(target, 0)

        with pytest.raises(SystemExit) as exc:
            cmd_deny(fake_args(user="0", path=target))
        assert exc.value.code == 1
        assert PermStore(db_path=tmp_db, mirror_acl=False).has_wbit(target, 0) is False


class TestDacRestore:
    """BPF mode widens DAC; leaving it widened after a revoke is an open door."""

    def test_original_mode_is_restored_on_last_revoke(self, tmp_path):
        from cli import _relax_dac_for_bpf, _restore_dac_after_bpf

        store = PermStore(db_path=str(tmp_path / "dac.db"), mirror_acl=False)
        target = tmp_path / "restricted"
        target.mkdir()
        target.chmod(0o700)

        store.grant(str(target), 1000)
        _relax_dac_for_bpf(store, str(target))
        assert target.stat().st_mode & 0o222 == 0o222

        store.revoke(str(target), 1000)
        _restore_dac_after_bpf(store, str(target))
        assert target.stat().st_mode & 0o777 == 0o700

    def test_mode_kept_while_another_uid_still_holds_a_grant(self, tmp_path):
        from cli import _relax_dac_for_bpf, _restore_dac_after_bpf

        store = PermStore(db_path=str(tmp_path / "dac.db"), mirror_acl=False)
        target = tmp_path / "shared"
        target.mkdir()
        target.chmod(0o700)

        store.grant(str(target), 1000)
        store.grant(str(target), 2000)
        _relax_dac_for_bpf(store, str(target))

        store.revoke(str(target), 1000)
        _restore_dac_after_bpf(store, str(target))
        assert target.stat().st_mode & 0o222 == 0o222

        store.revoke(str(target), 2000)
        _restore_dac_after_bpf(store, str(target))
        assert target.stat().st_mode & 0o777 == 0o700

    def test_already_writable_path_is_not_recorded(self, tmp_path):
        from cli import _relax_dac_for_bpf

        store = PermStore(db_path=str(tmp_path / "dac.db"), mirror_acl=False)
        target = tmp_path / "open"
        target.mkdir()
        target.chmod(0o777)
        _relax_dac_for_bpf(store, str(target))
        assert store.forget_dac_mode(str(target)) is None


class TestPathResolution:
    """Grants are stored under the resolved path, since enforcement never sees links."""

    @pytest.fixture()
    def args(self, tmp_path):
        def _make(**kwargs):
            defaults = {"db": str(tmp_path / "resolve.db"), "mirror_acl": False}
            defaults.update(kwargs)
            return types.SimpleNamespace(**defaults)
        return _make

    @pytest.fixture(autouse=True)
    def no_kernel_backends(self, monkeypatch):
        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._kmod_active", lambda: False)

    @pytest.fixture()
    def tree(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real)
        return os.path.realpath(real), str(link)

    def test_allow_through_a_symlink_stores_the_target(self, args, tree, capsys):
        from cli import cmd_allow

        real, link = tree
        cmd_allow(args(user="1000", path=link))
        assert PermStore(db_path=args().db).list_grants() == [(real, 1000)]
        assert f"resolves to {real}" in capsys.readouterr().out

    def test_missing_leaf_under_a_symlink_is_kept(self, args, tree):
        from cli import cmd_allow

        real, link = tree
        cmd_allow(args(user="1000", path=os.path.join(link, "not-yet")))
        assert PermStore(db_path=args().db).list_grants() == [
            (os.path.join(real, "not-yet"), 1000)
        ]

    def test_parent_references_are_stored_normalized(self, args, tree):
        from cli import cmd_allow

        real, _ = tree
        cmd_allow(args(user="1000", path=os.path.join(real, "a", "..", "b")))
        assert PermStore(db_path=args().db).list_grants() == [
            (os.path.join(real, "b"), 1000)
        ]

    def test_deny_through_the_symlink_removes_the_grant(self, args, tree):
        from cli import cmd_allow, cmd_deny

        real, link = tree
        cmd_allow(args(user="1000", path=real))
        cmd_deny(args(user="1000", path=link))
        assert PermStore(db_path=args().db).list_grants() == []

    def test_deny_removes_a_grant_stored_before_resolution(self, args, tree):
        from cli import cmd_deny

        _, link = tree
        store = PermStore(db_path=args().db)
        store.grant(link, 1000)          # how older versions stored it
        cmd_deny(args(user="1000", path=link))
        assert store.list_grants() == []

    def test_check_follows_the_symlink(self, args, tree):
        from cli import cmd_allow, cmd_check

        real, link = tree
        cmd_allow(args(user="1000", path=real))
        with pytest.raises(SystemExit) as exc:
            cmd_check(args(user="1000", path=os.path.join(link, "file")))
        assert exc.value.code == 0


class TestKmodKey:
    """The kmod compares superblock-relative paths, so the CLI must send those."""

    def test_key_is_dev_plus_superblock_relative_path(self, monkeypatch, tmp_path):
        from cli import _kmod_key

        monkeypatch.setattr("cli._mount_point", lambda p: "/mnt/c")
        fake = os.stat_result((0o40755, 1, os.makedev(0, 52), 1, 0, 0, 0, 0, 0, 0))
        monkeypatch.setattr("os.stat", lambda p: fake)

        dev, rel = _kmod_key("/mnt/c/docker/sub")
        assert dev == "0:52"
        assert rel == "/docker/sub"

    def test_mount_root_maps_to_slash(self, monkeypatch):
        from cli import _kmod_key

        monkeypatch.setattr("cli._mount_point", lambda p: "/mnt/c")
        fake = os.stat_result((0o40755, 1, os.makedev(0, 52), 1, 0, 0, 0, 0, 0, 0))
        monkeypatch.setattr("os.stat", lambda p: fake)

        dev, rel = _kmod_key("/mnt/c")
        assert rel == "/"

    def test_missing_path_is_reported_not_raised(self, monkeypatch):
        from cli import _kmod_write

        monkeypatch.setattr("cli._mount_point", lambda p: "/mnt/c")
        err = _kmod_write("grant", 1000, "/mnt/c/does-not-exist")
        assert err is not None
        assert "exist" in err


class TestMissingHelperBinary:
    def test_absent_bpftool_reports_instead_of_tracebacking(self, monkeypatch, tmp_path):
        from cli import _bpf_grant

        def boom(*a, **k):
            raise FileNotFoundError("bpftool")

        monkeypatch.setattr("subprocess.run", boom)
        monkeypatch.setattr("cli.on_root_fs", lambda p: False)
        target = tmp_path / "x"
        target.mkdir()
        err = _bpf_grant(1000, str(target))
        assert err is not None
        assert "bpftool" in err


class TestBpfMountResync:
    """`ugow mount` in BPF mode must reload inode-keyed grants for the drive."""

    @pytest.fixture()
    def calls(self, monkeypatch):
        import subprocess as sp

        class Calls(list):
            rcs = {}   # ugow_manage subcommand -> return code

        record = Calls()

        def run(cmd):
            record.append(cmd)
            sub = "sync" if cmd[-1] == "sync" else cmd[-2]
            rc = record.rcs.get(sub, 0)
            return sp.CompletedProcess(cmd, rc, "", "boom" if rc else "")

        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._detect_mode", lambda: "bpf")
        monkeypatch.setattr("cli.is_mounted_drive", lambda p: True)
        monkeypatch.setattr("cli._run", run)
        record.rcs = {}
        return record

    @staticmethod
    def _args():
        return types.SimpleNamespace(drive="d", db="/tmp/ugow-test.db")

    def test_registers_then_syncs(self, calls, capsys):
        from cli import cmd_mount, UGOW_MANAGE

        cmd_mount(self._args())
        assert [c[1:] for c in calls] == [
            [UGOW_MANAGE, "add-device", "/mnt/d"],
            [UGOW_MANAGE, "--db", "/tmp/ugow-test.db", "sync"],
        ]
        assert "now enforced" in capsys.readouterr().out

    def test_sync_failure_exits_nonzero(self, calls, capsys):
        from cli import cmd_mount

        calls.rcs["sync"] = 1
        with pytest.raises(SystemExit) as exc:
            cmd_mount(self._args())
        assert exc.value.code == 1
        assert "reloading its grants failed" in capsys.readouterr().err

    def test_failed_registration_does_not_sync(self, calls):
        from cli import cmd_mount

        calls.rcs["add-device"] = 1
        with pytest.raises(SystemExit):
            cmd_mount(self._args())
        assert len(calls) == 1


class TestBpfRevokeAfterRename:
    @pytest.fixture()
    def deleted(self, monkeypatch, tmp_path):
        """Keys passed to `bpftool map delete`, as (ino, dev)."""
        keys = []
        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli._bpf_active", lambda: True)
        monkeypatch.setattr("cli._kmod_active", lambda: False)
        monkeypatch.setattr("cli._bpf_grant", lambda uid, path: None)
        monkeypatch.setattr("cli._bpf_delete",
                            lambda uid, ino, dev: keys.append((ino, dev)))
        return keys

    @staticmethod
    def _args(tmp_path, path):
        return types.SimpleNamespace(db=str(tmp_path / "keys.db"), mirror_acl=False,
                                     user="1000", path=str(path))

    def test_recorded_key_is_deleted(self, deleted, tmp_path):
        from cli import _bpf_key, cmd_allow, cmd_deny

        target = tmp_path / "data"
        target.mkdir()
        key = _bpf_key(target)
        cmd_allow(self._args(tmp_path, target))
        target.rename(tmp_path / "away")
        cmd_deny(self._args(tmp_path, target))
        assert deleted == [key]

    def test_key_is_kept_while_granted_under_its_new_name(self, deleted, tmp_path):
        from cli import cmd_allow, cmd_deny

        target, away = tmp_path / "data", tmp_path / "away"
        target.mkdir()
        cmd_allow(self._args(tmp_path, target))
        target.rename(away)
        cmd_allow(self._args(tmp_path, away))
        cmd_deny(self._args(tmp_path, target))
        assert deleted == []

    def test_regrant_of_a_recreated_directory_drops_the_old_key(self, deleted, tmp_path):
        from cli import _bpf_key, cmd_allow

        target = tmp_path / "data"
        target.mkdir()
        key = _bpf_key(target)
        cmd_allow(self._args(tmp_path, target))
        target.rename(tmp_path / "away")
        target.mkdir()
        cmd_allow(self._args(tmp_path, target))
        assert deleted == [key]


class TestKmodDrives:
    """The kmod backend against a directory standing in for securityfs."""

    @pytest.fixture()
    def kmod(self, monkeypatch, tmp_path):
        fs = tmp_path / "securityfs"
        fs.mkdir()
        for name in ("grant", "revoke", "grants", "devices"):
            (fs / name).write_text("")
        monkeypatch.setattr("os.getuid", lambda: 0)
        monkeypatch.setattr("cli.SECURITYFS", str(tmp_path / "absent"))
        monkeypatch.setattr("cli.KMOD_SECURITYFS", str(fs))
        monkeypatch.setattr("cli._bpf_active", lambda: False)
        monkeypatch.setattr("cli._fuse_installed", lambda: False)
        monkeypatch.setattr("permstore.DRIVES_FILE", str(tmp_path / "drives"))
        return fs

    @staticmethod
    def _args(tmp_path, **kwargs):
        return types.SimpleNamespace(db=str(tmp_path / "kmod.db"), mirror_acl=False,
                                     **kwargs)

    def test_mount_refuses_a_plain_directory(self, kmod, monkeypatch, tmp_path, capsys):
        from cli import cmd_mount

        monkeypatch.setattr("cli.is_mounted_drive", lambda p: False)
        with pytest.raises(SystemExit) as exc:
            cmd_mount(self._args(tmp_path, drive="d"))
        assert exc.value.code == 1
        assert "no drive is mounted at /mnt/d" in capsys.readouterr().err
        assert (kmod / "devices").read_text() == ""

    def test_mount_and_unmount_record_the_drive(self, kmod, monkeypatch, tmp_path):
        from cli import cmd_mount, cmd_unmount, read_drives

        monkeypatch.setattr("cli.is_mounted_drive", lambda p: True)
        monkeypatch.setattr("cli.on_root_fs", lambda p: False)
        monkeypatch.setattr("cli._kmod_key", lambda p, must_exist=True: ("0:52", "/"))
        cmd_mount(self._args(tmp_path, drive="d"))
        assert (kmod / "devices").read_text() == "+0:52\n"
        assert read_drives() == ["d"]

        (kmod / "devices").write_text("0:52\n")
        cmd_unmount(self._args(tmp_path, drive="d"))
        assert (kmod / "devices").read_text() == "-0:52\n"
        assert read_drives() == []

    @pytest.mark.parametrize("folder,rel", [("", "/docker"),
                                            ("Users\\\\me\\\\", "/Users/me/docker")])
    def test_paths_are_relative_to_the_drive(self, kmod, monkeypatch, tmp_path,
                                             folder, rel):
        """However much of the drive is mounted, and wherever."""
        from cli import _kmod_key

        dev = tmp_path.stat().st_dev
        mountinfo = tmp_path / "mountinfo"
        mountinfo.write_text(
            f"1 0 {os.major(dev)}:{os.minor(dev)} / /run/c2 rw - 9p x "
            f"rw,aname=drvfs;path=C:\\{folder};metadata,trans=fd\n")
        monkeypatch.setattr("permstore.MOUNTINFO", str(mountinfo))
        monkeypatch.setattr("cli._mount_point", lambda p: str(tmp_path))
        (tmp_path / "docker").mkdir()

        own = f"{os.major(dev)}:{os.minor(dev)}"
        assert _kmod_key(str(tmp_path / "docker")) == (own, "/docker")
        (kmod / "features").write_text("drive-letters\n")
        assert _kmod_key(str(tmp_path / "docker")) == ("4095:99", rel)

    def test_sync_enforces_a_missing_drive_by_letter(self, kmod, monkeypatch, tmp_path):
        from cli import cmd_sync, write_drives

        monkeypatch.setattr("cli.is_mounted_drive", lambda p: False)
        (kmod / "features").write_text("drive-letters\n")
        write_drives(["d"])
        cmd_sync(self._args(tmp_path))
        assert (kmod / "devices").read_text() == "+4095:100\n"

    def test_grant_on_the_root_filesystem_is_refused(self, kmod, monkeypatch, tmp_path):
        from cli import cmd_allow

        monkeypatch.setattr("cli.on_root_fs", lambda p: True)
        with pytest.raises(SystemExit):
            cmd_allow(self._args(tmp_path, user="1000", path=str(tmp_path)))
        assert (kmod / "devices").read_text() == ""

    def test_sync_skips_a_drive_that_is_not_mounted(self, kmod, monkeypatch, tmp_path):
        from cli import cmd_sync

        monkeypatch.setattr("cli.on_root_fs", lambda p: True)
        PermStore(db_path=str(tmp_path / "kmod.db")).grant(str(tmp_path), 1000)
        cmd_sync(self._args(tmp_path))
        assert (kmod / "devices").read_text() == ""
        assert (kmod / "grant").read_text() == ""

    def test_sync_does_not_reenforce_an_unmounted_drive(self, kmod, monkeypatch, tmp_path):
        from cli import cmd_sync, write_drives

        monkeypatch.setattr("cli.on_root_fs", lambda p: False)
        monkeypatch.setattr("cli._drive_letter", lambda p: "d")
        write_drives([])
        PermStore(db_path=str(tmp_path / "kmod.db")).grant(str(tmp_path), 1000)
        cmd_sync(self._args(tmp_path))
        assert (kmod / "devices").read_text() == ""
        assert (kmod / "grant").read_text().startswith("1000 ")

    @pytest.mark.parametrize("mounted", [True, False])
    def test_sync_mounts_securityfs_if_nothing_has(self, kmod, monkeypatch,
                                                   tmp_path, mounted):
        """WSL's systemd leaves it out, which would hide the kmod at boot."""
        from cli import cmd_sync

        calls = []
        monkeypatch.setattr("cli.SECURITYFS", str(tmp_path))
        monkeypatch.setattr("os.path.ismount", lambda p: mounted)
        monkeypatch.setattr("cli.subprocess.run", lambda cmd, **kw: calls.append(cmd))
        cmd_sync(self._args(tmp_path))
        expected = ["mount", "-t", "securityfs", "securityfs", str(tmp_path)]
        assert calls == ([] if mounted else [expected])

    def test_revoke_works_once_the_path_is_gone(self, kmod, tmp_path):
        from cli import _kmod_key, _kmod_write

        gone = str(tmp_path / "gone")
        dev, rel = _kmod_key(gone, must_exist=False)
        (kmod / "grants").write_text(f"1000\t{dev}\t{rel}\n")
        assert _kmod_write("revoke", 1000, gone) is None
        assert (kmod / "revoke").read_text() == f"1000 {dev} {rel}\n"

    def test_revoking_a_grant_the_kmod_does_not_hold_succeeds(self, kmod, tmp_path):
        from cli import _kmod_write

        assert _kmod_write("revoke", 1000, str(tmp_path)) is None
        assert (kmod / "revoke").read_text() == ""


class TestAclCleanup:
    @pytest.fixture()
    def args(self, tmp_path):
        def _make(dry_run=False):
            return types.SimpleNamespace(db=str(tmp_path / "acl.db"), dry_run=dry_run)
        return _make

    @pytest.fixture(autouse=True)
    def as_root(self, monkeypatch):
        monkeypatch.setattr("os.getuid", lambda: 0)

    def test_dry_run_lists_without_removing(self, monkeypatch, args, capsys):
        from cli import cmd_acl_cleanup

        seen = {}

        def cleanup(self, dry_run=False):
            seen["dry_run"] = dry_run
            return ["wsl_2000"], []

        monkeypatch.setattr(PermStore, "cleanup_acl", cleanup)
        cmd_acl_cleanup(args(dry_run=True))
        assert seen["dry_run"] is True
        assert "Would remove: wsl_2000" in capsys.readouterr().out

    def test_failed_removal_exits_nonzero(self, monkeypatch, args, capsys):
        from cli import cmd_acl_cleanup

        monkeypatch.setattr(PermStore, "cleanup_acl",
                            lambda self, dry_run=False: (["wsl_1"], ["wsl_2"]))
        with pytest.raises(SystemExit) as exc:
            cmd_acl_cleanup(args())
        assert exc.value.code == 1
        out = capsys.readouterr()
        assert "Removed: wsl_1" in out.out
        assert "Failed to remove: wsl_2" in out.err

    def test_nothing_to_do_says_so(self, monkeypatch, args, capsys):
        from cli import cmd_acl_cleanup

        monkeypatch.setattr(PermStore, "cleanup_acl", lambda self, dry_run=False: ([], []))
        cmd_acl_cleanup(args())
        assert "No mirrored wsl_* accounts" in capsys.readouterr().out

    def test_dry_run_flag_parses_after_the_subcommand(self, monkeypatch):
        from cli import main

        seen = {}
        monkeypatch.setattr("cli.cmd_acl_cleanup", lambda a: seen.setdefault("args", a))
        monkeypatch.setattr("sys.argv", ["ugow", "acl-cleanup", "--dry-run"])
        main()
        assert seen["args"].dry_run is True


# ---------------------------------------------------------------------------
# main() arg dispatch
# ---------------------------------------------------------------------------

class TestMainDispatch:
    def test_no_command_exits(self, monkeypatch):
        from cli import main
        monkeypatch.setattr("sys.argv", ["ugow"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 1

    def test_help_exits(self, monkeypatch):
        from cli import main
        monkeypatch.setattr("sys.argv", ["ugow", "--help"])
        with pytest.raises(SystemExit) as exc:
            main()
        assert exc.value.code == 0
