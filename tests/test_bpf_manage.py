"""ugow_manage.py with bpftool replaced by an in-memory map."""
import json
import os
import re
import struct
import subprocess
import sys
import types

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bpf"))

import permstore  # noqa: E402
import ugow_manage  # noqa: E402
from permstore import PermStore, drive_dev, kernel_dev  # noqa: E402

GRANTS = f"{ugow_manage.PIN_PATH}/grants"
DEVS = f"{ugow_manage.PIN_PATH}/target_devs"


class FakeBpftool:
    """Emulates `bpftool map`, including how it prints keys in JSON."""

    def __init__(self):
        self.maps = {GRANTS: set(), DEVS: set()}

    def __call__(self, cmd, check=True):
        assert cmd[:2] == ["bpftool", "map"]
        action, entries = cmd[2], self.maps[cmd[4]]
        out = ""
        if action == "dump":
            out = json.dumps([{"key": [f"0x{b:02x}" for b in key], "value": ["0x01"]}
                              for key in entries])
        else:
            end = cmd.index("value") if "value" in cmd else len(cmd)
            key = bytes(int(b, 16) for b in cmd[cmd.index("hex") + 1:end])
            if action == "update":
                entries.add(key)
            else:
                entries.discard(key)
        return subprocess.CompletedProcess(cmd, 0, out, "")

    def holds(self, path, uid):
        return ugow_manage.grant_key_bytes(*ugow_manage.stat_path(path), uid) \
            in self.maps[GRANTS]


@pytest.fixture()
def bpf(monkeypatch, tmp_path):
    fake = FakeBpftool()
    monkeypatch.setattr(ugow_manage, "run", fake)
    monkeypatch.setattr(ugow_manage, "on_root_fs", lambda p: False)
    monkeypatch.setattr("permstore.DRIVES_FILE", str(tmp_path / "state" / "drives"))
    return fake


@pytest.fixture()
def args(tmp_db):
    def _make(**kwargs):
        return types.SimpleNamespace(db=tmp_db, **kwargs)
    return _make


class TestSync:
    def test_replaces_stale_entries(self, bpf, args, store, tmp_path):
        """The map is never empty in practice: bpftool's JSON must parse."""
        granted = tmp_path / "granted"
        granted.mkdir()
        store.grant(str(granted), 1000)
        bpf.maps[GRANTS].add(ugow_manage.grant_key_bytes(999, 1, 1000))

        ugow_manage.cmd_sync(args())
        assert len(bpf.maps[GRANTS]) == 1
        assert bpf.holds(granted, 1000)

    def test_follows_a_recreated_directory(self, bpf, args, tmp_path):
        granted = tmp_path / "granted"
        granted.mkdir()
        ugow_manage.cmd_grant(args(path=str(granted), uid=1000))
        granted.rename(tmp_path / "away")
        granted.mkdir()

        ugow_manage.cmd_sync(args())
        assert bpf.holds(granted, 1000)
        assert not bpf.holds(tmp_path / "away", 1000)

    def test_ignores_grants_on_an_unmounted_drive(
        self, bpf, args, store, tmp_path, monkeypatch
    ):
        """The path then names the mount point's directory on the root fs."""
        point = tmp_path / "d"
        point.mkdir(mode=0o755)
        store.grant(str(point), 1000)
        monkeypatch.setattr(ugow_manage, "on_root_fs", lambda p: True)

        ugow_manage.cmd_sync(args())
        assert not bpf.maps[GRANTS]
        assert point.stat().st_mode & 0o777 == 0o755

    def test_list_prints_entries(self, bpf, args, tmp_path, capsys):
        ugow_manage.cmd_grant(args(path=str(tmp_path), uid=1000))
        ugow_manage.cmd_list(args())
        assert f"ino={tmp_path.stat().st_ino}" in capsys.readouterr().out


class TestRevoke:
    def test_after_a_rename(self, bpf, args, tmp_path):
        granted = tmp_path / "granted"
        granted.mkdir()
        ugow_manage.cmd_grant(args(path=str(granted), uid=1000))
        granted.rename(tmp_path / "away")

        ugow_manage.cmd_revoke(args(path=str(granted), uid=1000))
        assert not bpf.maps[GRANTS]


class TestDrives:
    def test_unmounted_drive_is_refused(self, bpf, args, tmp_path):
        """An empty mount point is on the root fs; enforcing there locks users out."""
        with pytest.raises(SystemExit) as exc:
            ugow_manage.cmd_add_device(args(mount_path=str(tmp_path)))
        assert exc.value.code == 1
        assert not bpf.maps[DEVS]
        assert ugow_manage.read_drives() is None

    def test_restore_skips_missing_drives_and_keeps_the_rest(
        self, bpf, args, monkeypatch, caplog
    ):
        """A missing drive must not fail the unit before it syncs grants."""
        ugow_manage.write_drives(["c", "d"])
        dev = os.makedev(0, 52)
        monkeypatch.setattr(ugow_manage, "is_mounted_drive", lambda p: p == "/mnt/c")
        monkeypatch.setattr(ugow_manage, "stat_path", lambda p: (1, kernel_dev(dev)))

        ugow_manage.cmd_restore_devices(args())
        # D: is enforced by letter, so a mount made later is covered.
        assert bpf.maps[DEVS] == {struct.pack("=I", kernel_dev(dev)),
                                  struct.pack("=I", drive_dev("d"))}
        assert "/mnt/d is not mounted" in caplog.text
        assert ugow_manage.read_drives() == ["c", "d"]

    def test_unplugged_drive_can_be_removed(self, bpf, args):
        ugow_manage.write_drives(["c", "q"])
        bpf.maps[DEVS].add(struct.pack("=I", drive_dev("q")))
        ugow_manage.cmd_remove_device(args(mount_path="/mnt/q"))
        assert ugow_manage.read_drives() == ["c"]


class TestSecondMount:
    """Two 9p mounts of one drive have different device numbers."""

    @pytest.fixture()
    def second(self, bpf, monkeypatch, tmp_path):
        """tmp_path posing as C:, whichever mount of it a path goes through."""
        dev = tmp_path.stat().st_dev
        mountinfo = tmp_path / "mountinfo"
        mountinfo.write_text(
            f"1 0 {os.major(dev)}:{os.minor(dev)} / /run/c2 rw - 9p C:\\134 "
            "rw,aname=drvfs;path=C:\\;metadata,trans=fd\n")
        monkeypatch.setattr("permstore.MOUNTINFO", str(mountinfo))
        monkeypatch.setattr(ugow_manage, "is_mounted_drive", lambda p: True)
        monkeypatch.setattr(ugow_manage, "_kernel_has_9p", lambda: True)
        return bpf

    def test_device_and_grants_go_by_drive_letter(self, second, args, tmp_path):
        ugow_manage.cmd_add_device(args(mount_path=str(tmp_path)))
        ugow_manage.cmd_grant(args(path=str(tmp_path), uid=1000))
        assert second.maps[DEVS] == {struct.pack("=I", drive_dev("c"))}
        assert second.maps[GRANTS] == {ugow_manage.grant_key_bytes(
            tmp_path.stat().st_ino, drive_dev("c"), 1000)}

    def test_refused_if_the_programs_cannot_tell_drives_apart(
        self, second, args, monkeypatch, tmp_path
    ):
        monkeypatch.setattr(ugow_manage, "_kernel_has_9p", lambda: False)
        with pytest.raises(SystemExit):
            ugow_manage.cmd_add_device(args(mount_path=str(tmp_path)))
        assert not second.maps[DEVS]
        assert ugow_manage.read_drives() is None


def test_letter_encoding_matches_the_kernel_side():
    root = os.path.join(os.path.dirname(__file__), "..")
    for source in ("bpf/ugow.h", "kmod/ugow_lsm.c"):
        with open(os.path.join(root, source)) as f:
            found = re.findall(r"#define UGOW_DRIVE_MAJOR\s+(\d+)", f.read())
        assert found == [str(permstore.DRIVE_MAJOR)], source


class TestRestoreModes:
    def test_widened_modes_are_put_back(self, bpf, args, tmp_db, tmp_path):
        target = tmp_path / "restricted"
        target.mkdir()
        target.chmod(0o750)
        store = PermStore(db_path=tmp_db)
        store.widen_dac(str(target))
        assert target.stat().st_mode & 0o777 == 0o772

        ugow_manage.cmd_restore_modes(args())
        assert target.stat().st_mode & 0o777 == 0o750
        assert store.list_dac_modes() == []

    def test_unreachable_path_keeps_its_record(self, bpf, args, store, tmp_path):
        store.remember_dac_mode(str(tmp_path / "gone"), 0o750)
        with pytest.raises(SystemExit) as exc:
            ugow_manage.cmd_restore_modes(args())
        assert exc.value.code == 1
        assert len(store.list_dac_modes()) == 1


def test_load_names_our_distro_even_if_already_pinned(monkeypatch, tmp_path):
    """Left pointing at another PID namespace, the hooks would ignore ours."""
    calls = []
    for name in ("target_devs", "grants", "home_pidns"):
        (tmp_path / name).touch()
    monkeypatch.setattr(ugow_manage, "PIN_PATH", str(tmp_path))
    monkeypatch.setattr(ugow_manage, "_ensure_bpffs", lambda: None)
    monkeypatch.setattr(ugow_manage, "map_update", lambda *a: calls.append(a))
    ugow_manage.cmd_load(types.SimpleNamespace())
    home = os.stat("/proc/self/ns/pid").st_ino
    assert calls == [(f"{tmp_path}/home_pidns", ugow_manage._u32_hex(0),
                      ugow_manage._u32_hex(home))]


def test_unload_only_removes_its_own_pins(monkeypatch, tmp_path):
    """All WSL distros share one kernel, so programs found by name may belong
    to another distro's UGOW."""
    calls = []
    monkeypatch.setattr(ugow_manage, "PIN_PATH", str(tmp_path))
    monkeypatch.setattr(ugow_manage, "run", lambda cmd, check=True: calls.append(cmd))
    ugow_manage.cmd_unload(types.SimpleNamespace())
    assert calls == [["rm", "-rf", str(tmp_path)]]
