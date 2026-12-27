"""fuse/mount-backing.sh, run with a `mount` that records its arguments."""

import os
import stat
import subprocess

import pytest

SCRIPT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "fuse", "mount-backing.sh",
)


@pytest.fixture()
def run(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "calls"

    def _run(*args, mounted=False):
        for name, body in (
            ("mount", f'echo "$@" >> "{calls}"'),
            ("mountpoint", f"exit {0 if mounted else 1}"),
        ):
            stub = bindir / name
            stub.write_text(f"#!/bin/sh\n{body}\n")
            stub.chmod(0o755)
        subprocess.run(
            ["bash", SCRIPT, *args], check=True,
            env={"PATH": f"{bindir}:{os.environ['PATH']}",
                 "UGOW_BACKING_ROOT": str(tmp_path / "ugow")},
        )
        return calls.read_text().split() if calls.exists() else []

    return _run


def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_mount_does_not_mask_modes(run, tmp_path):
    """DrvFs applies a umask to every file without metadata, and the shim shows
    those modes to users, so masking here locks everyone out of the drive."""
    args = run("c", "1000", "1001")
    options = args[args.index("-o") + 1].split(",")
    assert args[:4] == ["-t", "drvfs", "C:", str(tmp_path / "ugow" / "c")]
    assert not [o for o in options if o.split("=")[0] in ("umask", "fmask", "dmask")]
    assert {"metadata", "nosuid", "nodev", "uid=1000", "gid=1001"} <= set(options)


def test_only_root_can_reach_the_backing_mount(run, tmp_path):
    root = tmp_path / "ugow"
    root.mkdir(mode=0o755)
    run("c")
    assert _mode(root) == 0o700


def test_an_existing_mount_is_left_alone_but_still_closed_off(run, tmp_path):
    root = tmp_path / "ugow"
    root.mkdir(mode=0o755)
    assert run("c", mounted=True) == []
    assert _mode(root) == 0o700
