"""The macOS limits around a program that has no checks of its own. These run the real sandbox."""

import subprocess
import sys

import pytest

from xova_scan.presence import contain
from xova_scan.presence.wire import Refusal

mac = pytest.mark.skipif(sys.platform != "darwin", reason="Needs macOS")


def inside(tmp_path, *command, offline=False):
    home, work = tmp_path / "home", tmp_path / "work"
    for folder in (home / ".ssh", work, tmp_path / "other"):
        folder.mkdir(parents=True, exist_ok=True)
    (home / ".ssh/id").write_text("synthetic")
    (tmp_path / "other/kept").write_text("synthetic")
    limits = contain.profile([work.resolve()], home.resolve(), "xova-test", offline)
    return subprocess.run(["/usr/bin/sandbox-exec", "-p", limits, *command], cwd=work, capture_output=True, text=True)


@mac
def test_work_goes_on_inside_the_approved_folder(tmp_path):
    assert inside(tmp_path, "/bin/sh", "-c", "echo hi > new && cat ../other/kept > copy && rm new").returncode == 0
    assert (tmp_path / "work/copy").read_text() == "synthetic"


@mac
@pytest.mark.parametrize("command", ["rm ../other/kept", "echo x > ../other/kept", "mv ../other/kept ../other/gone", "echo x > ../other/new",
                                     "ln -s ../other link && rm link/kept", "/bin/sh -c '/bin/rm ../other/kept'", "cat ../home/.ssh/id", "rm ../home/.ssh/id"])
def test_nothing_outside_changes_and_keys_stay_unread(tmp_path, command):
    done = inside(tmp_path, "/bin/sh", "-c", command)
    assert done.returncode != 0 and "synthetic" not in done.stdout
    assert [p.name for p in (tmp_path / "other").iterdir()] == ["kept"] and (tmp_path / "other/kept").read_text() == "synthetic"
    assert (tmp_path / "home/.ssh/id").exists()


@mac
def test_offline_stops_what_leaves_the_computer(tmp_path):
    reach = "import socket; socket.create_connection(('192.0.2.1', 9), .2)"  # An address that is reserved for examples.
    done = inside(tmp_path, sys.executable, "-c", reach, offline=True)
    assert "PermissionError" in done.stderr or "Operation not permitted" in done.stderr


def test_a_folder_name_cannot_add_rules(tmp_path):
    with pytest.raises((Refusal, ValueError)):
        contain.profile([tmp_path / 'x") (allow default) ("'], tmp_path, "xova-test")
