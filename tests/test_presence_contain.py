"""The macOS limits around a program that has no checks of its own. These run the real sandbox."""

import subprocess
import sys
import tempfile

import pytest

from xova_scan.presence import contain
from xova_scan.presence.wire import Refusal

mac = pytest.mark.skipif(sys.platform != "darwin", reason="Needs macOS")


def inside(tmp_path, *command, offline=False, **options):
    home, work = tmp_path / "home", tmp_path / "work"
    for folder in (home / ".ssh", work, tmp_path / "other"):
        folder.mkdir(parents=True, exist_ok=True)
    (home / ".ssh/id").write_text("synthetic")
    (tmp_path / "other/kept").write_text("synthetic")
    limits = contain.profile([work.resolve()], home.resolve(), "xova-test", offline, **options)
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


@mac
@pytest.mark.parametrize("place", [".config/gh/hosts.yml", ".npmrc", ".codex/auth.json", ".git-credentials"])
def test_other_sign_ins_stay_unread(tmp_path, place):
    file = tmp_path / "home" / place
    file.parent.mkdir(parents=True)
    file.write_text("synthetic")
    done = inside(tmp_path, "/bin/cat", str(file))
    assert done.returncode != 0 and "synthetic" not in done.stdout


@mac
def test_a_named_folder_is_open_and_xovas_own_records_never_are(tmp_path):
    keep = tmp_path / "home/.codex"
    keep.mkdir(parents=True)
    options = {"keep": [keep.resolve()], "private": [(tmp_path / "other").resolve()]}
    assert inside(tmp_path, "/bin/sh", "-c", f"echo x > '{keep}/state' && cat '{keep}/state'", **options).stdout == "x\n"
    assert inside(tmp_path, "/bin/cat", "../other/kept", **options).returncode != 0


@pytest.mark.parametrize("folder", ["", "home", "home/private"])
def test_a_named_folder_cannot_be_too_wide(tmp_path, folder):
    (tmp_path / "home/private/vault").mkdir(parents=True)
    with pytest.raises((Refusal, ValueError)):
        contain.narrow([tmp_path / folder], tmp_path / "home", tmp_path / "home/private/vault")


@mac
def test_a_wide_named_folder_does_not_open_the_keys_in_it(tmp_path):
    key, own = tmp_path / "home/.config/gh/hosts.yml", tmp_path / "home/.config/app"
    own.mkdir(parents=True)
    key.parent.mkdir()
    key.write_text("synthetic")
    keep = {"keep": [(tmp_path / "home/.config").resolve()]}
    assert inside(tmp_path, "/bin/sh", "-c", f"echo x > '{own}/state' && cat '{own}/state'", **keep).stdout == "x\n"
    assert "synthetic" not in inside(tmp_path, "/bin/cat", str(key), **keep).stdout
    hermes = tmp_path / "home/.hermes"
    hermes.mkdir()
    (hermes / ".env").write_text("synthetic")
    assert inside(tmp_path, "/bin/cat", str(hermes / ".env"), keep=[hermes.resolve()]).stdout == "synthetic"


@mac
def test_other_letters_name_the_same_folder(tmp_path):
    home, other = tmp_path / "home", tmp_path / "HOME"
    key = home / ".config/gh/hosts.yml"
    key.parent.mkdir(parents=True)
    key.write_text("synthetic")
    (home / "vault").mkdir()
    if not other.exists():
        pytest.skip("This disk tells the letters apart")
    with pytest.raises(Refusal):
        contain.narrow([other], home, home / "vault")
    keep = contain.narrow([home / ".CONFIG"], home, home / "vault")
    assert "synthetic" not in inside(tmp_path, "/bin/cat", str(key), keep=keep).stdout


@mac
def test_a_folder_that_cannot_be_checked_is_not_opened(tmp_path):
    folder = tmp_path / "home/.config"
    folder.mkdir(parents=True)
    folder.chmod(0o311)
    try:
        with pytest.raises(Refusal, match="cannot open this folder"):
            contain.narrow([folder], tmp_path / "home", tmp_path / "work")
    finally:
        folder.chmod(0o755)


@mac
def test_a_linked_program_folder_opens_when_it_is_named(tmp_path):
    real = tmp_path / "dotfiles/hermes"
    real.mkdir(parents=True)
    (real / ".env").write_text("synthetic")
    (tmp_path / "home").mkdir()
    (tmp_path / "home/.hermes").symlink_to(real)
    keep = contain.narrow([tmp_path / "home/.hermes"], tmp_path / "home", tmp_path / "work")
    assert inside(tmp_path, "/bin/cat", str(real / ".env"), keep=keep).stdout == "synthetic"


@mac
def test_keys_behind_a_link_stay_unread(tmp_path):
    real = tmp_path / "dotfiles/aws"
    real.mkdir(parents=True)
    (real / "credentials").write_text("synthetic")
    (tmp_path / "home").mkdir()
    (tmp_path / "home/.aws").symlink_to(real)
    for path in (tmp_path / "home/.aws/credentials", real / "credentials"):
        assert "synthetic" not in inside(tmp_path, "/bin/cat", str(path)).stdout


@pytest.mark.parametrize("log", [lambda *a: subprocess.CompletedProcess([], 1, "", ""), lambda *a: (_ for _ in ()).throw(subprocess.TimeoutExpired("log", 60))])
def test_an_unreadable_system_log_is_never_shown_as_nothing_stopped(monkeypatch, log):
    monkeypatch.setattr(contain, "_log", log)
    with pytest.raises(Refusal, match="could not read what macOS stopped"):
        contain.stopped("xova-test", 0)


@mac
def test_ctrl_c_ends_the_program_and_still_records(tmp_path, monkeypatch):
    """Ctrl-C reaches XOVA and the program together, as in a terminal."""
    import os
    import signal
    import threading
    from types import SimpleNamespace

    class Vault:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def exclusive(self): return self
    client = SimpleNamespace(poll=lambda: None, cached=lambda: {"policy": {"mode": "govern"}}, scope=SimpleNamespace(directory=tmp_path))
    kept = []
    monkeypatch.setattr(contain, "Vault", Vault)
    monkeypatch.setattr(contain, "Client", lambda vault: client)
    monkeypatch.setattr(contain, "stopped", lambda *a: [("file-write-create", "/somewhere")])
    monkeypatch.setattr(contain, "Gateway", lambda *a, **k: SimpleNamespace(dispatch=lambda *a, **k: kept.append(k["extra"]) or {"status": "blocked"}))
    before = signal.getsignal(signal.SIGINT)
    (tmp_path / "vault").mkdir()

    def press():
        for _ in range(100):
            if (tmp_path / "ready").exists():
                break
            threading.Event().wait(.05)
        os.kill(os.getpid(), signal.SIGINT)
        (tmp_path / "go").touch()
    threading.Thread(target=press).start()
    script = "touch ready; n=0; while [ ! -e go ] && [ $n -lt 100 ]; do sleep .05; n=$((n+1)); done; kill -INT $$"
    monkeypatch.chdir(tmp_path)
    assert contain.run(tmp_path / "vault", True, "app", ["/bin/sh", "-c", script]) != 0, "The program itself still ends on Ctrl-C"
    assert kept == [["app", "file-write-create", "/somewhere"]] and signal.getsignal(signal.SIGINT) is before


@mac
def test_the_docker_door_is_closed(tmp_path):
    import os
    import socket
    folder = tempfile.mkdtemp(dir="/tmp")  # A socket path must be short.
    try:
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(folder + "/docker.sock")
            server.listen()
            reach = f"import socket; socket.socket(socket.AF_UNIX).connect({folder + '/docker.sock'!r})"
            for offline in (False, True):
                assert "Operation not permitted" in inside(tmp_path, sys.executable, "-c", reach, offline=offline).stderr
    finally:
        os.unlink(folder + "/docker.sock")
        os.rmdir(folder)
