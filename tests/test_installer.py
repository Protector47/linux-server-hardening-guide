import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "examples" / "install-baseline.sh"


def run(*args):
    return subprocess.run(["bash", str(SCRIPT), *map(str, args)], text=True, capture_output=True)


def test_installer_dry_run_and_repeat(tmp_path):
    assert run("--dest", tmp_path).returncode == 0
    assert list(tmp_path.iterdir()) == []

    first = run("--dest", tmp_path, "--apply")
    assert first.returncode == 0, first.stderr
    installed = sorted(p for p in tmp_path.rglob("*") if p.is_file())
    assert len(installed) == 4
    before = {p: p.stat().st_mtime_ns for p in installed}

    second = run("--dest", tmp_path, "--apply")
    assert second.returncode == 0, second.stderr
    assert second.stdout.count("unchanged:") == 4
    assert before == {p: p.stat().st_mtime_ns for p in installed}


def test_installer_conflict_writes_nothing(tmp_path):
    target = tmp_path / "etc/audit/rules.d/60-hardening.rules"
    target.parent.mkdir(parents=True)
    target.write_text("# local rules\n")
    result = run("--dest", tmp_path, "--apply")
    assert result.returncode == 1
    assert target.read_text() == "# local rules\n"
    assert not (tmp_path / "etc/ssh").exists()


def test_installer_rejects_symlink(tmp_path):
    dest = tmp_path / "dest"
    outside = tmp_path / "outside"
    dest.mkdir()
    outside.mkdir()
    (dest / "etc").symlink_to(outside, target_is_directory=True)
    result = run("--dest", dest, "--apply")
    assert result.returncode == 2
    assert list(outside.iterdir()) == []


def test_installer_rejects_relative_destination():
    assert run("--dest", "relative").returncode == 2
