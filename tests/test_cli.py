from typer.testing import CliRunner

from tfi import __version__
from tfi.cli import app

runner = CliRunner()


def test_help_lists_the_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("probe", "skill", "doctor", "agent"):
        assert command in result.output


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_skill_check_passes():
    result = runner.invoke(app, ["skill", "check"])
    assert result.exit_code == 0, result.output
    assert "valid" in result.output


def test_probe_outside_the_lab_is_rejected_before_docker_runs():
    result = runner.invoke(app, ["probe", "dig", "google.com"])
    assert result.exit_code == 2
    result = runner.invoke(app, ["probe", "curl", "ftp://web.tfi.test/"])
    assert result.exit_code == 2


def test_agent_rejects_an_outside_target():
    result = runner.invoke(app, ["agent", "--target", "http://example.com/"])
    assert result.exit_code == 2


def test_skill_check_saves_console_exports(tmp_path):
    stem = tmp_path / "evidence" / "skill"
    result = runner.invoke(app, ["skill", "check", "--save", str(stem)])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "evidence" / "skill.txt").read_text().count("network-fault-isolation")
    assert (tmp_path / "evidence" / "skill.svg").read_text().startswith("<svg")


def test_demo_script_parses():
    import subprocess

    from tfi import config

    script = config.repo_root() / "scripts" / "m1-demo.sh"
    assert subprocess.run(["bash", "-n", str(script)], check=False).returncode == 0
