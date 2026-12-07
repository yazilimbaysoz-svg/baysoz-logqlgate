import json
import subprocess
import sys
from pathlib import Path


def run(*args: str, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "baysoz_logqlgate", *args],
        text=True,
        capture_output=True,
        cwd=cwd,
        check=False,
    )


def test_version():
    r = run("--version")
    assert r.returncode == 0
    assert "baysoz-logqlgate" in r.stdout
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_help():
    r = run("--help")
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout
    assert "check" in r.stdout


def test_rules_json():
    r = run("rules", "--format", "json")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["vendor"] == "Baysöz Labs"
    assert data["contact"] == "baysozlabs@proton.me"
    ids = {x["id"] for x in data["rules"]}
    assert "LGQ001" in ids
    assert "LGQ007" in ids


def test_check_text(tmp_path: Path):
    p = tmp_path / "q.logql"
    p.write_text('sum(rate({job="api"} |= "err" [5m]))\n', encoding="utf-8")
    r = run("check", str(p))
    assert r.returncode == 0
    assert "OK" in r.stdout
    assert "Summary:" in r.stdout


def test_check_json_and_fail_on_error(tmp_path: Path):
    p = tmp_path / "bad.logql"
    p.write_text('rate({app="api"})\n', encoding="utf-8")
    r = run("check", "--format", "json", str(p))
    assert r.returncode == 1
    data = json.loads(r.stdout)
    assert data["tool"]["vendor"] == "Baysöz Labs"
    assert data["summary"]["errors"] >= 1


def test_check_sarif(tmp_path: Path):
    p = tmp_path / "bad.logql"
    p.write_text('{}\n', encoding="utf-8")
    r = run("check", "--format", "sarif", str(p))
    assert r.returncode == 1
    data = json.loads(r.stdout)
    assert data["version"] == "2.1.0"
    run0 = data["runs"][0]
    assert run0["tool"]["driver"]["name"] == "baysoz-logqlgate"
    assert run0["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run0["tool"]["driver"]["properties"]["contact"] == "baysozlabs@proton.me"
    assert len(run0["results"]) >= 1


def test_parse_expr_json():
    r = run("parse", "--expr", 'sum(rate({app="api"}[5m]))', "--format", "json")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["parsed"] is True
    assert data["vendor"] == "Baysöz Labs"
    assert data["query"]["kind"] == "metric"


def test_check_missing_file():
    r = run("check", "nope.logql")
    assert r.returncode == 2
    assert "file not found" in r.stderr
