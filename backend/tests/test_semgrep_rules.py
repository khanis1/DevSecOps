from pathlib import Path
import app.scanners as scanners


def test_semgrep_includes_builtin_security_rules(tmp_path, monkeypatch):
    captured = {}

    def fake_run(scanner, command, root, *args, **kwargs):
        captured["command"] = command
        return {"results": []}, "", 0.1

    monkeypatch.setattr(scanners, "_run_json", fake_run)
    result = scanners.run_semgrep(tmp_path)
    assert result.status == "completed"
    command = captured["command"]
    assert "--metrics=off" in command
    assert str(Path(scanners.__file__).resolve().parent.parent / "rules" / "semgrep" / "sentinel-python.yml") in command
