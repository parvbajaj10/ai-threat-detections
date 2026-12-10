import json
from pathlib import Path

from aidetect.cli import main

RULES = str(Path(__file__).resolve().parent.parent / "rules")


def test_validate_and_test_commands(capsys):
    assert main(["validate", "--rules", RULES]) == 0
    assert main(["test", "--rules", RULES]) == 0
    capsys.readouterr()


def test_scan_jsonl(tmp_path, capsys):
    log = tmp_path / "events.jsonl"
    log.write_text("\n".join([
        json.dumps({"event_type": "tool_call", "tool": {"name": "fetch", "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}}}),
        json.dumps({"event_type": "completion", "output": "the weather is fine"}),
        json.dumps({"event_type": "model_load", "loader": "torch.load", "path": "m.pt"}),
    ]))
    rc = main(["scan", str(log), "--rules", RULES])
    out = capsys.readouterr().out
    hits = [json.loads(line) for line in out.splitlines() if line.strip()]
    titles = {h["rule"] for h in hits}
    assert any("metadata" in t for t in titles)
    assert any("deserialization" in t for t in titles)
    assert rc == 0


def test_scan_fail_on_match(tmp_path, capsys):
    log = tmp_path / "e.jsonl"
    log.write_text(json.dumps({"event_type": "model_load", "trust_remote_code": True}))
    assert main(["scan", str(log), "--rules", RULES, "--fail-on-match"]) == 1
    capsys.readouterr()
