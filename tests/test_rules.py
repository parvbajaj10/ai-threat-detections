from pathlib import Path

from aidetect.validate import validate_tree

RULES = Path(__file__).resolve().parent.parent / "rules"


def test_all_rules_valid_and_self_tests_pass():
    report = validate_tree(RULES, run_tests=True)
    assert report.errors == [], [f"{e.path}: {e.message}" for e in report.errors]
    assert report.test_failures == [], [f"{f.path}: {f.message}" for f in report.test_failures]


def test_rules_cover_all_domains():
    report = validate_tree(RULES, run_tests=False)
    products = {r["logsource"].get("product") for r in report.rules}
    assert {"llm_app", "mcp", "agent", "ml_platform"} <= products


def test_every_rule_has_true_and_false_tests():
    report = validate_tree(RULES, run_tests=False)
    for r in report.rules:
        expects = {t["expect"] for t in r.get("tests", [])}
        assert expects == {True, False}, r["title"]


def test_rule_count():
    report = validate_tree(RULES, run_tests=False)
    assert len(report.rules) >= 12


def test_duplicate_id_detected(tmp_path):
    import shutil
    (tmp_path / "a.yml").write_text((RULES / "llm_app" / "llm-output-contains-secret.yml").read_text())
    (tmp_path / "b.yml").write_text((RULES / "llm_app" / "llm-output-contains-secret.yml").read_text())
    report = validate_tree(tmp_path, run_tests=False)
    assert any("duplicate" in e.message for e in report.errors)
    shutil.rmtree(tmp_path, ignore_errors=True)
