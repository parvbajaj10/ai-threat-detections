import pytest

from aidetect import condition


def ev(expr, ids, matches):
    return condition.evaluate(condition.parse(expr, ids), matches)


def test_basic_boolean():
    ids = ["a", "b", "c"]
    assert ev("a and b", ids, {"a": True, "b": True})
    assert not ev("a and b", ids, {"a": True, "b": False})
    assert ev("a or b", ids, {"a": False, "b": True})
    assert ev("a and not b", ids, {"a": True, "b": False})
    assert not ev("a and not b", ids, {"a": True, "b": True})


def test_precedence_and_parens():
    ids = ["a", "b", "c"]
    assert ev("a or b and c", ids, {"a": True, "b": False, "c": False})      # and binds tighter
    assert not ev("(a or b) and c", ids, {"a": True, "b": False, "c": False})


def test_aggregates():
    ids = ["sel_x", "sel_y", "filter"]
    assert ev("all of sel_*", ids, {"sel_x": True, "sel_y": True})
    assert not ev("all of sel_*", ids, {"sel_x": True, "sel_y": False})
    assert ev("1 of sel_*", ids, {"sel_x": False, "sel_y": True})
    assert ev("all of them", ids, {"sel_x": True, "sel_y": True, "filter": True})


def test_undefined_identifier_rejected():
    with pytest.raises(condition.ConditionError):
        condition.parse("a and missing", ["a"])


def test_empty_aggregate_rejected():
    with pytest.raises(condition.ConditionError):
        condition.parse("all of nothing_*", ["sel_a"])
