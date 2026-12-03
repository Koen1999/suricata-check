import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
import suricata_check
from suricata_check.utils.checker_typing import (
    Issue,
    OutputReport,
    OutputSummary,
    RuleReport,
)
from suricata_check.utils.rule import Rule

_RULE = 'alert tcp 1.1.1.1 80 -> 2.2.2.2 443 (msg:"Test"; sid:100;)'


def _report(line_begin=None, line_end=None) -> RuleReport:
    rule = Rule(_RULE)
    return RuleReport(rule=rule, line_begin=line_begin, line_end=line_end)


@pytest.mark.parametrize(
    ("line_begin", "line_end", "expected"),
    [
        (None, None, None),
        (3, None, {"begin": 3}),
        (None, 5, {"end": 5}),
        (3, 5, {"begin": 3, "end": 5}),
    ],
)
def test_rule_report_to_dict_lines(line_begin, line_end, expected):
    d = _report(line_begin, line_end).to_dict()
    assert d.get("lines") == expected


def test_output_report_to_dict_includes_rules_and_summary():
    summary = OutputSummary(
        overall_summary={"Total Issues": 1},
        issues_by_group={"M": 1},
        issues_by_type={"M": {"M000": 1}},
    )
    report = OutputReport(rules=[_report(1, 2)], summary=summary)

    d = report.to_dict()

    assert d["rules"] == [_report(1, 2).to_dict()]
    assert d["summary"] == {
        "overall_summary": {"Total Issues": 1},
        "issues_by_group": {"M": 1},
        "issues_by_type": {"M": {"M000": 1}},
    }
    assert "summary" not in OutputReport().to_dict()


def test_rule_report_sets_the_rule_of_its_issues():
    report = _report()
    other = Rule(_RULE.replace("sid:100", "sid:101"))
    assert other is not None

    report.add_issue(Issue(code="S300", message="m"))
    report.add_issues([Issue(code="S301", message="n", rule=report.rule)])
    with pytest.raises(ValueError, match="different rule"):
        report.add_issue(Issue(code="S302", message="o", rule=other))

    assert [issue.rule for issue in report.issues] == [report.rule, report.rule]


def test_checkers_set_the_rule_of_their_issues():
    rule = Rule(_RULE)

    report = suricata_check.analyze_rule(rule)

    assert report.issues
    assert all(issue.rule is rule for issue in report.issues)


def __main__():
    pytest.main()


if __name__ == "__main__":
    __main__()
