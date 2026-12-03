"""The `suricata_check.typing` module contains all types used by the `suricata-check` package."""

import hashlib
import json
from collections.abc import MutableMapping, MutableSequence
from dataclasses import asdict, dataclass, field, replace
from typing import (
    TYPE_CHECKING,
    Any,
    Optional,
)

if TYPE_CHECKING:
    from suricata_check.utils.rule import Rule

__all__ = [
    "EXTENSIVE_SUMMARY_TYPE",
    "ISSUES_TYPE",
    "RULE_REPORTS_TYPE",
    "RULE_SUMMARY_TYPE",
    "SIMPLE_SUMMARY_TYPE",
    "InvalidRuleError",
    "Issue",
    "OutputReport",
    "OutputSummary",
    "RuleReport",
]


class InvalidRuleError(RuntimeError):
    """Raised when an invalid rule is detected.

    Note that some rules may be invalid due to not following the Suricata rule syntax.
    Rules following the syntax, but considered invalid by Suricata due to missing options need not raise this error.
    Rules for which this error is not raised are not neccessarily syntactically correct but can be processed by suricata-check.
    """

    def __init__(self: "InvalidRuleError", message: str) -> None:
        """Initializes the `InvalidRuleError` with the raw rule as message."""
        super().__init__(message)


@dataclass(frozen=True)
class Issue:
    """The `Issue` dataclass represents a single issue found in a rule.

    Issues are immutable and hashable. Checkers create them with `CheckerInterface._create_issue`.
    """

    code: str
    message: str
    severity: Optional[int] = None
    checker: Optional[str] = None
    rule: Optional["Rule"] = field(default=None, compare=False, repr=False)
    """The rule the issue was found in."""

    def to_dict(self: "Issue") -> dict[str, str]:
        """Returns the Issue represented as a dictionary."""
        d = {
            "code": self.code,
            "message": self.message,
        }

        if self.checker is not None:
            d["checker"] = self.checker

        return d

    @property
    def hash(self: "Issue") -> int:
        """Returns a fingerprint of the issue, from its code, its checker and the `gid:sid` of its rule.

        Unlike the built-in `hash`, it is stable across processes and rule edits, so it identifies
        the issue across runs and ruleset versions. For a rule without a `sid`, see `Rule.hash`.
        """
        key = json.dumps([self.code, self.checker, self.__rule_key()])
        digest = hashlib.blake2b(key.encode("utf-8")).digest()
        return int.from_bytes(digest, "big")

    def __rule_key(self: "Issue") -> Optional[list[object]]:
        """Returns what identifies the rule of the issue in its fingerprint, see `hash`."""
        if self.rule is None:
            return None

        sids = self.rule.get_options("sid")
        if not sids:
            return ["raw", self.rule.hash]

        gids = self.rule.get_options("gid")
        gid = gids[0].value if gids else "1"
        return ["gid:sid", f"{gid}:{sids[0].value}"]

    def __repr__(self: "Issue") -> str:
        """Returns the Issue represented as a string."""
        return json.dumps(self.to_dict())


ISSUES_TYPE = MutableSequence[Issue]
"""Type representing a sequence of multiple `Issue` instances."""
SIMPLE_SUMMARY_TYPE = MutableMapping[str, int]
"""Type representing a dictionary-like object mapping a string to a number of issues."""
RULE_SUMMARY_TYPE = SIMPLE_SUMMARY_TYPE
"""Type representing a dictionary-like object mapping a string to a number of issues."""
EXTENSIVE_SUMMARY_TYPE = MutableMapping[str, SIMPLE_SUMMARY_TYPE]
"""Type representing a dictionary-like object mapping a string to a `SIMPLE_SUMMARY_TYPE`."""


@dataclass
class RuleReport:
    """The `RuleReport` dataclass represents a rule, together with information on its location and detected issues."""

    rule: "Rule"
    summary: Optional[RULE_SUMMARY_TYPE] = None
    line_begin: Optional[int] = None
    line_end: Optional[int] = None
    suppressed_issues: int = 0

    _issues: ISSUES_TYPE = field(default_factory=list, init=False)

    @property
    def issues(self: "RuleReport") -> ISSUES_TYPE:
        """List of issues found in the rule."""
        return self._issues

    def add_issue(self: "RuleReport", issue: Issue) -> None:
        """Adds an issue to the report, as a copy with the rule of the report when it has none.

        :raises ValueError: When the issue is on a different rule than the report
        """
        if issue.rule is None:
            issue = replace(issue, rule=self.rule)
        elif issue.rule != self.rule:
            raise ValueError(
                "Cannot add an issue on a rule to a report on a different rule.",
            )
        self._issues.append(issue)

    def add_issues(self: "RuleReport", issues: ISSUES_TYPE) -> None:
        """Adds issues to the report, as copies with the rule of the report when they have none."""
        for issue in issues:
            self.add_issue(issue)

    def to_dict(self: "RuleReport") -> dict[str, Any]:
        """Returns the RuleReport represented as a dictionary."""
        d: dict[str, Any] = {
            "rule": self.rule.raw,
            "issues": [issue.to_dict() for issue in self.issues],
        }

        if self.summary is not None:
            d["summary"] = self.summary

        if self.line_begin is not None or self.line_end is not None:
            d["lines"] = {}

        if self.line_begin is not None:
            d["lines"]["begin"] = self.line_begin

        if self.line_end is not None:
            d["lines"]["end"] = self.line_end

        return d

    def __repr__(self: "RuleReport") -> str:
        """Returns the RuleReport represented as a string."""
        return json.dumps(self.to_dict())


RULE_REPORTS_TYPE = MutableSequence[RuleReport]
"""Type representing a sequence of multiple `RuleReport` instances."""


@dataclass
class OutputSummary:
    """The `OutputSummary` dataclass represent a collection of summaries on the output of `suricata_check`."""

    overall_summary: SIMPLE_SUMMARY_TYPE
    issues_by_group: SIMPLE_SUMMARY_TYPE
    issues_by_type: EXTENSIVE_SUMMARY_TYPE

    def to_dict(
        self: "OutputSummary",
    ) -> dict[str, Any]:
        """Returns the OutputSummary represented as a dictionary."""
        return asdict(self)


@dataclass
class OutputReport:
    """The `OutputSummary` dataclass represent the `suricata_check`, consisting of rule reports and summaries."""

    _rules: RULE_REPORTS_TYPE = field(default_factory=list, init=False)
    summary: Optional[OutputSummary] = None

    def __init__(
        self: "OutputReport",
        rules: RULE_REPORTS_TYPE = [],
        summary: Optional[OutputSummary] = None,
    ) -> None:
        """Initialized the `OutputReport`, optionally with a list of rules and/or a summary."""
        self._rules = []
        for rule in rules:
            self.add_rule(rule)
        self.summary = summary
        super().__init__()

    @property
    def rules(self: "OutputReport") -> RULE_REPORTS_TYPE:
        """List of rules contained in the report."""
        return self._rules

    def add_rule(self: "OutputReport", rule_report: RuleReport) -> None:
        """Adds an rule to the report."""
        self._rules.append(rule_report)

    def to_dict(self: "OutputReport") -> dict[str, Any]:
        """Returns the OutputReport represented as a dictionary."""
        d: dict[str, Any] = {
            "rules": [rule.to_dict() for rule in self.rules],
        }

        if self.summary is not None:
            d["summary"] = self.summary.to_dict()

        return d
