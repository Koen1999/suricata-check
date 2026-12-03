"""`PcreChecker`."""

import logging
from types import MappingProxyType

from suricata_check.checkers.interface import CheckerInterface
from suricata_check.utils.checker import (
    is_rule_option_equal_to_regex,
    is_rule_option_set,
)
from suricata_check.utils.checker_typing import ISSUES_TYPE
from suricata_check.utils.regex_provider import get_regex_provider
from suricata_check.utils.rule import Rule

__all__ = [
    "PcreChecker",
]

_regex_provider = get_regex_provider()

_S601_REGEX = _regex_provider.compile(
    r"^.*(\.\*).*$",
    _regex_provider.IGNORECASE,
)


class PcreChecker(CheckerInterface):
    """The `PcreChecker` contains several checks for Suricata PCRE options.

    Codes S600-610 report on unrecommended usages of `pcre`
    """

    codes = MappingProxyType(
        {"S600": {"severity": logging.INFO}, "S601": {"severity": logging.INFO}},
    )

    def _check_rule(
        self: "PcreChecker",
        rule: Rule,
    ) -> ISSUES_TYPE:
        issues: ISSUES_TYPE = []

        if is_rule_option_set(rule, "pcre") and not is_rule_option_set(rule, "content"):
            issues.append(
                self._create_issue(
                    rule=rule,
                    code="S600",
                    message="""\
The rule uses the `pcre` option but has no `content` option set.
Consider using the content option atleast once to anchor and improve runtime performance.\
""",
                ),
            )

        if is_rule_option_set(rule, "pcre") and is_rule_option_equal_to_regex(
            rule,
            "pcre",
            _S601_REGEX,
        ):
            issues.append(
                self._create_issue(
                    rule=rule,
                    code="S601",
                    message="""\
The rule uses the `pcre` with an unlimited inspection depth.
Consider limiting the inspection depth to improve runtime performance.\
""",
                ),
            )

        return issues
