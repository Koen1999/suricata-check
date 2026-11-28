"""`UnexpectedChecker`."""

import logging
from types import MappingProxyType

from suricata_check.checkers.interface import CheckerInterface
from suricata_check.utils.checker import (
    is_rule_option_set,
    is_rule_suboption_set,
)
from suricata_check.utils.checker_typing import ISSUES_TYPE
from suricata_check.utils.rule import Rule

__all__ = [
    "UnexpectedChecker",
]


class UnexpectedChecker(CheckerInterface):
    """The `UnexpectedChecker` contains several checks for unexpected Suricata behavior that users may not anticipate.

    Codes C000-C010 report on unexpected behavior.
    """

    codes = MappingProxyType(
        {
            "C000": {"severity": logging.WARNING},
        },
    )

    def _check_rule(
        self: "UnexpectedChecker",
        rule: Rule,
    ) -> ISSUES_TYPE:
        issues: ISSUES_TYPE = []

        if (
            is_rule_suboption_set(rule, "flowbits", "set")
            or is_rule_suboption_set(rule, "xbits", "set")
        ) and (is_rule_option_set(rule, "threshold")):
            issues.append(
                self._create_issue(
                    rule=rule,
                    code="C000",
                    message="""\
The rule uses the Suricata threshold option in combination with the setting of flowbits or xbits.
Note that the flowbit or xbit will be set on every match regardless of whether the threshold is reached.
Consider removing the `threshold` option from the rule to prevent confusion.\
""",
                ),
            )

        return issues
