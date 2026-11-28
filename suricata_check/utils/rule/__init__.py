"""Module replacing idstools.rule and providing limited but similar functionality.

This package is inspired by the Python idstools package. (https://github.com/jasonish/py-idstools)
"""

from suricata_check.utils.rule._file import (
    ParsedRule,
    parse_rules_file,
)
from suricata_check.utils.rule._option import (
    NestedOptionName,
    NestedRuleOption,
    OptionPosition,
    RuleOption,
    create_option,
)
from suricata_check.utils.rule.rule import (
    NotARuleError,
    ParsingError,
    Rule,
)

__all__ = [
    "NestedOptionName",
    "NestedRuleOption",
    "NotARuleError",
    "OptionPosition",
    "ParsedRule",
    "ParsingError",
    "Rule",
    "RuleOption",
    "create_option",
    "parse_rules_file",
]
