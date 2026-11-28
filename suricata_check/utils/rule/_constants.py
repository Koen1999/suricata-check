"""Constants shared by the rule parser and `suricata_check.utils.regex`.

This module is private; its contents are not part of the public API.
"""

__all__ = [
    "HEADER_FIELDS",
    "SURICATA_ACTIONS",
]

HEADER_FIELDS = (
    "action",
    "proto",
    "source_addr",
    "source_port",
    "direction",
    "dest_addr",
    "dest_port",
)
"""The names of the header fields, in rule order.

Each is a property of `suricata_check.utils.rule.Rule` that is set on every rule.
"""

SURICATA_ACTIONS = (
    "alert",
    "pass",
    "drop",
    "reject",
    "rejectsrc",
    "rejectdst",
    "rejectboth",
)
"""The actions of a rule that Suricata accepts, as listed in the Suricata docs.

Both `suricata_check.utils.rule.Rule` and `suricata_check.utils.regex.is_valid_rule`
reject any other action.
"""
