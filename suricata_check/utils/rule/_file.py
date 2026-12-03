"""Reading rules files. This module is private; import its contents from `suricata_check.utils.rule`."""

from __future__ import annotations

import io
import logging
import os
from typing import TYPE_CHECKING, NamedTuple

from suricata_check.utils.rule.rule import ParsingError, Rule

if TYPE_CHECKING:
    from collections.abc import Iterator

__all__ = [
    "ParsedRule",
    "parse_rules_file",
]

_logger = logging.getLogger(__name__)


class ParsedRule(NamedTuple):
    """A rule read from a rules file, with its first and last line numbers, counting from 1."""

    rule: Rule
    line_begin: int
    line_end: int


def parse_rules_file(
    path: str,
    *,
    include_disabled: bool = True,
    encoding: str = "utf-8",
) -> Iterator[ParsedRule]:
    """Yields the rules in the rules file at `path`, in file order.

    Lines ending with a backslash are joined into one rule. Text that cannot be parsed is
    logged and skipped. Rules are not validated, see `suricata_check.utils.regex.is_valid_rule`.

    :param path: The path of the rules file
    :param include_disabled: Whether disabled rules are returned
    :param encoding: The encoding of the file. A byte order mark is ignored.
    :returns: An iterator over the rules in the file
    :raises OSError: When the file cannot be read
    :raises UnicodeDecodeError: When the file holds bytes that are not valid in `encoding`
    :raises LookupError: When `encoding` is unknown
    """
    with open(
        os.path.normpath(path),
        buffering=io.DEFAULT_BUFFER_SIZE,
        encoding=encoding,
    ) as rules_fh:
        collected_multiline_parts: str | None = None
        multiline_begin_number: int | None = None

        for number, raw_line in enumerate(rules_fh, start=1):
            line = raw_line.removeprefix("\ufeff") if number == 1 else raw_line

            # First work on collecting multiline rules
            if line.rstrip("\r\n").endswith("\\"):
                multiline_part = line.rstrip("\r\n")[:-1]

                if collected_multiline_parts is None:
                    collected_multiline_parts = multiline_part
                    multiline_begin_number = number
                else:
                    collected_multiline_parts += multiline_part.lstrip()

                continue

            # Process final part of multiline rule if one is being collected
            if collected_multiline_parts is not None:
                collected_multiline_parts += line.lstrip()

                rule_text = collected_multiline_parts.strip()
                rule_begin_number = multiline_begin_number or number

                collected_multiline_parts = None
                multiline_begin_number = None
            # If no multiline rule is being collected process as a potential single line rule
            else:
                if len(line.strip()) == 0:
                    continue

                rule_text = line.strip()
                rule_begin_number = number

            if rule_text.startswith("#") and not include_disabled:
                continue

            rule = _parse_rule(rule_text, number)
            if rule is not None:
                yield ParsedRule(rule, rule_begin_number, number)


def _parse_rule(text: str, number: int) -> Rule | None:
    """Returns the rule parsed from `text`, or None after logging why it cannot be parsed.

    :param text: The text of the rule, without surrounding whitespace
    :param number: The line number to report in the log
    """
    try:
        return Rule(text)
    except ParsingError as e:
        if text.startswith("#"):
            _logger.warning("Ignoring comment on line %i: %s", number, text)
        else:
            _logger.error("Error parsing rule on line %i: %s (%s)", number, text, e)

        return None
