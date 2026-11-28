"""Module replacing idstools.rule and providing limited but similar functionality.

This module is inspired by and originally used the same interface Python
idstools package. (https://github.com/jasonish/py-idstools)
"""

from __future__ import annotations

import hashlib
import warnings
from dataclasses import dataclass, field
from typing import overload

from suricata_check.utils.regex_provider import get_regex_provider
from suricata_check.utils.rule._constants import HEADER_FIELDS, SURICATA_ACTIONS
from suricata_check.utils.rule._option import (
    NESTED_OPTION_NAMES,
    NestedOptionName,
    NestedRuleOption,
    OptionPosition,
    RuleOption,
    add_suboption_to,
    create_option,
    move_suboption_of,
    option_from_raw,
    option_in_rule,
    remove_suboption_from,
    update_suboption_of,
)
from suricata_check.utils.rule._spans import Span, SpanList

__all__ = [
    "NotARuleError",
    "ParsingError",
    "Rule",
]


_regex_provider = get_regex_provider()


# The `#` markers of a disabled rule, the header up to the whitespace before
# the `(`, and the text between the parentheses, with optional whitespace
# around the rule.
_RULE_PATTERN = _regex_provider.compile(
    r"^\s*(?P<marker>#[\s#]*)?(?P<header>[^()\s][^()]*?)\s*\((?P<options>.*)\)\s*$",
)

# One option: escaped characters or anything but `;` and `\`, then the
# terminating `;` (absent for a last option without one) and the whitespace
# and stray `;` up to the next option.
_OPTION_PATTERN = _regex_provider.compile(r"\s*(?P<text>(?:\\.?|[^;\\])+)[;\s]*")


class ParsingError(RuntimeError, ValueError):
    """Raised when text cannot be parsed as a rule, or an edit gives text that cannot be.

    The message gives the reason, such as `The header has 6 fields, expected 7`.
    """


class NotARuleError(ParsingError):
    """Raised by `Rule` for text that is not shaped like a rule at all, such as a comment."""


def _split_header(text: str) -> tuple[str, ...] | None:
    """Splits header text into its whitespace-separated tokens.

    Whitespace inside square brackets does not separate tokens, so address and
    port groups such as `[10.0.0.0/8, 192.168.0.0/16]` form a single token, as
    they do in Suricata. Returns None when the brackets are unbalanced.
    """
    tokens: list[str] = []
    current: list[str] = []
    depth = 0

    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth < 0:
                return None

        if ch.isspace() and depth == 0:
            if current:
                tokens.append("".join(current))
                current = []
        else:
            current.append(ch)

    if depth != 0:
        return None

    if current:
        tokens.append("".join(current))

    return tuple(tokens)


def _scan_options(
    raw: str,
    region: tuple[int, int],
) -> tuple[RuleOption, ...]:
    """Scans the options in `raw[region[0]:region[1]]`, with their positions.

    :raises ParsingError: When an option has no name, as in `:x;`
    """
    options: list[RuleOption] = []

    for m in _OPTION_PATTERN.finditer(raw, *region):
        text = m.group("text").rstrip()
        if not text:
            # Only whitespace before a `;`, as in `( ;sid:1;)`.
            continue

        try:
            option = option_from_raw(text)
        except ValueError as e:
            msg = f"Option without a name: {text!r}"
            raise ParsingError(msg) from e

        start = m.start("text")
        position = OptionPosition(len(options), start, start + len(text), m.end())
        options.append(option_in_rule(option, text, position))

    return tuple(options)


@dataclass(frozen=True)
class Rule:
    """Class representing a rule.

    An immutable rule, created from rule text with `Rule(raw)`. `raw` is the single source of
    truth for every other attribute. Edit methods return a new `Rule` and keep the formatting
    of the parts that are not edited. Option values are not checked; use
    `suricata_check.utils.regex.is_valid_rule` to check the Suricata rule syntax.

    :raises NotARuleError: When the text is not shaped like a rule, such as a comment
    :raises ParsingError: When the header is invalid or an option has no name
    """

    raw: str
    original_raw: str = field(init=False, compare=False, repr=False)
    """The text that the rule was first parsed from, before any edit.

    It is `raw` for a rule made with `Rule(raw)`, and a rule
    derived from it by an edit keeps it.
    """

    # The fields below are derived from `raw` by `__post_init__`.
    header: str = field(init=False, repr=False, compare=False)
    """The header text, such as `alert tcp any any -> any any`."""
    _header_options: tuple[str, ...] = field(init=False, repr=False, compare=False)
    _body_options: tuple[RuleOption, ...] = field(init=False, repr=False, compare=False)
    _marker: tuple[int, int] = field(init=False, repr=False, compare=False)
    """The `(start, end)` of the `#` markers, an empty span at the header when enabled."""
    _body_region: tuple[int, int] = field(init=False, repr=False, compare=False)
    """The `(start, end)` of the text between the parentheses."""

    def __post_init__(self) -> None:
        """Parses `raw`, raising a `ParsingError` with the reason when it cannot be parsed."""
        m = _RULE_PATTERN.match(self.raw)
        if m is None:
            msg = "Not shaped like a rule: expected a header followed by options in parentheses"
            raise NotARuleError(msg)

        header = m.group("header")
        fields = _split_header(header)
        if fields is None:
            msg = "The header has unbalanced square brackets"
            raise ParsingError(msg)
        if len(fields) != len(HEADER_FIELDS):
            msg = f"The header has {len(fields)} fields, expected {len(HEADER_FIELDS)}"
            raise ParsingError(msg)
        if fields[0] not in SURICATA_ACTIONS:
            msg = f"Unknown action {fields[0]!r}, expected one of {', '.join(SURICATA_ACTIONS)}"
            raise ParsingError(msg)

        region = m.span("options")
        marker = (
            m.span("marker")
            if m.group("marker") is not None
            else (m.start("header"), m.start("header"))
        )

        object.__setattr__(self, "original_raw", self.raw)
        object.__setattr__(self, "header", header)
        object.__setattr__(self, "_header_options", fields)
        object.__setattr__(self, "_body_options", _scan_options(self.raw, region))
        object.__setattr__(self, "_marker", marker)
        object.__setattr__(self, "_body_region", region)

    @property
    def enabled(self) -> bool:
        """Returns whether the rule is enabled, i.e. not commented out with a `#`."""
        start, end = self._marker

        return start == end

    @property
    def body(self) -> str:
        """Returns the body text, the options in parentheses, such as `(msg:"x"; sid:1;)`."""
        start, end = self._body_region

        return self.raw[start - 1 : end + 1]

    @property
    def action(self) -> str:
        """Returns the action of the rule, such as `alert`."""
        return self._header_options[0]

    @property
    def proto(self) -> str:
        """Returns the protocol of the rule, such as `tcp`."""
        return self._header_options[1]

    @property
    def source_addr(self) -> str:
        """Returns the source address of the rule."""
        return self._header_options[2]

    @property
    def source_port(self) -> str:
        """Returns the source port of the rule."""
        return self._header_options[3]

    @property
    def direction(self) -> str:
        """Returns the direction of the rule, such as `->`."""
        return self._header_options[4]

    @property
    def dest_addr(self) -> str:
        """Returns the destination address of the rule."""
        return self._header_options[5]

    @property
    def dest_port(self) -> str:
        """Returns the destination port of the rule."""
        return self._header_options[6]

    @property
    def options(self) -> tuple[RuleOption, ...]:
        """Returns the options of the rule, in rule order."""
        return self._body_options

    @property
    def modified(self) -> bool:
        """Returns whether `raw` differs from `original_raw`."""
        return self.raw != self.original_raw

    @property
    def hash(self) -> int:
        """Returns a hash of `raw` that is the same in every Python process.

        It is the BLAKE2b digest of `raw`, at its default size of 64 bytes,
        read as a big-endian integer. Unlike the built-in `hash`, it can be
        compared across runs, so it identifies the rule in reports such as
        the fingerprint of an issue, see
        `suricata_check.utils.checker_typing.Issue.hash`.
        """
        digest = hashlib.blake2b(self.raw.encode("utf-8")).digest()

        return int.from_bytes(digest, "big")

    def set_enabled(self, enabled: bool) -> Rule:
        """Returns a new rule with its enabled state set to `enabled`.

        Enabling a disabled rule removes its `#` markers and the whitespace
        after them, and disabling an enabled rule inserts a `#` and a space
        before its header. Returns the rule itself when it already has the
        requested state.
        """
        if enabled == self.enabled:
            return self

        if enabled:
            return self._splice(*self._marker, "", self.options)

        start, _ = self._marker

        return self._splice(start, start, "# ", self.options)

    def _splice(
        self,
        start: int,
        end: int,
        text: str,
        options: tuple[RuleOption, ...],
    ) -> Rule:
        """Returns a new rule with `raw[start:end]` replaced by `text`, holding `options`.

        :raises ParsingError: When the new text cannot be parsed as a rule
        :raises ValueError: When the options of the new text are not `options`
        """
        return self._derive(f"{self.raw[:start]}{text}{self.raw[end:]}", options)

    def _derive(self, raw: str, options: tuple[RuleOption, ...]) -> Rule:
        """Returns a new rule with `raw` as its text, holding the intended `options`.

        :raises ParsingError: When `raw` cannot be parsed as a rule
        :raises ValueError: When the options of `raw` are not `options`
        """
        try:
            rule = Rule(raw)
        except ParsingError as e:
            msg = f"The edited rule is invalid ({e}): {raw}"
            raise ParsingError(msg) from e

        intended = tuple(option.raw for option in options)
        if tuple(option.raw for option in rule.options) != intended:
            msg = (
                f"The edited rule does not read back as the options {intended!r}: {raw}"
            )
            raise ValueError(msg)

        held = tuple(
            option_in_rule(parsed, option.original_raw, parsed.position)
            for option, parsed in zip(options, rule.options, strict=True)
        )
        object.__setattr__(rule, "original_raw", self.original_raw)
        object.__setattr__(rule, "_body_options", held)

        return rule

    def _insert_at(self, index: int, option: RuleOption) -> Rule:
        """Returns a new rule with `option` inserted at `index`."""
        if not 0 <= index <= len(self.options):
            msg = f"Cannot insert an option at index {index} of rule: {self.raw}"
            raise ValueError(msg)

        options = (
            *self.options[:index],
            option_in_rule(option, None, None),
            *self.options[index:],
        )
        # The `;` after an option is part of the separator, see `_items`, but a
        # rule without options has no separator, so the option gets its own.
        text = option.raw if self.options else f"{option.raw};"
        raw = self._items.insert(index, text, "; ")

        return self._derive(raw, options)

    @property
    def _items(self) -> SpanList:
        """Returns the options as items, each up to but not including its `;`.

        An item is the option text and the whitespace up to its `;`, or only
        the option text for a last option without a `;`. The `;` is part of
        the separator to the next option, or of the text after the last
        option, so it stays where it is when an option is inserted, removed
        or moved: the last option of a rule keeps its `;`, or lack of one. All
        items are held by the text between the parentheses.
        """
        spans: list[Span] = []
        for option in self.options:
            position = option.position
            assert position is not None
            terminator = self.raw.find(";", position.stop, position.end)
            spans.append(
                (position.start, position.stop if terminator == -1 else terminator),
            )
        return SpanList(self.raw, tuple(spans), self._body_region)

    def _index_of(self, old: RuleOption) -> int:
        """Returns the index in `options` of the option `old`.

        :raises ValueError: When `old` is not taken from this rule, or is held by no rule and
            does not equal exactly one option
        """
        position = old.position
        if position is not None:
            if (
                0 <= position.index < len(self.options)
                and self.options[position.index] is old
            ):
                return position.index
            msg = (
                f"Option '{old.raw}' was taken from another rule or from an "
                "earlier version of this rule, take it from `rule.options` or "
                f"`rule.get_options(...)` of this rule: {self.raw}"
            )
            raise ValueError(msg)

        indices = [i for i, option in enumerate(self.options) if option == old]
        if not indices:
            msg = f"Option '{old.raw}' not found in rule: {self.raw}"
            raise ValueError(msg)
        if len(indices) > 1:
            msg = (
                f"Rule has {len(indices)} options equal to '{old.raw}', pass the "
                "option taken from this rule, from `rule.options` or "
                f"`rule.get_options(...)`, to choose one: {self.raw}"
            )
            raise ValueError(msg)

        return indices[0]

    def replace_option(self, old: RuleOption, option: RuleOption) -> Rule:
        """Returns a new rule with the option `old` replaced by `option`.

        Pass an option taken from this rule, or an option held by no rule that equals exactly
        one option of this rule. The new option takes over the `original_raw` of the old one.

        :raises ValueError: When `old` cannot be found, or the new rule does not read back as its options
        """
        return self._replace_at(self._index_of(old), option)

    def _replace_at(self, index: int, option: RuleOption) -> Rule:
        """Returns a new rule with the option at `index` replaced by `option`.

        See `replace_option`.
        """
        current = self.options[index]
        if option.raw == current.raw:
            return self

        position = current.position
        assert position is not None
        options = (
            *self.options[:index],
            option_in_rule(option, current.original_raw, position),
            *self.options[index + 1 :],
        )

        return self._splice(position.start, position.stop, option.raw, options)

    def _remove_at(self, index: int) -> Rule:
        """Returns a new rule without the option at `index` and its `;`."""
        raw = self._items.remove(index)

        return self._derive(raw, self.options[:index] + self.options[index + 1 :])

    def _not_found(self, name: str) -> ValueError:
        """Returns the error for an option named `name` that the rule does not have."""
        return ValueError(f"Option '{name}' not found in rule: {self.raw}")

    @overload
    def get_options(self, name: NestedOptionName) -> tuple[NestedRuleOption, ...]: ...

    @overload
    def get_options(self, name: str) -> tuple[RuleOption, ...]: ...

    def get_options(self, name: str) -> tuple[RuleOption, ...]:
        """Returns every option with the given name, in rule order."""
        return tuple(option for option in self.options if option.name == name)

    def add_option(
        self,
        name: str,
        value: str | None,
        *,
        index: int | None = None,
        allow_duplicate: bool = False,
    ) -> Rule:
        """Returns a new rule with the option `name:value`, or `name` for a None value, added.

        The option is appended, or inserted before the option at `index`. Pass
        `allow_duplicate=True` to add an option equal to an existing one.

        :raises ValueError: When the option is a duplicate, `index` is out of range, or the new
            rule does not read back as its options
        """
        option = create_option(name, value)
        if not allow_duplicate and option in self.options:
            msg = f"Option '{option.raw}' already exists in rule: {self.raw}"
            raise ValueError(msg)

        return self._insert_at(len(self.options) if index is None else index, option)

    def update_option(self, name: str, value: str | None) -> Rule:
        """Returns a new rule with the value of the only option named `name` set to `value`.

        :raises ValueError: When there is not exactly one option named `name`, or the new rule
            does not read back as its options
        """
        options = self.get_options(name)
        if len(options) > 1:
            msg = (
                f"Rule has {len(options)} options named '{name}', pass the one "
                f"to update to `replace_option`: {self.raw}"
            )
            raise ValueError(msg)
        if not options:
            raise self._not_found(name)

        option = options[0]
        if option.value == value:
            return self

        assert option.position is not None
        return self._replace_at(option.position.index, create_option(name, value))

    def remove_option(self, option: str | RuleOption) -> Rule:
        """Returns a new rule without the given option, or every option with the given name.

        :raises ValueError: When there is no such option
        """
        if isinstance(option, RuleOption):
            return self._remove_at(self._index_of(option))

        indices = [i for i, o in enumerate(self.options) if o.name == option]
        if not indices:
            raise self._not_found(option)

        rule = self
        for i in reversed(indices):
            rule = rule._remove_at(i)

        return rule

    def move_option(self, option: RuleOption, new_index: int) -> Rule:
        """Returns a new rule with `option` moved to `new_index` in `options`.

        The `;` and whitespace between the options stay where they are.

        :raises ValueError: When the option cannot be found, `new_index` is out of range, or the
            new rule does not read back as its options
        """
        old_index = self._index_of(option)
        if not 0 <= new_index < len(self.options):
            msg = f"Cannot move option {old_index} to {new_index} of rule: {self.raw}"
            raise ValueError(msg)

        if old_index == new_index:
            return self

        options = list(self.options)
        options.insert(new_index, options.pop(old_index))
        raw = self._items.move(old_index, new_index)

        return self._derive(raw, tuple(options))

    def _nested(self, name: str) -> tuple[NestedRuleOption, ...]:
        """Returns the options named `name`, in rule order.

        :raises ValueError: When options named `name` have no suboptions
        """
        if name not in NESTED_OPTION_NAMES:
            msg = f"Option '{name}' has no suboptions"
            raise ValueError(msg)

        return tuple(
            option
            for option in self.options
            if option.name == name and isinstance(option, NestedRuleOption)
        )

    def _suboptions(self, name: str) -> tuple[str, ...]:
        """Returns the suboptions of every option named `name`, in rule order.

        :raises ValueError: When options named `name` have no suboptions
        """
        return tuple(key for opt in self._nested(name) for key in opt.nested_keys)

    def add_suboption(self, name: str, suboption: str) -> Rule:
        """Returns a new rule with `suboption` added to the last option named `name`.

        The option is added when the rule has none.

        :raises ValueError: When options named `name` have no suboptions, the suboption is
            already present or invalid, or the new rule does not read back as its options
        """
        options = self._nested(name)
        if suboption in self._suboptions(name):
            msg = f"Suboption '{suboption}' of option '{name}' already exists in rule: {self.raw}"
            raise ValueError(msg)

        if not options:
            empty = create_option(name)
            assert isinstance(empty, NestedRuleOption)
            return self._insert_at(
                len(self.options),
                add_suboption_to(empty, suboption),
            )

        last = options[-1]

        return self.replace_option(last, add_suboption_to(last, suboption))

    def update_suboption(self, name: str, old_value: str, new_value: str) -> Rule:
        """Returns a new rule with the first suboption equal to `old_value` replaced.

        :raises ValueError: When options named `name` have no suboptions, `old_value` is missing,
            `new_value` is already present or invalid, or the new rule does not read back as its options
        """
        option = next(
            (o for o in self._nested(name) if old_value in o.nested_keys),
            None,
        )
        if option is None:
            msg = f"Option '{name}' has no suboption '{old_value}' in rule: {self.raw}"
            raise ValueError(msg)

        if old_value == new_value:
            return self

        if new_value in self._suboptions(name):
            msg = f"Suboption '{new_value}' of option '{name}' already exists in rule: {self.raw}"
            raise ValueError(msg)

        return self.replace_option(
            option,
            update_suboption_of(option, old_value, new_value),
        )

    def remove_suboption(self, name: str, suboption: str) -> Rule:
        """Returns a new rule without any suboption equal to `suboption`.

        Options left without suboptions are removed.

        :raises ValueError: When options named `name` have no suboptions, the suboption is
            missing, or the new rule does not read back as its options
        """
        if suboption not in self._suboptions(name):
            msg = f"Suboption '{suboption}' of option '{name}' not found in rule: {self.raw}"
            raise ValueError(msg)

        rule = self
        # In reverse, so earlier indices stay valid.
        for option in reversed(self._nested(name)):
            assert option.position is not None
            if option.nested_keys:
                edited = remove_suboption_from(option, suboption)
                if edited is option:
                    continue
            else:
                warnings.warn(
                    f"Removing the empty option '{option.raw}' from rule: {self.raw}",
                    UserWarning,
                    stacklevel=2,
                )
                edited = option

            rule = rule._replace_nested_at(option.position.index, edited)

        return rule

    def _replace_nested_at(self, index: int, option: NestedRuleOption) -> Rule:
        """Returns a new rule with the option at `index` replaced, or removed when it has no suboptions."""
        if option.nested_keys:
            return self._replace_at(index, option)

        return self._remove_at(index)

    def move_suboption(self, name: str, old_index: int, new_index: int) -> Rule:
        """Returns a new rule with the suboption at `old_index` moved to `new_index`.

        The indices count the suboptions of all options named `name` in rule order, and must be
        in the same option.

        :raises ValueError: When options named `name` have no suboptions, an index is out of
            range or in another option, or the new rule does not read back as its options
        """
        positions = [
            (option, j)
            for option in self._nested(name)
            for j in range(len(option.nested_keys))
        ]
        count = len(positions)
        if not (0 <= old_index < count and 0 <= new_index < count):
            msg = (
                f"Cannot move suboption {old_index} to {new_index} "
                f"of option '{name}' in rule: {self.raw}"
            )
            raise ValueError(msg)

        if old_index == new_index:
            return self

        (option, old), (other, new) = positions[old_index], positions[new_index]
        if option is not other:
            msg = (
                f"Cannot move suboption {old_index} of option '{name}' to "
                f"{new_index}, which is in another option, in rule: {self.raw}"
            )
            raise ValueError(msg)

        return self.replace_option(option, move_suboption_of(option, old, new))

    def __str__(self) -> str:
        """Returns the rule text, which is `raw`.

        A disabled rule is written with its `#` marker, as it is in `raw`.
        """
        return self.raw
