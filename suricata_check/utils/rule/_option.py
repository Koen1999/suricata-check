"""Rule options. This module is private; import its contents from `suricata_check.utils.rule`."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property
from typing import Literal, TypeVar, get_args

from suricata_check.utils.rule._spans import SpanList

__all__ = [
    "NESTED_OPTION_NAMES",
    "NestedOptionName",
    "NestedRuleOption",
    "OptionPosition",
    "RuleOption",
    "add_suboption_to",
    "create_option",
    "move_suboption_of",
    "option_from_raw",
    "option_in_rule",
    "remove_suboption_from",
    "update_suboption_of",
]


NestedOptionName = Literal[
    "flow",
    "flowbits",
    "xbits",
    "metadata",
    "threshold",
    "detection_filter",
    "requires",
]
"""The names of the options that are a `NestedRuleOption`, as a type.

`Rule.get_options` called with one of these names as a literal is known to
return `NestedRuleOption` instances.
"""

_DEFAULT_SEPARATORS: dict[str, str] = {
    "flow": ",",
    "flowbits": ",",
    "xbits": ",",
    "metadata": ", ",
    "threshold": ", ",
    "detection_filter": ", ",
    "requires": ", ",
}
"""The text placed between the suboptions of each `NestedOptionName` when a
suboption is added to an option that has fewer than two suboptions."""

NESTED_OPTION_NAMES: frozenset[str] = frozenset(get_args(NestedOptionName))
"""The names of the options that are a `NestedRuleOption`."""


def _split_raw(raw: str) -> tuple[str, str | None]:
    """Splits option text into its name and value, see `RuleOption`."""
    name, separator, value = raw.partition(":")
    return name.strip(), value.strip() if separator else None


def _entry_spans(text: str) -> tuple[tuple[int, int], ...]:
    """Returns the `(start, end)` of each comma-separated entry of `text`.

    Commas inside double quotes do not separate entries. Each span excludes the
    whitespace around the entry, and empty entries (e.g. caused by a trailing
    comma) are skipped.
    """
    spans: list[tuple[int, int]] = []
    start = 0
    in_quote = False
    for i, ch in enumerate(f"{text},"):
        if ch == '"':
            in_quote = not in_quote
        elif ch == "," and (not in_quote or i == len(text)):
            entry = text[start:i]
            stripped = entry.lstrip()
            if stripped.strip():
                begin = start + len(entry) - len(stripped)
                spans.append((begin, begin + len(stripped.rstrip())))
            start = i + 1
    return tuple(spans)


@dataclass(frozen=True)
class OptionPosition:
    """The position of an option in the `Rule` that holds it.

    `index` is its index in `Rule.options`. `raw[start:stop]` is the option text and
    `raw[start:end]` also includes the `;` and whitespace that follow it.
    """

    index: int
    start: int
    stop: int
    end: int


@dataclass(frozen=True, eq=False)
class RuleOption:
    """Class representing a rule option.

    The `raw` text, such as `sid:1`, is the single source of truth for `name` and `value`.
    Options are immutable and compare equal by name and value. `original_raw` and `position`
    are set by the `Rule` that holds the option. Edit options with the methods of `Rule`.

    :raises ValueError: When the option has no name, as in `:x`
    """

    raw: str
    original_raw: str | None = field(default=None, init=False, compare=False)
    """The text of the option when its rule was first parsed, see `modified`."""
    position: OptionPosition | None = field(
        default=None,
        init=False,
        repr=False,
        compare=False,
    )
    """The position of the option in the rule that holds it."""

    def __post_init__(self) -> None:
        """Checks that the option has a name."""
        if not self.name:
            msg = f"Option name cannot be empty: {self.raw!r}"
            raise ValueError(msg)

    def __eq__(self, other: object) -> bool:
        """Returns whether `other` is an option with the same name and value."""
        if not isinstance(other, RuleOption):
            return NotImplemented
        return (self.name, self.value) == (other.name, other.value)

    def __hash__(self) -> int:
        """Returns the hash of the name and value of the option."""
        return hash((self.name, self.value))

    @cached_property
    def name(self) -> str:
        """Returns the name of the option, such as `sid`."""
        return _split_raw(self.raw)[0]

    @cached_property
    def value(self) -> str | None:
        """Returns the value of the option, such as `1`, or None without a `:`."""
        return _split_raw(self.raw)[1]

    @property
    def modified(self) -> bool:
        """Returns whether `raw` differs from `original_raw`."""
        return self.raw != self.original_raw


class NestedRuleOption(RuleOption):
    """A rule option whose value is a comma-separated list, e.g. `flow` or `metadata`.

    `nested_keys` and `nested_pairs` are views of the value. Commas inside double quotes do
    not separate suboptions, and each suboption is split on its first whitespace into a key
    and an optional value.
    """

    @cached_property
    def nested_keys(self) -> tuple[str, ...]:
        """Returns the comma-separated suboptions of the value."""
        return tuple(self.raw[start:end] for start, end in _suboption_spans(self.raw))

    @cached_property
    def nested_pairs(self) -> tuple[tuple[str, str | None], ...]:
        """Returns the `(key, value)` pairs, with `None` for a suboption without value."""
        result: list[tuple[str, str | None]] = []
        for entry in self.nested_keys:
            key, *rest = entry.split(None, 1)
            result.append((key, rest[0] if rest else None))
        return tuple(result)

    def get_suboption_indices(self, key: str) -> tuple[int, ...]:
        """Returns the positions in `nested_keys` of the suboptions with key `key`.

        The key of a suboption is the text before its first whitespace, see
        `nested_pairs`, e.g. `track` for `track by_src`.
        """
        return tuple(i for i, (k, _) in enumerate(self.nested_pairs) if k == key)

    def get_suboption_indices_with_value(
        self,
        key: str,
        value: str | None,
    ) -> tuple[int, ...]:
        """Returns the positions in `nested_keys` of the suboptions `key value`.

        A value of None means a suboption without a value, such as `to_server`,
        see `nested_pairs`.
        """
        return tuple(
            i for i, pair in enumerate(self.nested_pairs) if pair == (key, value)
        )


def _value_start(raw: str) -> int:
    """Returns the position in option text `raw` where the text after the first `:` starts."""
    return raw.find(":") + 1 or len(raw)


def _suboption_spans(raw: str) -> tuple[tuple[int, int], ...]:
    """Returns the `(start, end)` in option text `raw` of each suboption."""
    offset = _value_start(raw)
    return tuple(
        (offset + start, offset + end) for start, end in _entry_spans(raw[offset:])
    )


def _suboption_items(raw: str) -> SpanList:
    """Returns the suboptions of option text `raw` as items, held by the text after the first `:`."""
    return SpanList(raw, _suboption_spans(raw), (_value_start(raw), len(raw)))


def add_suboption_to(option: NestedRuleOption, suboption: str) -> NestedRuleOption:
    """Returns a new option with `suboption` appended to the suboptions of `option`.

    :raises ValueError: When `suboption` is not a single suboption, or the result does not read back as intended
    """
    _check_suboption(option, suboption)
    raw = option.raw
    spans = _suboption_spans(raw)
    if len(spans) > 1:
        separator = raw[spans[0][1] : spans[1][0]]
    else:
        separator = _DEFAULT_SEPARATORS.get(option.name, ",")
    text = suboption if spans or ":" in raw else f":{suboption}"
    edited = _suboption_items(raw).insert(len(spans), text, separator)
    return _check_reads_back(edited, (*option.nested_keys, suboption))


def update_suboption_of(
    option: NestedRuleOption,
    old_value: str,
    new_value: str,
) -> NestedRuleOption:
    """Returns a new option with the first suboption of `option` equal to `old_value` replaced.

    :raises ValueError: When `old_value` is missing, `new_value` is not a single suboption,
        or the result does not read back as intended
    """
    _check_suboption(option, new_value)
    keys = option.nested_keys
    if old_value not in keys:
        msg = f"Option '{option.name}' has no suboption '{old_value}'"
        raise ValueError(msg)
    if old_value == new_value:
        return option
    i = keys.index(old_value)
    start, end = _suboption_spans(option.raw)[i]
    return _check_reads_back(
        f"{option.raw[:start]}{new_value}{option.raw[end:]}",
        (*keys[:i], new_value, *keys[i + 1 :]),
    )


def remove_suboption_from(option: NestedRuleOption, suboption: str) -> NestedRuleOption:
    """Returns a new option without any suboption of `option` equal to `suboption`.

    :raises ValueError: When the result does not read back as intended
    """
    while suboption in option.nested_keys:
        keys = option.nested_keys
        i = keys.index(suboption)
        option = _check_reads_back(
            _suboption_items(option.raw).remove(i),
            (*keys[:i], *keys[i + 1 :]),
        )
    return option


def move_suboption_of(
    option: NestedRuleOption,
    old_index: int,
    new_index: int,
) -> NestedRuleOption:
    """Returns a new option with the suboption at `old_index` moved to `new_index`.

    The indices are positions in `nested_keys`. The suboptions keep their
    text, and the separators between them stay where they are.

    :raises ValueError: When an index is out of range, or when the new
        option text does not read back as the moved suboptions
    """
    count = len(option.nested_keys)
    if not (0 <= old_index < count and 0 <= new_index < count):
        msg = (
            f"Cannot move suboption {old_index} to {new_index} of option '{option.raw}'"
        )
        raise ValueError(msg)

    if old_index == new_index:
        return option

    keys = list(option.nested_keys)
    keys.insert(new_index, keys.pop(old_index))
    edited = _suboption_items(option.raw).move(old_index, new_index)

    return _check_reads_back(edited, tuple(keys))


def _check_suboption(option: NestedRuleOption, suboption: str) -> None:
    """Checks that `suboption` reads back as exactly that one suboption.

    :raises ValueError: When it does not
    """
    if _entry_spans(suboption) != ((0, len(suboption)),):
        msg = f"'{suboption}' is not a single suboption of option '{option.name}'"
        raise ValueError(msg)


def _check_reads_back(raw: str, intended: tuple[str, ...]) -> NestedRuleOption:
    """Returns the option with text `raw` when its suboptions are exactly `intended`.

    :raises ValueError: When they are not
    """
    option = NestedRuleOption(raw)
    if option.nested_keys != intended:
        msg = (
            f"Option '{option.raw}' does not read back as the suboptions "
            f"{intended!r} of option '{option.name}'"
        )
        raise ValueError(msg)
    return option


_Option = TypeVar("_Option", bound=RuleOption)


def option_in_rule(
    option: _Option,
    original_raw: str | None,
    position: OptionPosition | None,
) -> _Option:
    """Returns a copy of `option` with `original_raw` and `position` set, as a `Rule` holds it."""
    # Faster than `copy.copy`.
    held = object.__new__(type(option))
    held.__dict__.update(option.__dict__, original_raw=original_raw, position=position)
    return held


def option_from_raw(raw: str) -> RuleOption:
    """Creates the `RuleOption` subclass matching the name in the option text `raw`.

    Options with comma-separated suboptions (`flow`, `flowbits`, `xbits`,
    `metadata`, `threshold`, `detection_filter`, `requires`) get a
    `NestedRuleOption`. Every other option is a plain `RuleOption`.

    :raises ValueError: When the option has no name
    """
    cls = NestedRuleOption if _split_raw(raw)[0] in NESTED_OPTION_NAMES else RuleOption
    return cls(raw)


def create_option(name: str, value: str | None = None) -> RuleOption:
    """Creates an option from its name and value, as a `NestedRuleOption` when it has suboptions.

    :raises ValueError: When `name` is empty, or the text does not read back as `name` and `value`
    """
    if name == "":
        raise ValueError("Option name cannot be empty")
    option = option_from_raw(name if value is None else f"{name}:{value}")
    if (option.name, option.value) != (name, value):
        msg = f"Option '{option.raw}' does not read back as name {name!r} and value {value!r}"
        raise ValueError(msg)
    return option
