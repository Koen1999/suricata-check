"""The `suricata_check.utils.checker` module contains several utilities for developing rule checkers."""

import logging
from collections.abc import Callable, Iterable, Sequence
from typing import Optional, TypeVar, Union, overload

from suricata_check.utils.regex import (
    ALL_DETECTION_KEYWORDS,
    ALL_KEYWORDS,
    ALL_METADATA_KEYWORDS,
    BUFFER_KEYWORDS,
    STICKY_BUFFER_NAMING,
    get_variable_groups,
)
from suricata_check.utils.regex_provider import Pattern, get_regex_provider
from suricata_check.utils.rule import NestedRuleOption, Rule
from suricata_check.utils.rule._constants import HEADER_FIELDS

__all__ = [
    "are_rule_options_always_put_before",
    "are_rule_options_equal_to_regex",
    "are_rule_options_put_before",
    "check_rule_option_recognition",
    "count_rule_options",
    "get_all_variable_groups",
    "get_rule_keyword_sequences",
    "get_rule_option",
    "get_rule_option_position",
    "get_rule_option_positions",
    "get_rule_options",
    "get_rule_options_positions",
    "get_rule_sticky_buffer_naming",
    "get_rule_suboption",
    "get_rule_suboptions",
    "is_rule_option_always_equal_to_regex",
    "is_rule_option_always_put_before",
    "is_rule_option_equal_to",
    "is_rule_option_equal_to_regex",
    "is_rule_option_first",
    "is_rule_option_last",
    "is_rule_option_one_of",
    "is_rule_option_put_before",
    "is_rule_option_set",
    "is_rule_suboption_always_equal_to_regex",
    "is_rule_suboption_equal_to",
    "is_rule_suboption_equal_to_regex",
    "is_rule_suboption_set",
    "select_rule_options_by_regex",
]

_logger = logging.getLogger(__name__)

_regex_provider = get_regex_provider()


def check_rule_option_recognition(rule: Rule) -> None:
    """Checks whether all rule options and metadata options are recognized.

    Unrecognized options will be logged as a warning in `suricata-check.log`
    """
    for option in rule.options:
        name = option.name
        if name not in ALL_KEYWORDS:
            _logger.warning(
                "Option %s with value %s from rule %s is not recognized.",
                name,
                get_rule_option(rule, "sid"),
                rule.raw,
            )

    for name, _ in get_rule_suboptions(rule, "metadata"):
        if name not in ALL_METADATA_KEYWORDS:
            _logger.warning(
                "Metadata option %s with value %s from rule %s is not recognized.",
                name,
                get_rule_option(rule, "sid"),
                rule.raw,
            )


def is_rule_option_set(rule: Rule, name: str) -> bool:
    """Checks whether a rule has a certain option set.

    :param rule: Rule to be inspected
    :param name: Name of the option
    :returns: True iff the option is set atleast once
    """
    return count_rule_options(rule, name) > 0


def get_rule_suboptions(
    rule: Rule,
    name: str,
) -> Sequence[tuple[str, Optional[str]]]:
    """Returns a list of `(key, value)` suboptions set in a rule.

    The comma-separated entries of every option with the given name are split on
    their first whitespace, e.g. `track by_src` gives `("track", "by_src")` and
    `to_server` gives `("to_server", None)`. Commas within double quotes do not
    separate entries.

    :param rule: Rule to be inspected
    :param name: Name of the option
    """
    if name not in ALL_KEYWORDS:
        _logger.warning("Requested a non-recognized keyword: %s", name)

    suboptions: list[tuple[str, Optional[str]]] = []
    for option in rule.get_options(name):
        # Specialized options already hold their parsed entries; any other option
        # is viewed as a nested option so that all options split equally.
        view = (
            option
            if isinstance(option, NestedRuleOption)
            else NestedRuleOption(option.raw)
        )
        suboptions.extend(view.nested_pairs)

    return suboptions


def is_rule_suboption_set(rule: Rule, name: str, sub_name: str) -> bool:
    """Checks if a suboption within an option is set."""
    return any(key == sub_name for key, _ in get_rule_suboptions(rule, name))


def get_rule_suboption(rule: Rule, name: str, sub_name: str) -> Optional[str]:
    """Returns the value of the first suboption within an option with a certain name."""
    for key, value in get_rule_suboptions(rule, name):
        if key == sub_name:
            return value

    _logger.debug("Suboption %s of option %s not found in rule.", sub_name, name)
    return None


def count_rule_options(
    rule: Rule,
    name: Union[str, Iterable[str]],
) -> int:
    """Counts how often an option is set in a rule.

    :param rule: Rule to be inspected
    :param name: Name or names of the option
    :returns: The number of times an option is set
    """
    if not isinstance(name, str):
        return sum(count_rule_options(rule, single_name) for single_name in name)

    if name in HEADER_FIELDS:
        return 1

    if name not in ALL_KEYWORDS:
        _logger.warning("Requested a non-recognized keyword: %s", name)

    return len(rule.get_options(name))


_T = TypeVar("_T")


@overload
def get_rule_option(
    rule: Rule,
    name: str,
) -> Optional[str]: ...


@overload
def get_rule_option(
    rule: Rule,
    name: str,
    cast: Callable[[str], _T],
) -> Optional[_T]: ...


def get_rule_option(
    rule: Rule,
    name: str,
    cast: Callable[[str], object] = str,
) -> Optional[object]:
    """Retrieves one option of a rule with a certain name.

    If an option is set multiple times, it logs a warning and returns the value
    of the first one. Use `get_rule_options` to retrieve all values.

    :param rule: Rule to be inspected
    :param name: Name of the option
    :param cast: How to convert the value of the option
    :returns: The converted value, or None if the option is not set or has no value
    :raises ValueError: When `cast` cannot convert the value
    """
    values = get_rule_options(rule, name)

    if len(values) == 0:
        _logger.debug("Option %s not found in rule.", name)
        return None

    if len(values) > 1:
        _logger.warning(
            "Option %s is set multiple times in rule; using the first value: %s",
            name,
            values[0],
        )

    value = values[0]
    if value is None:
        return None
    try:
        return cast(value)
    except (TypeError, ValueError) as e:
        cast_name = getattr(cast, "__name__", repr(cast))
        msg = f"Option {name} has value {value!r}, which cannot be converted to {cast_name}"
        raise ValueError(msg) from e


def get_rule_options(
    rule: Rule,
    name: Union[str, Iterable[str]],
) -> Sequence[Optional[str]]:
    """Retrieves all options of a rule with a certain name.

    :param rule: Rule to be inspected
    :param name: Name or names of the option
    :returns: The values of the options, per name in sorted order
    """
    names = (name,) if isinstance(name, str) else sorted(name)
    values: list[Optional[str]] = []

    for single_name in names:
        if single_name in HEADER_FIELDS:
            values.append(getattr(rule, single_name))
            continue

        if single_name not in ALL_KEYWORDS:
            _logger.warning("Requested a non-recognized keyword: %s", single_name)

        values.extend(option.value for option in rule.get_options(single_name))

    if isinstance(name, str) and len(values) == 0:
        _logger.debug("Option %s not found in rule %s.", name, rule)

    return values


def is_rule_option_equal_to(rule: Rule, name: str, value: str) -> bool:
    """Checks whether a rule has a certain option set to a certain value.

    If the option is set multiple times, it will return True if atleast one option matches the value.

    :param rule: Rule to be inspected
    :param name: Name of the option
    :param value: Value to check for
    :returns: True iff the rule has the option set to the value atleast once
    """
    return value in get_rule_options(rule, name)


def is_rule_suboption_equal_to(
    rule: Rule,
    name: str,
    sub_name: str,
    value: str,
) -> bool:
    """Checks whether a rule has a certain suboption set to a certain value.

    If the suboption is set multiple times, it will return True if atleast one option matches the value.

    :param rule: Rule to be inspected
    :param name: Name of the option
    :param sub_name: Name of the suboption
    :param value: Value to check for
    :returns: True iff the rule has the option set to the value atleast once
    """
    return (sub_name, value) in get_rule_suboptions(rule, name)


def is_rule_option_equal_to_regex(
    rule: Rule,
    name: str,
    regex,  # re.Pattern or regex.Pattern  # noqa: ANN001
) -> bool:
    """Checks whether a rule has a certain option set to match a certain regex.

    If the option is set multiple times, it will return True if atleast one option matches the regex.

    :param rule: Rule to be inspected
    :param name: Name of the option
    :param regex: Regex to check for
    :returns: True iff the rule has atleast one option matching the regex
    """
    return any(
        value is not None and regex.match(value) is not None
        for value in get_rule_options(rule, name)
    )


def is_rule_suboption_equal_to_regex(
    rule: Rule,
    name: str,
    sub_name: str,
    regex,  # re.Pattern or regex.Pattern  # noqa: ANN001
) -> bool:
    """Checks whether a rule has a certain option set to match a certain regex.

    If the option is set multiple times, it will return True if atleast one option matches the regex.

    :param rule: Rule to be inspected
    :param name: Name of the option
    :param sub_name: Name of the suboption
    :param regex: Regex to check for
    :returns: True iff the rule has atleast one option matching the regex
    """
    # A suboption without a value (e.g. `to_server`) matches no regex.
    return any(
        key == sub_name and value is not None and regex.match(value) is not None
        for key, value in get_rule_suboptions(rule, name)
    )


def is_rule_option_always_equal_to_regex(
    rule: Rule,
    name: str,
    regex,  # re.Pattern or regex.Pattern  # noqa: ANN001
) -> Optional[bool]:
    """Checks whether a rule has a certain option set to match a certain regex.

    If the option is set multiple times, it will return True if all options match the regex.
    Returns none if the rule option is not set.

    :param rule: Rule to be inspected
    :param name: Name of the option
    :param regex: Regex to check for
    :returns: True iff the rule has all options matching the regex
    """
    values = get_rule_options(rule, name)

    if len(values) == 0:
        return None

    return all(value is not None and regex.match(value) is not None for value in values)


def is_rule_suboption_always_equal_to_regex(
    rule: Rule,
    name: str,
    sub_name: str,
    regex,  # re.Pattern or regex.Pattern  # noqa: ANN001
) -> Optional[bool]:
    """Checks whether a rule has a certain option set to match a certain regex.

    If the option is set multiple times, it will return True if all options match the regex.
    Returns none if the rule option is not set.

    :param rule: Rule to be inspected
    :param name: Name of the option
    :param sub_name: Name of the suboption
    :param regex: Regex to check for
    :returns: True iff the rule has all options matching the regex
    """
    values = [
        value for key, value in get_rule_suboptions(rule, name) if key == sub_name
    ]

    if len(values) == 0:
        return None

    return all(value is not None and regex.match(value) is not None for value in values)


def are_rule_options_equal_to_regex(
    rule: Rule,
    names: Iterable[str],
    regex,  # re.Pattern or regex.Pattern  # noqa: ANN001
) -> bool:
    """Checks whether a rule has certain options set to match a certain regex.

    If multiple options are set, it will return True if atleast one option matches the regex.

    :param rule: Rule to be inspected
    :param names: Names of the options
    :param regex: Regex to check for
    :returns: True iff the rule has atleast one option matching the regex
    """
    return any(is_rule_option_equal_to_regex(rule, name, regex) for name in names)


def is_rule_option_one_of(
    rule: Rule,
    name: str,
    possible_values: Union[Sequence[str], set[str]],
) -> bool:
    """Checks whether a rule has a certain option set to a one of certain values.

    If the option is set multiple times, it will return True if atleast one option matches a value.

    :param rule: Rule to be inspected
    :param name: Name of the option
    :param possible_values: Values to check for
    :returns: True iff the rule has the option set to one of the values atleast once
    """
    return any(value in possible_values for value in get_rule_options(rule, name))


def get_rule_sticky_buffer_naming(
    rule: Rule,
) -> list[tuple[str, str]]:
    """Returns a list of tuples containing the name of a sticky buffer, and the modifier alternative."""
    return [
        (option.name, STICKY_BUFFER_NAMING[option.name])
        for option in rule.options
        if option.name in STICKY_BUFFER_NAMING
    ]


def get_all_variable_groups(
    rule: Rule,
) -> list[str]:
    """Returns a list of variable groups such as $HTTP_SERVERS in a rule."""
    variable_groups = []
    for name in HEADER_FIELDS[2:]:
        variable_groups += get_variable_groups(getattr(rule, name))

    return variable_groups


def get_rule_option_positions(
    rule: Rule,
    name: str,
    sequence: Optional[tuple[str, ...]] = None,
) -> Sequence[int]:
    """Finds the positions of an option in the rule body.

    Optionally takes a sequence of options to use instead of `rule['options']`.
    """
    provided_sequence = sequence is not None
    if sequence is None:
        sequence = tuple(option.name for option in rule.options)

    positions = tuple(i for i, option in enumerate(sequence) if option == name)

    if not provided_sequence and len(positions) == 0 and is_rule_option_set(rule, name):
        msg = f"Cannot determine position of {name} option since it is not part of the sequence of detection keywords."
        _logger.critical(msg)
        raise ValueError(msg)

    return positions


def get_rule_option_position(rule: Rule, name: str) -> Optional[int]:
    """Finds the position of an option in the rule body.

    Return None if the option is not set or set multiple times.
    """
    positions = get_rule_option_positions(rule, name)

    if len(positions) == 0:
        _logger.debug(
            "Cannot unambigously determine the position of the %s option since it it not set.",
            name,
        )
        return None

    if len(positions) == 1:
        return positions[0]

    _logger.debug(
        "Cannot unambigously determine the position of the %s option since it is set multiple times.",
        name,
    )
    return None


def is_rule_option_first(rule: Rule, name: str) -> Optional[bool]:
    """Checks if a rule option is positioned at the beginning of the body."""
    position = get_rule_option_position(rule, name)

    if position is None:
        _logger.debug("Cannot unambiguously determine if option %s first.", name)
        return None

    return position == 0


def is_rule_option_last(rule: Rule, name: str) -> Optional[bool]:
    """Checks if a rule option is positioned at the end of the body."""
    position = get_rule_option_position(rule, name)

    if position is None:
        _logger.debug("Cannot unambiguously determine if option %s last.", name)
        return None

    return position == len(rule.options) - 1


def get_rule_options_positions(
    rule: Rule,
    names: Iterable[str],
    sequence: Optional[Iterable[str]] = None,
) -> Iterable[int]:
    """Finds the positions of several options in the rule body."""
    sequence = tuple(sequence) if sequence else None

    return tuple(
        sorted(
            position
            for name in names
            for position in get_rule_option_positions(rule, name, sequence=sequence)
        ),
    )


def _get_position_pairs(
    rule: Rule,
    name: str,
    other_names: Union[Sequence[str], set[str]],
    sequence: Optional[Iterable[str]],
) -> Optional[list[tuple[int, int]]]:
    """Returns all pairs of positions of an option and other options.

    Returns None if there are no other options.
    """
    sequence = tuple(sequence) if sequence else None

    if len(other_names) == 0:
        _logger.debug(
            "Cannot unambiguously determine if option %s is put before empty Iterable of other options.",
            name,
        )
        return None

    positions = get_rule_option_positions(rule, name, sequence=sequence)

    if name in other_names:
        _logger.debug("Excluding name %s from other_names because of overlap.", name)
        other_names = set(other_names).difference({name})

    other_positions = get_rule_options_positions(rule, other_names, sequence=sequence)

    return [
        (position, other_position)
        for other_position in other_positions
        for position in positions
    ]


def is_rule_option_put_before(
    rule: Rule,
    name: str,
    other_names: Union[Sequence[str], set[str]],
    sequence: Optional[Iterable[str]] = None,
) -> Optional[bool]:
    """Checks whether a rule option is placed before one or more other options."""
    pairs = _get_position_pairs(rule, name, other_names, sequence)
    if pairs is None:
        return None

    return any(position < other_position for position, other_position in pairs)


def is_rule_option_always_put_before(
    rule: Rule,
    name: str,
    other_names: Union[Sequence[str], set[str]],
    sequence: Optional[Iterable[str]] = None,
) -> Optional[bool]:
    """Checks whether a rule option is placed before all other options."""
    pairs = _get_position_pairs(rule, name, other_names, sequence)
    if pairs is None:
        return None

    return all(position < other_position for position, other_position in pairs)


def are_rule_options_put_before(
    rule: Rule,
    names: Union[Sequence[str], set[str]],
    other_names: Union[Sequence[str], set[str]],
    sequence: Optional[Iterable[str]] = None,
) -> Optional[bool]:
    """Checks whether rule options are placed before one or more other options."""
    if len(other_names) == 0:
        _logger.debug(
            "Cannot unambiguously determine if options %s are put before empty Iterable of other options.",
            names,
        )
        return None

    return any(
        is_rule_option_put_before(rule, name, other_names, sequence=sequence)
        for name in names
    )


def are_rule_options_always_put_before(
    rule: Rule,
    names: Iterable[str],
    other_names: Sequence[str],
    sequence: Optional[Iterable[str]] = None,
) -> Optional[bool]:
    """Checks whether rule options are placed before one or more other options."""
    if len(other_names) == 0:
        _logger.debug(
            "Cannot unambiguously determine if options %s are put before empty Iterable of other options.",
            names,
        )
        return None

    return all(
        is_rule_option_put_before(rule, name, other_names, sequence=sequence)
        for name in names
    )


def select_rule_options_by_regex(rule: Rule, regex: Pattern) -> Iterable[str]:
    """Selects rule options present in rule matching a regular expression."""
    return tuple(
        sorted(option.name for option in rule.options if regex.match(option.name)),
    )


def get_rule_keyword_sequences(
    rule: Rule,
    seperator_keywords: Iterable[str] = BUFFER_KEYWORDS,
    included_keywords: Iterable[str] = ALL_DETECTION_KEYWORDS,
) -> Sequence[tuple[str, ...]]:
    """Returns a sequence of sequences of detection options in a rule."""
    sequences: list[list[str]] = []

    # Relies on the assumption that the order of options in the rule is preserved while parsing
    sequence_i = -1
    first_seperator_seen = False
    for option in rule.options:
        name = option.name
        if name in seperator_keywords:
            if not first_seperator_seen:
                if len(sequences) > 0:
                    sequences[sequence_i].append(name)
                else:
                    sequence_i += 1
                    sequences.append([name])
            else:
                sequence_i += 1
                sequences.append([name])
            first_seperator_seen = True
        elif name in included_keywords and sequence_i == -1:
            sequence_i += 1
            sequences.append([name])
        elif name in included_keywords:
            sequences[sequence_i].append(name)

    if len(sequences) == 0:
        _logger.debug(
            "No sequences found separated by %s in rule %s",
            seperator_keywords,
            rule.raw,
        )
        return ()

    for sequence in sequences:
        assert len(sequence) > 0

    result = tuple(tuple(sequence) for sequence in sequences)

    _logger.debug(
        "Detected sequences %s separated by %s in rule %s",
        result,
        seperator_keywords,
        rule.raw,
    )

    return result
