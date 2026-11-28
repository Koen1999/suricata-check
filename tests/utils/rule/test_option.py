import pytest
from suricata_check.utils.rule import NestedRuleOption, RuleOption, create_option
from suricata_check.utils.rule._option import (
    add_suboption_to,
    move_suboption_of,
    remove_suboption_from,
    update_suboption_of,
)


@pytest.mark.parametrize(
    ("raw", "name", "value"),
    [
        ("noalert", "noalert", None),
        (" sid : 1 ", "sid", "1"),
        ("metadata:", "metadata", ""),
        ('content:"a:b"', "content", '"a:b"'),
    ],
)
def test_option_name_and_value_are_derived_from_raw(raw, name, value):
    option = RuleOption(raw)

    assert (option.raw, option.name, option.value) == (raw, name, value)


def test_option_without_a_name_is_rejected():
    with pytest.raises(ValueError, match="cannot be empty"):
        RuleOption(":x")


def test_options_are_equal_by_name_and_value():
    option = create_option("metadata", "a 1")

    assert option == RuleOption("metadata: a 1")
    assert hash(option) == hash(RuleOption("metadata: a 1"))
    assert option != RuleOption("metadata:a 2")
    assert RuleOption("noalert") != RuleOption("noalert:")


def test_create_option_creates_the_option_type_for_the_name():
    assert type(create_option("metadata", "a 1")) is NestedRuleOption
    assert type(create_option("sid", "1")) is RuleOption
    assert create_option("noalert").raw == "noalert"


@pytest.mark.parametrize(("name", "value"), [("", "x"), ("a:b", "c"), ("sid", " 1")])
def test_create_option_rejects_text_that_does_not_read_back(name, value):
    with pytest.raises(ValueError, match=r"cannot be empty|does not read back"):
        create_option(name, value)


def test_nested_option_gives_its_suboptions():
    option = NestedRuleOption('metadata:a 1, flag, note "b, c",, a 2')

    assert option.nested_keys == ("a 1", "flag", 'note "b, c"', "a 2")
    assert option.nested_pairs == (
        ("a", "1"),
        ("flag", None),
        ("note", '"b, c"'),
        ("a", "2"),
    )
    assert option.get_suboption_indices("a") == (0, 3)
    assert option.get_suboption_indices_with_value("a", "2") == (3,)
    assert NestedRuleOption("metadata").nested_keys == ()


@pytest.mark.parametrize(
    ("raw", "edit", "expected"),
    [
        ("metadata", lambda o: add_suboption_to(o, "a 1"), "metadata:a 1"),
        ("metadata:a", lambda o: add_suboption_to(o, "b"), "metadata:a, b"),
        ("metadata:a,b", lambda o: add_suboption_to(o, "c"), "metadata:a,b,c"),
        ("flow:a", lambda o: add_suboption_to(o, "b"), "flow:a,b"),
        ("flow:a ,  b", lambda o: update_suboption_of(o, "a", "c"), "flow:c ,  b"),
        ("flow:a, b, a", lambda o: remove_suboption_from(o, "a"), "flow:b"),
        ("flow:a, b,c", lambda o: move_suboption_of(o, 2, 0), "flow:c, a,b"),
    ],
)
def test_suboption_edits_keep_the_formatting(raw, edit, expected):
    assert edit(NestedRuleOption(raw)).raw == expected


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (lambda o: add_suboption_to(o, "b, c"), "not a single suboption"),
        (lambda o: update_suboption_of(o, "missing", "b"), "no suboption 'missing'"),
        (lambda o: move_suboption_of(o, 0, 9), "Cannot move suboption"),
        (lambda o: add_suboption_to(o, "b"), "does not read back"),
    ],
)
def test_suboption_edits_that_cannot_be_performed_raise(edit, message):
    option = NestedRuleOption('metadata:a 1, unbalanced "quote')

    with pytest.raises(ValueError, match=message):
        edit(option)


def __main__():
    pytest.main()
