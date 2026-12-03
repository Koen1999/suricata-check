import dataclasses

import pytest
from suricata_check.utils.rule import (
    NotARuleError,
    ParsingError,
    Rule,
    RuleOption,
    create_option,
)

HEADER = "alert tcp $HOME_NET any -> $EXTERNAL_NET 443"
SIMPLE_RULE = f'{HEADER} (msg:"Test"; sid:100;)'
_TWO_NOCASE = 'content:"a"; nocase; content:"b"; nocase; sid:1;'


def _rule(options):
    """Returns a rule with the text `options` between its parentheses."""
    return Rule(f"{HEADER} ({options})")


def test_parse():
    text = f'# alert  http any any  -> $HOME_NET [80, 443] ({_TWO_NOCASE} msg:"A\\;B";)'

    rule = Rule(text)

    assert rule.raw == rule.original_raw == str(rule) == text
    assert rule.enabled is False
    assert rule.modified is False
    assert rule.action == "alert"
    assert rule.proto == "http"
    assert rule.source_addr == "any"
    assert rule.source_port == "any"
    assert rule.direction == "->"
    assert rule.dest_addr == "$HOME_NET"
    assert rule.dest_port == "[80, 443]"
    assert rule.body == f'({_TWO_NOCASE} msg:"A\\;B";)'
    assert [(option.name, option.value) for option in rule.options] == [
        ("content", '"a"'),
        ("nocase", None),
        ("content", '"b"'),
        ("nocase", None),
        ("sid", "1"),
        ("msg", '"A\\;B"'),
    ]
    assert rule.get_options("content") == (rule.options[0], rule.options[2])


@pytest.mark.parametrize(
    "text",
    ["", "# A comment", "alert tcp any any -> any any", '(msg:"A"; sid:1;)'],
)
def test_parse_not_a_rule(text):
    with pytest.raises(NotARuleError):
        Rule(text)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("alert tcp any -> any any (sid:1;)", "6 fields, expected 7"),
        ("bogus tcp any any -> any any (sid:1;)", "Unknown action 'bogus'"),
        ("alert tcp [1.1.1.1 any -> any any (sid:1;)", "unbalanced square brackets"),
        (f"{HEADER} (:x; sid:1;)", "Option without a name"),
    ],
)
def test_parse_invalid_rule(text, reason):
    with pytest.raises(ParsingError, match=reason):
        Rule(text)


# (options before, edit, options after)
@pytest.mark.parametrize(
    ("before", "edit", "after"),
    [
        (
            'msg:"A"; sid:1;',
            lambda r: r.add_option("rev", "1"),
            'msg:"A"; sid:1; rev:1;',
        ),
        ('msg:"A"; sid:1', lambda r: r.add_option("rev", "1"), 'msg:"A"; sid:1; rev:1'),
        (
            'msg:"A"; sid:1;',
            lambda r: r.add_option("noalert", None, index=1),
            'msg:"A"; noalert; sid:1;',
        ),
        (
            _TWO_NOCASE,
            lambda r: r.add_option("nocase", None, allow_duplicate=True),
            f"{_TWO_NOCASE} nocase;",
        ),
        ("sid:1 ;  rev:1;", lambda r: r.update_option("sid", "2"), "sid:2 ;  rev:1;"),
        (
            "reference:url,a; reference:url,b;",
            lambda r: r.replace_option(
                create_option("reference", "url,b"),
                create_option("reference", "url,c"),
            ),
            "reference:url,a; reference:url,c;",
        ),
        (
            _TWO_NOCASE,
            lambda r: r.remove_option("nocase"),
            'content:"a"; content:"b"; sid:1;',
        ),
        (
            _TWO_NOCASE,
            lambda r: r.remove_option(r.options[3]),
            'content:"a"; nocase; content:"b"; sid:1;',
        ),
        (
            'msg:"A";  sid: 1 ;rev:1;',
            lambda r: r.move_option(r.options[2], 0),
            'rev:1;  msg:"A";sid: 1 ;',
        ),
        (
            "metadata:a 1; metadata:b 2;",
            lambda r: r.add_suboption("metadata", "c 3"),
            "metadata:a 1; metadata:b 2, c 3;",
        ),
        (
            "sid:1;",
            lambda r: r.add_suboption("metadata", "a 1"),
            "sid:1; metadata:a 1;",
        ),
        (
            "flow:established,to_server;",
            lambda r: r.update_suboption("flow", "to_server", "to_client"),
            "flow:established,to_client;",
        ),
        (
            "metadata:a 1, b 2; metadata:a 1; sid:1;",
            lambda r: r.remove_suboption("metadata", "a 1"),
            "metadata:b 2; sid:1;",
        ),
        (
            "metadata:a 1, b 2; metadata:c 3, d 4;",
            lambda r: r.move_suboption("metadata", 3, 2),
            "metadata:a 1, b 2; metadata:d 4, c 3;",
        ),
    ],
)
def test_edit(before, edit, after):
    original = _rule(before)

    edited = edit(original)

    assert edited.raw == f"{HEADER} ({after})"
    assert edited.options == _rule(after).options
    assert edited.modified is True
    assert original.raw == f"{HEADER} ({before})"


def test_remove_suboption_empty_option():
    rule = _rule("metadata:; metadata:a, b; sid:1;")

    with pytest.warns(UserWarning, match="Removing the empty option 'metadata:'"):
        edited = rule.remove_suboption("metadata", "a")

    assert edited.raw == f"{HEADER} (metadata:b; sid:1;)"


def test_option_position():
    rule = _rule('msg:"A";  sid:1 ;rev:1')

    positions = [option.position for option in rule.options]

    assert [p.index for p in positions if p] == [0, 1, 2]
    assert [rule.raw[p.start : p.stop] for p in positions if p] == [
        'msg:"A"',
        "sid:1",
        "rev:1",
    ]


def test_set_enabled():
    rule = Rule(SIMPLE_RULE)

    disabled = rule.set_enabled(False)

    assert disabled.raw == f"# {SIMPLE_RULE}"
    assert disabled.enabled is False
    assert disabled.set_enabled(True) == rule


def __main__():
    pytest.main()
