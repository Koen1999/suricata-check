import pytest
from suricata_check.utils.rule import parse_rules_file

VALID_RULES_FILE = "tests/data/test.rules"


@pytest.mark.parametrize("path", [VALID_RULES_FILE, "tests/data/test_error.rules"])
def test_parse_rules_file(path):
    list(parse_rules_file(path))


def test_parse_rules_file_without_disabled_rules():
    parsed = list(parse_rules_file(VALID_RULES_FILE))
    enabled = list(parse_rules_file(VALID_RULES_FILE, include_disabled=False))

    assert enabled == [p for p in parsed if p.rule.enabled]


def __main__():
    pytest.main()
