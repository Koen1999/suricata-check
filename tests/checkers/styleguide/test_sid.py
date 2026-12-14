import logging
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../..")))
import suricata_check

CHECKER_CLASS = suricata_check.checkers.styleguide.SidChecker

RULES = {
    # Is ET OPEN range but should be local
    """alert ip any any -> any any (\
msg:"LOCAL Test rule"; \
sid:2400000;)""": {
        "should_raise": ["S300"],
        "should_not_raise": ["S301", "S302", "S303"],
    },
    # Is local range but should be ET OPEN
    """alert ip any any -> any any (\
msg:"ET OPEN Test rule"; \
sid:1000000;)""": {
        "should_raise": ["S302"],
        "should_not_raise": ["S300", "S301", "S303"],
    },
    # Is ETPRO range but should be ET OPEN
    """alert ip any any -> any any (\
msg:"ET OPEN Test rule"; \
sid:2800000;)""": {
        "should_raise": ["S302"],
        "should_not_raise": ["S300", "S301", "S303"],
    },
    # Is unallocated range but should be ET OPEN
    """alert ip any any -> any any (\
msg:"ET OPEN Test rule"; \
sid:900000000;)""": {
        "should_raise": ["S303"],
        "should_not_raise": ["S300", "S301", "S302"],
    },
    # Is unallocated range but should be local
    """alert ip any any -> any any (\
msg:"LOCAL Test rule"; \
sid:900000000;)""": {
        "should_raise": ["S301"],
        "should_not_raise": ["S300", "S302", "S303"],
    },
    # Good, local
    """alert ip any any -> any any (\
msg:"LOCAL Test rule"; \
sid:1000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # Good, ET OPEN
    """alert ip any any -> any any (\
msg:"ET OPEN Test rule"; \
sid:2103999;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # OISF
    """alert ip any any -> any any (\
msg:"OISF Test rule"; \
sid:2200000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # TGI
    """alert ip any any -> any any (\
msg:"TGI Test rule"; \
sid:2610000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # PII
    """alert ip any any -> any any (\
msg:"PII Test rule"; \
sid:2619900;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # CORELIGHT
    """alert ip any any -> any any (\
msg:"CORELIGHT Test rule"; \
sid:3000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # Stamus
    """alert ip any any -> any any (\
msg:"Stamus Test rule"; \
sid:3100000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # DCSO
    """alert ip any any -> any any (\
msg:"DCSO Test rule"; \
sid:3200000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # PAW Patrules - fails
    """alert ip any any -> any any (\
msg:"🐾 Test rule"; \
sid:3300000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # POSSBL
    """alert ip any any -> any any (\
msg:"POSSBL Test rule"; \
sid:3400000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # THL
    """alert ip any any -> any any (\
msg:"THL Test rule"; \
sid:3500000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # Mirage
    """alert ip any any -> any any (\
msg:"Mirage Test rule"; \
sid:3510000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # PTS
    """alert ip any any -> any any (\
msg:"PTS Test rule"; \
sid:3600000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # DERSEC
    """alert ip any any -> any any (\
msg:"DERSEC Test rule"; \
sid:3700000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # TD
    """alert ip any any -> any any (\
msg:"TD Test rule"; \
sid:3800000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # EXTRAHOP
    """alert ip any any -> any any (\
msg:"EXTRAHOP Test rule"; \
sid:4000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # BIZONE
    """alert ip any any -> any any (\
msg:"BIZONE Test rule"; \
sid:4100000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # VECTRA
    """alert ip any any -> any any (\
msg:"VECTRA Test rule"; \
sid:4200000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # ETN
    """alert ip any any -> any any (\
msg:"ETN Test rule"; \
sid:5000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # AT
    """alert ip any any -> any any (\
msg:"AT Test rule"; \
sid:6000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # CrowdStrike
    """alert ip any any -> any any (\
msg:"CrowdStrike Test rule"; \
sid:8000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # WYBOT
    """alert ip any any -> any any (\
msg:"WYBOT Test rule"; \
sid:9555000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # PB22
    """alert ip any any -> any any (\
msg:"PB22 Test rule"; \
sid:9955001;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # HUNTING
    """alert ip any any -> any any (\
msg:"HUNTING Test rule"; \
sid:9955000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # PTsecurity
    """alert ip any any -> any any (\
msg:"PTsecurity Test rule"; \
sid:10000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # IPFire
    """alert ip any any -> any any (\
msg:"IPFire Test rule"; \
sid:12000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # DoH
    """alert ip any any -> any any (\
msg:"DoH Test rule"; \
sid:27990000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # URLhaus
    """alert ip any any -> any any (\
msg:"URLhaus Test rule"; \
sid:80000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # ThreatFox
    """alert ip any any -> any any (\
msg:"ThreatFox Test rule"; \
sid:90000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # Additional ET range: 100000000-199999999
    """alert ip any any -> any any (\
msg:"ET Test rule"; \
sid:100000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # Feodo
    """alert ip any any -> any any (\
msg:"Feodo Test rule"; \
sid:900500000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # SSLBL
    """alert ip any any -> any any (\
msg:"SSLBL Test rule"; \
sid:902200000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    # BI.ZONE uses a bracketed lowercase prefix.
    """alert ip any any -> any any (\
msg:"[bizone] Test rule"; \
sid:4100000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    """alert ip any any -> any any (\
msg:"[bizone] Test rule"; \
sid:1000000;)""": {
        "should_raise": ["S302"],
        "should_not_raise": ["S300", "S301", "S303"],
    },
    """alert ip any any -> any any (\
msg:"[bizone-extra] Test rule"; \
sid:4100000;)""": {
        "should_raise": ["S300"],
        "should_not_raise": ["S301", "S302", "S303"],
    },
    # PTsecurity identifies its rules with a tag within the message.
    """alert ip any any -> any any (\
msg:"Test [PTsecurity] rule"; \
sid:10000000;)""": {
        "should_raise": [],
        "should_not_raise": ["S300", "S301", "S302", "S303"],
    },
    """alert ip any any -> any any (\
msg:"Test [PTsecurity] rule"; \
sid:1000000;)""": {
        "should_raise": ["S302"],
        "should_not_raise": ["S300", "S301", "S303"],
    },
    """alert ip any any -> any any (\
msg:"Test [PTsecurity] rule"; \
sid:900000000;)""": {
        "should_raise": ["S303"],
        "should_not_raise": ["S300", "S301", "S302"],
    },
    """alert ip any any -> any any (\
msg:"Test [PTsecurity-extra] rule"; \
sid:10000000;)""": {
        "should_raise": ["S300"],
        "should_not_raise": ["S301", "S302", "S303"],
    },
}


class TestSid(suricata_check.tests.GenericChecker):
    @pytest.fixture(autouse=True)
    def __run_around_tests(self):
        logging.basicConfig(level=logging.DEBUG)
        self.checker = CHECKER_CLASS()

    @pytest.mark.parametrize(
        ("code", "expected", "raw_rule"),
        [
            (code, True, raw_rule)
            for code in CHECKER_CLASS.codes
            for raw_rule, expected in RULES.items()
            if code in expected["should_raise"]
        ],
    )
    def test_rule_bad(self, code, expected, raw_rule):
        if code not in RULES[raw_rule]["should_raise"]:
            # Silently skip and succeed the test
            return

        rule = suricata_check.utils.rule.parse(raw_rule)

        self._test_issue(rule, code, expected)

    @pytest.mark.parametrize(
        ("code", "expected", "raw_rule"),
        [
            (code, False, raw_rule)
            for code in CHECKER_CLASS.codes
            for raw_rule, expected in RULES.items()
            if code in expected["should_not_raise"]
        ],
    )
    def test_rule_good(self, code, expected, raw_rule):
        rule = suricata_check.utils.rule.parse(raw_rule)

        # fail is true, so we do not permit False Positives
        self._test_issue(rule, code, expected)


def __main__():
    pytest.main()
