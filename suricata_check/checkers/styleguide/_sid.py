"""`SidChecker`."""

import logging
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Optional

from suricata_check.checkers.interface import CheckerInterface
from suricata_check.utils.checker import get_rule_option
from suricata_check.utils.checker_typing import ISSUES_TYPE, Issue
from suricata_check.utils.regex_provider import get_regex_provider
from suricata_check.utils.rule import Rule

SID_ALLOCATION: Mapping[str, Sequence[tuple[int, int]]] = {
    "local": [(1000000, 1999999)],
    "ET OPEN": [
        (2000000, 2103999),
        (2400000, 2609999),
    ],
    "ET": [
        (2700000, 2799999),
        (100000000, 199999999),
    ],
    "ETPRO": [(2800000, 2899999)],
    "OISF": [(2200000, 2299999)],
    "TGI": [(2610000, 2619317)],  # Hunting Ruleset
    "PII": [(2619900, 2619930)],  # Hunting Ruleset - pii.rules
    "CORELIGHT": [(3000000, 3099999)],  # Corelight Github
    "Stamus": [
        (3100000, 3199999),  # LLM suggestion, unable to verify
        (1000000000, 1002899999),
    ],  # Stamus Networks Detection
    "DCSO": [(3200000, 3299999)],  # Github repository is empty, integrated into ET?
    "🐾": [(3300000, 3399999)],  # PAW Patrules
    "POSSBL": [(3400000, 3499999)],  # NMAP ruleset
    "THL": [(3500000, 3509999)],  # The Hunters Ledger
    "Mirage": [(3510000, 3519999)],  # Mirage Feed
    "PTS": [(3600000, 3609999)],  # Echap
    "DERSEC": [(3700000, 3799999)],  # DERSec - LLM suggestion, unable to verify
    "TD": [(3800000, 3819999)],  # Agentic Attack Detections
    "EXTRAHOP": [(4000000, 4099999)],  # ExtraHop IDS
    "BIZONE": [(4100000, 4199999)],  # BI.ZONE SOC
    "VECTRA": [(4200000, 4299999)],  # Vectra AI - LLM suggestion, unable to verify
    "ETN": [(5000000, 5000213)],  # Etnetera IP blacklist
    "AT": [(6000000, 6099999)],  # Antiphishing
    "CrowdStrike": [(8000000, 8003000)],  # CrowdStrike
    "WYBOT": [
        (9555000, 9954999),
    ],  # Wybot Cybersecurity - LLM suggestion, unable to verify
    "PB22": [
        (9955001, 9955010),
        (9955013, 9959999),
    ],  # Pb-22 Open Suricata feed
    "HUNTING": [
        (9955000, 9955000),
        (9955011, 9955012),
    ],  # Pb-22 Open Suricata feed
    "PTsecurity": [(10000000, 11999999)],  # PT Security Attack Detection Team ruleset
    "IPFire": [(12000000, 12999999)],  # IPFire Domain Block List
    "DoH": [(27990000, 27999999)],  # DOH Rules
    "URLhaus": [(80000000, 89999999)],  # URLHaus
    "ThreatFox": [(90000000, 99999999)],  # ThreatFox
    "Feodo": [(900500000, 900699999)],  # Feodo Tracker
    "SSLBL": [(902200000, 906200096)],  # SSLBL - Deprecated
}

_regex_provider = get_regex_provider()

_MSG_PREFIX_REGEX = _regex_provider.compile(r"^\"([A-Za-z0-9 ]*).*\"$")
_logger = logging.getLogger(__name__)


class SidChecker(CheckerInterface):
    """The `SidChecker` contains several checks based on the Suricata SID allocation.

    Specifically, the `SidChecker` checks for the following:
        S300: Allocation to reserved SID range, whereas no range is reserved for the rule.

        S301: Allocation to unallocated SID range, whereas local range should be used.

        S302: Allocation to wrong reserved SID range, whereas another reserved range should be used.

        S303: Allocation to unallocated SID range, whereas a reserved range should be used.
    """

    codes = MappingProxyType(
        {
            "S300": {"severity": logging.INFO},
            "S301": {"severity": logging.INFO},
            "S302": {"severity": logging.INFO},
            "S303": {"severity": logging.INFO},
        },
    )

    def _check_rule(
        self: "SidChecker",
        rule: Rule,
    ) -> ISSUES_TYPE:
        issues: ISSUES_TYPE = []

        sid = get_rule_option(rule, "sid")
        msg = get_rule_option(rule, "msg")

        if sid is not None and msg is not None:
            sid = int(sid)
            range_name = self.__get_range_name(sid, SID_ALLOCATION)
            prefix = self.__get_msg_prefix(msg)

            if (
                prefix not in SID_ALLOCATION.keys()
                and range_name is not None
                and range_name != "local"
            ):
                issues.append(
                    Issue(
                        code="S300",
                        message=f"""\
Allocation to reserved SID range, whereas no range is reserved for the rule.
Consider using an sid in one of the following ranges: {SID_ALLOCATION["local"]}.\
""",
                    ),
                )

            if prefix not in SID_ALLOCATION.keys() and range_name is None:
                issues.append(
                    Issue(
                        code="S301",
                        message=f"""\
Allocation to unallocated SID range, whereas local range should be used.
Consider using an sid in one of the following ranges: {SID_ALLOCATION["local"]}.\
""",
                    ),
                )

            if prefix in SID_ALLOCATION.keys() and (
                range_name is not None
                and not (prefix + " ").startswith(range_name + " ")
                and not (range_name + " ").startswith(prefix + " ")
            ):
                issues.append(
                    Issue(
                        code="S302",
                        message=f"""\
Allocation to wrong reserved SID range, whereas another reserved range should be used.
Consider using an sid in one of the following ranges: {SID_ALLOCATION[prefix]}.\
""",
                    ),
                )

            if prefix in SID_ALLOCATION.keys() and range_name is None:
                issues.append(
                    Issue(
                        code="S303",
                        message=f"""\
Allocation to unallocated SID range, whereas a reserved range should be used.
Consider using an sid in one of the following ranges: {SID_ALLOCATION[prefix]}.\
""",
                    ),
                )

        return issues

    @staticmethod
    def __in_range(sid: int, sid_range: Sequence[tuple[int, int]]) -> bool:
        for start, end in sid_range:
            if start <= sid <= end:
                return True

        return False

    @staticmethod
    def __get_range_name(
        sid: int,
        ranges: Mapping[str, Sequence[tuple[int, int]]],
    ) -> Optional[str]:
        for range_name, sid_range in ranges.items():
            for start, end in sid_range:
                if start <= sid <= end:
                    _logger.debug("Detected sid from range: %s", range_name)
                    return range_name
        return None

    @staticmethod
    def __get_msg_prefix(msg: str) -> str:
        if msg.startswith('"[bizone]'):
            prefix = "BIZONE"
        elif "[PTsecurity]" in msg:
            prefix = "PTsecurity"
        else:
            match = _MSG_PREFIX_REGEX.match(msg)
            assert match is not None

            parts = match.group(1).strip().split(" ")
            prefix = ""
            for i in list(reversed(range(len(parts)))):
                prefix = " ".join(parts[: i + 1])
                if prefix in SID_ALLOCATION.keys() or " " not in prefix:
                    break

        _logger.debug("Detected prefix: %s", prefix)

        return prefix
