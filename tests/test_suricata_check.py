import logging
import os
import shutil
import sys
import tarfile
import urllib.request
import warnings
from collections.abc import Sequence
from typing import Callable

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import suricata_check
from click.testing import CliRunner

_regex_provider = suricata_check.utils.regex_provider.get_regex_provider()

ET_OPEN_URLS = {
    "v5": "https://rules.emergingthreats.net/open/suricata-5.0/emerging-all.rules.tar.gz",
    "v7": "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging-all.rules.tar.gz",
}
SNORT_COMMUNITY_URL = (
    "https://www.snort.org/downloads/community/snort3-community-rules.tar.gz"
)


@pytest.fixture(autouse=True)
def __run_around_tests():
    # Clean up from previous tests.
    if os.path.exists("tests/data/out") and os.path.isdir("tests/data/out"):
        for f in os.listdir("tests/data/out"):
            os.remove(os.path.join("tests/data/out", f))

    yield

    # Optionally clean up after the test run.
    logging.shutdown()


@pytest.mark.serial()
def test_main():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        ("--rules=tests/data/test.rules", "--out=tests/data/out", "--log-level=DEBUG"),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_single_rule():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            """--single-rule=alert ip $HOME_NET any -> $EXTERNAL_NET any (msg:"Test"; sid:1;)""",
            "--out=tests/data/out",
            "--log-level=DEBUG",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_gitlab():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
            "--gitlab",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_github():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
            "--github",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_evaluate_disabled():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
            "--evaluate-disabled",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_issue_severity():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
            "--issue-severity=WARNING",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_include_all():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
            "--include-all",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_include():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
            "--include=M.*",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_exclude():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
            "--exclude=M.*",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.slow()
@pytest.mark.serial()
@pytest.hookimpl(trylast=True)
@pytest.mark.parametrize(("version", "et_open_url"), ET_OPEN_URLS.items())
def test_main_integration_et_open(version, et_open_url):
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"

    # Retrieve the latest ET Open rules if not present.
    if not os.path.exists(f"tests/data/emerging-all-{version}.rules"):
        if not os.path.exists(f"tests/data/emerging-all-{version}.rules.tar.gz"):
            urllib.request.urlretrieve(
                et_open_url,
                f"tests/data/emerging-all-{version}.rules.tar.gz",
            )

        tarfile.open(f"tests/data/emerging-all-{version}.rules.tar.gz").extract(
            "emerging-all.rules",
            "tests/data/temp",
        )
        os.remove(f"tests/data/emerging-all-{version}.rules.tar.gz")
        shutil.move(
            "tests/data/temp/emerging-all.rules",
            f"tests/data/emerging-all-{version}.rules",
        )
        shutil.rmtree("tests/data/temp")

    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            f"--rules=tests/data/emerging-all-{version}.rules",
            "--out=tests/data/out",
            "--log-level=INFO",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.slow()
@pytest.mark.serial()
@pytest.hookimpl(trylast=True)
def test_main_integration_snort_community():
    # Retrieve the latest Snort rules if not present.
    if not os.path.exists("tests/data/snort3-community.rules"):
        if not os.path.exists("tests/data/snort3-community-rules.tar.gz"):
            urllib.request.urlretrieve(
                SNORT_COMMUNITY_URL,
                "tests/data/snort3-community-rules.tar.gz",
            )

        tarfile.open("tests/data/snort3-community-rules.tar.gz").extract(
            "snort3-community-rules/snort3-community.rules",
            "tests/data/temp",
        )
        os.remove("tests/data/snort3-community-rules.tar.gz")
        shutil.move(
            "tests/data/temp/snort3-community-rules/snort3-community.rules",
            "tests/data/snort3-community.rules",
        )
        shutil.rmtree("tests/data/temp")

    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/snort3-community.rules",
            "--out=tests/data/out",
            "--log-level=INFO",
        ),
        catch_exceptions=False,
    )

    if result.exit_code != 0:
        pytest.fail(result.output)

    # We do not check the log file as we know some Snort rules are invalid Suricata rules.


@pytest.mark.serial()
def test_main_ini():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
            "--ini=tests/data/suricata-check.ini",
        ),
        catch_exceptions=False,
    )

    __check_log_file()

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_error():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test_error.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
        ),
        catch_exceptions=False,
    )

    if result.exit_code != 0:
        pytest.fail(result.output)


@pytest.mark.serial()
def test_main_ignore():
    os.environ["SURICATA_CHECK_FORCE_LOGGING"] = "TRUE"
    runner = CliRunner()
    result = runner.invoke(
        suricata_check.main,
        (
            "--rules=tests/data/test_ignore.rules",
            "--out=tests/data/out",
            "--log-level=DEBUG",
        ),
        catch_exceptions=False,
    )

    __check_log_file()
    __check_fast_file([lambda line: "M001" not in line], [lambda file: "M000" in file])
    __check_output(
        result.output,
        file_checks=[
            lambda file: "Suppressed issues: " in file,
            lambda file: "Suppressed issues: 0" not in file,
        ],
    )

    if result.exit_code != 0:
        pytest.fail(result.output)


def test_get_ini_exclude_tuple():
    ini = os.path.abspath(os.path.join("tests", "data", "suricata-check.ini"))
    ini_kwargs = suricata_check.get_ini_kwargs(ini)

    assert "exclude" in ini_kwargs
    assert isinstance(ini_kwargs["exclude"], tuple)
    for pattern in ("P.*", "Q.*"):
        assert isinstance(pattern, str)
    assert ini_kwargs["exclude"] == ("P.*", "Q.*")


def test_get_ini_issue_severity_str():
    ini = os.path.abspath(os.path.join("tests", "data", "suricata-check.ini"))
    ini_kwargs = suricata_check.get_ini_kwargs(ini)

    assert "issue_severity" in ini_kwargs
    assert isinstance(ini_kwargs["issue_severity"], str)
    assert not ini_kwargs["issue_severity"].startswith('"')
    assert not ini_kwargs["issue_severity"].endswith('"')
    assert ini_kwargs["issue_severity"] == "INFO"


def test_get_checkers():
    logging.basicConfig(level=logging.DEBUG)
    suricata_check.get_checkers()


def test_get_checkers_multiple_include():
    logging.basicConfig(level=logging.DEBUG)
    assert len(suricata_check.get_checkers(include=("M.*", "S.*"))) > 0


def test_get_checkers_include():
    logging.basicConfig(level=logging.DEBUG)
    assert len(suricata_check.get_checkers(include=("M.*",))) == 1


def test_get_checkers_exclude():
    logging.basicConfig(level=logging.DEBUG)
    assert len(suricata_check.get_checkers(exclude=("(?!M).*",))) == 1


def test_analyze_rule():
    logging.basicConfig(level=logging.DEBUG)
    rule = suricata_check.utils.rule.Rule(
        """alert ip $HOME_NET any -> $EXTERNAL_NET any (msg:"Test"; sid:1;)""",
    )

    suricata_check.analyze_rule(rule)


def test_version():
    logging.basicConfig(level=logging.DEBUG)
    if not hasattr(suricata_check, "__version__"):
        pytest.fail("suricata_check has no attribute __version__")
    from suricata_check._version import __version__  # noqa: RUF100, PLC0415

    if __version__ == "unknown":
        warnings.warn(RuntimeWarning("Version is unknown."))


def __check_log_file(
    line_checks: Sequence[Callable[[str], bool]] = [],
    file_checks: Sequence[Callable[[str], bool]] = [],
):
    log_file = "tests/data/out/suricata-check.log"

    if not os.path.exists(log_file):
        pytest.fail("No log file found.")
        return

    with open(log_file) as log_fh:
        for line in log_fh.readlines():
            if _regex_provider.match(
                r".+ - .+ - (ERROR|CRITICAL) - .+(?<!Error parsing rule)",
                line,
            ):
                pytest.fail(line)
            for check in line_checks:
                if not check(line):
                    pytest.fail(line)
            if _regex_provider.match(r".+ - .+ - (WARNING) - .+", line):
                warnings.warn(RuntimeWarning(line))

    if len(file_checks) > 0:
        with open(log_file) as log_fh:
            file = "\n".join(log_fh.readlines())
            for check in file_checks:
                if not check(file):
                    pytest.fail(file)


def __check_fast_file(
    line_checks: Sequence[Callable[[str], bool]] = [],
    file_checks: Sequence[Callable[[str], bool]] = [],
):
    log_file = "tests/data/out/suricata-check-fast.log"

    if not os.path.exists(log_file):
        pytest.fail("No fast file found.")
        return

    if len(line_checks) > 0:
        with open(log_file) as log_fh:
            for line in log_fh.readlines():
                for check in line_checks:
                    if not check(line):
                        pytest.fail(line)

    if len(file_checks) > 0:
        with open(log_file) as log_fh:
            file = "\n".join(log_fh.readlines())
            for check in file_checks:
                if not check(file):
                    pytest.fail(file)


def __check_output(
    result: str,
    line_checks: Sequence[Callable[[str], bool]] = [],
    file_checks: Sequence[Callable[[str], bool]] = [],
):
    for line in result.split("\n"):
        for check in line_checks:
            if not check(line):
                pytest.fail(line)

    for check in file_checks:
        if not check(result):
            pytest.fail(result)


def test_process_rules_file_lines(tmp_path):
    rules = tmp_path / "multiline.rules"
    lines = (
        'alert tcp any any -> any any (msg:"Bad"; \\',
        "    priority:high; sid:1;)",
        'alert tcp any any -> any any (msg:"Single"; sid:2; rev:1;)',
        'alert tcp any any -> any any (msg:"Multi"; \\',
        "    sid:3; rev:1;)",
    )
    rules.write_text("\n".join(lines) + "\n", encoding="utf-8")

    output = suricata_check.process_rules_file(str(rules), evaluate_disabled=False)

    assert [
        (
            suricata_check.utils.checker.get_rule_option(report.rule, "sid", int),
            report.line_begin,
            report.line_end,
        )
        for report in output.rules
    ] == [(1, 1, 2), (2, 3, 3), (3, 4, 5)]


_DISABLED_MULTILINE_LINES = (
    'alert tcp any any -> any any (msg:"Enabled"; sid:1; rev:1;)',
    '# alert tcp any any -> any any (msg:"Disabled"; \\',
    "    sid:2; rev:1;)",
    '#alert tcp any any -> any any (msg:"Disabled"; \\',
    "    sid:3; \\",
    "    rev:1;)",
    'alert tcp any any -> any any (msg:"Enabled"; \\',
    "    sid:4; rev:1;)",
)


@pytest.mark.parametrize(
    ("evaluate_disabled", "expected"),
    [
        pytest.param(False, [(1, 1, 1), (4, 7, 8)], id="skipped"),
        pytest.param(
            True,
            [(1, 1, 1), (2, 2, 3), (3, 4, 6), (4, 7, 8)],
            id="evaluated",
        ),
    ],
)
def test_process_rules_file_disabled_multiline_rules(
    tmp_path,
    evaluate_disabled,
    expected,
):
    rules = tmp_path / "disabled.rules"
    rules.write_text("\n".join(_DISABLED_MULTILINE_LINES) + "\n", encoding="utf-8")

    output = suricata_check.process_rules_file(
        str(rules),
        evaluate_disabled=evaluate_disabled,
    )

    assert [
        (
            suricata_check.utils.checker.get_rule_option(report.rule, "sid", int),
            report.line_begin,
            report.line_end,
        )
        for report in output.rules
    ] == expected
    assert all(
        report.rule.enabled is (report.rule.raw[0] != "#") for report in output.rules
    )


def __main__():
    pytest.main()
