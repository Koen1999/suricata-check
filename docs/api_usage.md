---
myst:
    html_meta:
        "description lang=en": "suricata-check offers an API that exposes more functionality than the CLI and makes it easy to build on its existing functionality."
        "keywords": "Suricata, rules, ruleset, suricata-check, API, Python"
---
# API Usage

Sometimes it may be more convenient to avoid the CLI and instead use the module directly, which exposes more functionality and may be easier to extend if your project also uses Python. Below, we describe several use cases you may encounter and how to address them using the functionality exposed by {py:obj}`suricata_check`.

All publicly exposed modules, classes, and methods are documented and typed such that IDEs such as Visual Studio Code will provide useful information and suggestions as you write code using {py:obj}`suricata_check`.

## Analyze a single rule

In order to analyze a single rule using the module, you first need to parse the rule by constructing a {py:obj}`suricata_check.utils.rule.Rule` from its text.
Thereafter, you can process it using {py:obj}`suricata_check.analyze_rule` as follows to obtain a {py:obj}`suricata_check.utils.checker_typing.RuleReport`.

```python
import suricata_check

rule = """\
alert ip any any -> any any (msg:"Some msg"; sid:1;)"""
parsed_rule = suricata_check.utils.rule.Rule(rule)

rule_report = suricata_check.analyze_rule(parsed_rule)
```

Parsing a rule can fail in two ways, which `Rule(raw)` reports with two errors:

- It raises a {py:obj}`suricata_check.utils.rule.NotARuleError` if the text is not shaped like a rule at all, which is the case for a comment or a blank line: there is no header followed by an options region between parentheses. Its message is `Not shaped like a rule: expected a header followed by options in parentheses`.
- It raises a {py:obj}`suricata_check.utils.rule.ParsingError` if the text is shaped like a rule, but its header is invalid: it does not consist of seven fields (whitespace inside balanced square brackets belongs to a field), its square brackets are unbalanced, or the action is unknown. The known actions are `alert`, `pass`, `drop`, `reject`, `rejectsrc`, `rejectdst` and `rejectboth`. It also raises it for an option without a name, such as `:x;`.

`NotARuleError` is a subclass of `ParsingError`, so catch it first when you want to skip text that is not a rule, and catch `ParsingError` alone to handle both. The message of a `ParsingError` gives the reason, such as `The header has 6 fields, expected 7` or `Option without a name: ':x'`, but not the rule text, which you already have. A comment that ends in parentheses, such as `# See the docs (link)`, is shaped like a rule, so it raises a `ParsingError` for its header, not a `NotARuleError`. To read the rules of a rules file, which skips comments and blank lines, use `parse_rules_file`, see [Reading rules files](#reading-rules-files).

`rule.raw` is the text exactly as it was parsed, including the `#` of a disabled rule and any surrounding whitespace, and `str(rule)` returns it as well. Every other attribute of the rule is derived from it: `rule.enabled` is `False` when the text starts with `#`, `rule.header` is the text before the opening parenthesis, such as `alert ip any any -> any any`, `rule.body` the text from the opening up to and including the closing parenthesis, such as `(msg:"Some msg"; sid:1;)`, and `rule.action`, `rule.proto`, `rule.source_addr`, `rule.source_port`, `rule.direction`, `rule.dest_addr` and `rule.dest_port` the seven fields of the header.

Parseable rules need not be valid Suricata rules. Option values are not checked, so `Rule(raw)` keeps every option as it is written, including `sid:abc` and a `msg` without a value. It also accepts a last option that does not end with a semicolon. Such a rule can still be inspected and repaired, for example with `rule.update_option`. {py:obj}`suricata_check.utils.regex.is_valid_rule` checks whether a parsed rule follows the Suricata rule syntax, and {py:obj}`suricata_check.utils.regex.get_invalid_rule_reason` returns why it does not, or `None` for a valid rule: `The rule has text after the closing parenthesis of its options`, such as a trailing comment that ends with a parenthesis, `The last option does not end with a semicolon`, or `The rule does not follow the Suricata rule syntax` for any other invalid rule. Neither checks option values, so both accept `sid:abc` and a `msg` without a value. For a rule that is not valid, {py:obj}`suricata_check.analyze_rule` raises a {py:obj}`suricata_check.utils.checker_typing.InvalidRuleError`. To handle all cases, you can use the following:

```python
from suricata_check.utils.checker_typing import InvalidRuleError
from suricata_check.utils.regex import get_invalid_rule_reason
from suricata_check.utils.rule import NotARuleError, ParsingError, Rule

try:
    parsed_rule = Rule(rule)
except NotARuleError:
    print("The text is not a rule.")
except ParsingError as e:
    print(f"The rule cannot be parsed: {e}")
else:
    try:
        rule_report = suricata_check.analyze_rule(parsed_rule)
    except InvalidRuleError:
        print(f"The rule is invalid: {get_invalid_rule_reason(parsed_rule)}")
```

### Rule options

Every entry of `rule.options` is a {py:obj}`suricata_check.utils.rule.RuleOption`, which holds the text of the option in the rule as its `raw`, such as `sid:1` or `noalert`. Like `rule.raw` for a rule, `option.raw` is the single source of truth for an option, and it is the exact text of the option in `rule.raw`. `option.name` is the text before the first `:` and `option.value` the text after it, both without surrounding whitespace, and `option.value` is `None` for an option without a `:`, such as `noalert`.

Options with comma-separated suboptions (`flow`, `flowbits`, `xbits`, `metadata`, `threshold`, `detection_filter` and `requires`) are a {py:obj}`suricata_check.utils.rule.NestedRuleOption`, which offers a structured view of the suboptions:

- `nested_keys`, the comma-separated suboptions (commas inside double quotes do not split).
- `nested_pairs`, each suboption split on its first whitespace into a key and an optional value, e.g. `track by_src` gives `("track", "by_src")` and `to_server` gives `("to_server", None)`. Keys may repeat, as they often do in `metadata`.
- `get_suboption_indices(key)` and `get_suboption_indices_with_value(key, value)`, the positions in `nested_keys` of the suboptions with that key, or with that key and value.

A nested option is a read-only view, like every option: edit its suboptions with the suboption methods of the rule that holds it, see [Editing rules](#editing-rules). Other options, such as `msg` or `reference`, have no suboptions.

`rule.get_options(name)` returns the options with that name. When you pass one of the names above as a literal, such as `rule.get_options("metadata")`, type checkers know that it returns `NestedRuleOption` instances, so you can use `nested_keys` without an `isinstance` check. {py:obj}`suricata_check.utils.rule.NestedOptionName` is the type of these names.

```python
rule = suricata_check.utils.rule.Rule(
    'alert tcp any any -> any any (msg:"Example"; threshold:type limit, track by_src, count 1, seconds 60; sid:1;)'
)
(threshold,) = rule.get_options("threshold")
threshold.nested_pairs  # (("type", "limit"), ("track", "by_src"), ...)
rule.update_suboption("threshold", "track by_src", "track by_dst").options[1].raw
# "threshold:type limit, track by_dst, count 1, seconds 60"
```

Options are immutable and hashable, and they compare as values: two options are equal when they have the same `name` and `value`, whatever their class and the whitespace around the name and the value. So `RuleOption("sid: 1")` equals `RuleOption("sid:1")`, and `RuleOption("flow:established")` equals the `NestedRuleOption` that `create_option("flow", "established")` returns. Whitespace inside a value does count, so `metadata:a 1` and `metadata:a  1` are not equal, and an option never equals a string. Compare `option.raw` to compare the text of two options. Use {py:obj}`suricata_check.utils.rule.create_option` to create the type of option that a rule holds for a name, with the text `name:value`, or `name` when the value is `None`. It raises a `ValueError` when that text does not read back as the name and value, such as for a name with a `:` or a value with surrounding whitespace.

The options of a rule also know where they are in it. `option.position` is an {py:obj}`suricata_check.utils.rule.OptionPosition`: `position.index` is the index of the option in `rule.options`, `rule.raw[position.start:position.stop]` is the option text, and `rule.raw[position.start:position.end]` adds its `;` and the whitespace up to the next option. `option.original_raw` is the text of the option in the text that its rule was first parsed from, or `None` for an option that an edit inserted, and `option.modified` tells whether `option.raw` differs from it, see [Editing rules](#editing-rules). Only a rule sets `position` and `original_raw`, so both are `None` for an option that no rule holds, such as one made with `RuleOption(raw)` or `create_option`, or derived from another option with `dataclasses.replace(option, raw=...)`. Neither affects equality.

```python
from suricata_check.utils.rule import create_option

rule = suricata_check.utils.rule.Rule('alert tcp any any -> any any (msg:"Example"; sid: 1;)')
sid = rule.options[1]
print(sid == create_option("sid", "1"), sid.raw == create_option("sid", "1").raw)
# True False
print(sid.position)
# OptionPosition(index=1, start=45, stop=51, end=52)
print(repr(sid))
# RuleOption(raw='sid: 1', original_raw='sid: 1')
```

### Editing rules

Rules are immutable and hashable too, so you can use them as dictionary keys and set members. Assigning an attribute, such as `rule.raw = ...`, raises a `dataclasses.FrozenInstanceError`. Instead, modify a rule with the edit methods below: each returns a new rule and leaves the original untouched, so use the return value. The edit methods keep track of what they change, as described below. `Rule(raw)` and `dataclasses.replace(rule, raw=...)` start a new rule from its text instead, which is not modified and whose options are not modified.

All options are treated alike, whether they are `sid`, `msg` or `content`. An option to edit is given either by its name, when that is enough to find it, or as the option itself, taken from the rule with `rule.options` or `rule.get_options(name)`. In the edit methods, a value of `None` always means an option without a value, such as `noalert`:

- `rule.add_option(name, value)` appends an option, or inserts it before the option at `index=`.
- `rule.update_option(name, value)` sets the value of the only option with that name, and raises a `ValueError` when the rule has several. To update one of several, pass it to `replace_option`, as in `rule.replace_option(rule.get_options("reference")[1], create_option("reference", value))`. `update_option` compares values, so updating an option to the value it already has, such as `sid: 1` to `1`, returns the rule itself and keeps its whitespace.
- `rule.replace_option(old, new)` writes the text of the option `new`, such as one from `create_option`, in the place of the option `old`. Pass an option taken from the rule as `old`, from `rule.options` or `rule.get_options(name)`, to replace that very option, also when the rule has several equal options, such as two `nocase`, as in `rule.replace_option(rule.options[4], new)`. An option that no rule holds, such as one from `create_option` or `RuleOption(text)`, replaces the only option of the rule that equals it, by name and value, and a `ValueError` is raised when the rule has no such option or several. An option taken from another rule, or from an earlier version of this rule, raises a `ValueError`, because it may no longer be the option it was: after an edit, take the options to replace from the new rule. `replace_option` compares text, so a replacement that only changes whitespace, such as `sid: 1` by `sid:1`, is performed.
- `rule.remove_option(name)` removes every option with that name. `rule.remove_option(option)` removes only that option, which is found as by `replace_option`, so `rule.remove_option(create_option(name, value))` removes the only option with that name and value.
- `rule.move_option(option, new_index)` moves an option, found as by `replace_option`, to the index `new_index` in `rule.options`, keeping its text.
- `rule.add_suboption(name, entry)`, `rule.update_suboption(name, old, new)` and `rule.remove_suboption(name, entry)` edit the comma-separated suboptions of a `NestedRuleOption`, such as `metadata` or `flow`. They splice the change into the text of the option, so the text of the other suboptions is kept as it is, and check that the new text reads back as the suboptions that the edit intended: a suboption added after one with an unbalanced double quote, for example, would read back as part of that suboption. A new suboption is separated from the last one by the text between the first two suboptions, or by the usual separator of the option (a comma for `flow`, `flowbits` and `xbits`, and a comma followed by a space for the others) when there are fewer than two. `add_suboption` adds the entry to the last option with that name, or adds the option when the rule has none, and `remove_suboption` removes the options that are left without suboptions. It also removes empty options with that name that were already there, such as `metadata:;`, and emits a `UserWarning` for each, since that removal was not asked for.
- `rule.move_suboption(name, old_index, new_index)` moves a suboption to another position within its option, keeping its text. The indices are positions in the suboptions of all options with that name, in rule order: `[key for option in rule.get_options(name) for key in option.nested_keys]`.
- `rule.set_enabled(enabled)` returns a new rule with its enabled state set: it removes the `#` of a disabled rule, together with the whitespace after it, or inserts a `#` and a space before the header of an enabled rule. For a rule that already has that state, it returns the rule itself.

An edit that cannot be performed raises a `ValueError`: removing, updating, replacing or moving an option that the rule does not have, replacing an option `old` that is held by another rule or by an earlier version of the rule, or that no rule holds and that equals several of its options, an `index` that is out of range, adding an option with a name and value that the rule already has (unless you pass `allow_duplicate=True`), an option whose text does not read back as its name and value (see {py:obj}`suricata_check.utils.rule.create_option`), using a suboption method for an option that has no suboptions, such as `msg`, adding, updating or removing a suboption that is already present or missing, adding or updating a value that is not a single suboption, such as `""`, `" a 1"` or `"a 1, b 2"`, a suboption edit whose option text does not read back as the intended suboptions, or an edit whose rule text does not read back as the intended options, see below. An edit whose result equals the rule, such as updating an option to the value it already has, returns the rule itself.

```python
rule = suricata_check.utils.rule.Rule('alert tcp any any -> any any (msg:"Example"; sid:1;)')

updated = rule.add_suboption("metadata", "updated_at 2026_01_01").add_option("rev", "2")
print(updated.raw)
# alert tcp any any -> any any (msg:"Example"; sid:1; metadata:updated_at 2026_01_01; rev:2;)
print(rule.raw)
# alert tcp any any -> any any (msg:"Example"; sid:1;)
print([option.raw for option in updated.options if option.modified])
# ['metadata:updated_at 2026_01_01', 'rev:2']
```

Each edit is spliced into `rule.raw`, and the new rule is parsed from that text, so the formatting of the parts you did not touch is preserved and the options always match the text. Option values are written exactly as given and are not checked against the Suricata syntax, so a `msg` must include its quotes, and a `;` in a value must be escaped, as in `msg:"a\; b"`. Use {py:obj}`suricata_check.utils.regex.is_valid_rule` to check the edited rule. The options parsed from the new text must be the options that the edit intended, with the same text, or the edit raises a `ValueError` that names the intended options and gives the edited rule text. A value with an unescaped `;`, for example, would read back as two options, and a value that ends in a backslash would escape the `;` after it:

```python
try:
    rule.update_option("msg", '"a; b"')
except ValueError as e:
    print(e)
# The edited rule does not read back as the options ('msg:"a; b"', 'sid:1'): alert tcp any any -> any any (msg:"a; b"; sid:1;)
```

An edit raises a {py:obj}`suricata_check.utils.rule.ParsingError`, which is a `ValueError` as well, when its text can no longer be parsed as a rule. Its message gives the reason and the edited rule text: `The edited rule is invalid (Not shaped like a rule: expected a header followed by options in parentheses): ...` for a value with a newline, for example, and `The edited rule is invalid (Option without a name: ':b"'): ...` for the value `"a;:b"`.

The new rule keeps the `original_raw` of the rule it was derived from, which is the text that the first rule was parsed from. `updated.modified` tells whether `updated.raw` differs from `updated.original_raw`, so it also covers changes outside the options, such as enabling or disabling the rule with `set_enabled`, and a rule whose edits were undone is no longer modified. The edit methods keep track of the `original_raw` of the options too. An option keeps it when the rule is edited elsewhere and when the option is moved, and an inserted option has none, as for `add_option`, or `add_suboption` for a rule without that option. An option that takes the place of another one, with `update_option`, `replace_option` or a suboption method of the rule, takes over the `original_raw` of the option it replaces, whatever option you pass. So `option.modified` tells whether the text at that place changed since the rule was parsed, and replacing an option by its original text makes it unmodified again. Two rules are equal when their `raw` is equal, regardless of `original_raw`.

```python
replaced = rule.replace_option(rule.options[1], create_option("sid", "2"))
print(repr(replaced.options[1]))
# RuleOption(raw='sid:2', original_raw='sid:1')
print(replaced.replace_option(replaced.options[1], create_option("sid", "1")).modified)
# False
```

You can further inspect the rule report, which is implemented as a dataclass, through its attributes, or convert it to a dictionary with `rule_report.to_dict()`.

```python
print(rule_report.rule.raw)

print("Number of issues found: " + str(len(rule_report.issues)))

```

## Inspecting issues

Similar to the rule report, issues are represented by dataclasses, which you can convert to dictionaries with `issue.to_dict()`. `issue.rule` is the rule that the issue was found in. An issue is immutable: checkers create it with its `severity`, `checker` and `rule`, the rule report fills in its `rule` on a copy when it has none, and assigning an attribute raises a `dataclasses.FrozenInstanceError`. Use `dataclasses.replace(issue, ...)` to get a copy with other values. Issues compare and hash by their code, message, severity and checker, so you can collect them in a set.

`issue.hash` is a fingerprint of the issue that is the same in every run: the BLAKE2b digest of its code, its checker and the `gid:sid` of its rule, with a gid of 1 when the rule has no `gid` option. It stays the same when the rule is edited otherwise, such as when its `rev` is bumped or another issue in it is fixed. The message is not part of it, so issues with the same code on the same rule share a fingerprint. For a rule without a `sid`, `rule.hash`, the BLAKE2b digest of the rule text, takes the place of `gid:sid`. The GitLab report of the CLI uses it as the fingerprint of each issue.

```python
print(rule_report.rule.raw)

for issue in rule_report.issues:
    print(issue.code)
    print(issue.message)

```

## Selecting checkers

Sometimes you may only be interested in running a single checker, or in enabling or disabling certain codes, as with the CLI. You can do so by passing checkers to {py:obj}`suricata_check.analyze_rule`.

```python
checkers = suricata_check.get_checkers(include=("M.*",), exclude=tuple())

rule_report = suricata_check.analyze_rule(parsed_rule, checkers=checkers)
```

If you have written a checker that implements the `CheckerInterface` as described in [CONTRIBUTING](./contributing.md), {py:obj}`suricata_check.get_checkers` discovers it. Any other class (e.g. `MyOwnChecker`) that implements {py:obj}`suricata_check.checkers.interface.CheckerInterface` can be passed to {py:obj}`suricata_check.analyze_rule` directly as follows:

```python
rule_report = suricata_check.analyze_rule(parsed_rule, checkers=[MyOwnChecker()])
```

## Reading rules files

{py:obj}`suricata_check.utils.rule.parse_rules_file` reads the rules in a rules file, in file order, without checking them. It is a generator: it reads the file line by line while you iterate it, so even a large ruleset needs little memory. It yields each rule as a {py:obj}`suricata_check.utils.rule.ParsedRule`, which holds the `rule` and the numbers of the first and the last line it was read from, `line_begin` and `line_end`, counting from 1. For example, for this rules file:

```text
# Example rules
alert tcp any any -> any any (msg:"One"; sid:1;)
# alert tcp any any -> any any (msg:"Two"; sid:2;)
alert tcp any any -> any any (msg:"Three"; \
    sid:3;)
alert tcp any any -> any (msg:"Four"; sid:4;)
alert tcp any any -> any any (msg:"Five"; sid:5)
```

```python
from suricata_check.utils.rule import parse_rules_file

for parsed_rule in parse_rules_file("example.rules"):
    print(parsed_rule.line_begin, parsed_rule.line_end, parsed_rule.rule.raw)
# 2 2 alert tcp any any -> any any (msg:"One"; sid:1;)
# 3 3 # alert tcp any any -> any any (msg:"Two"; sid:2;)
# 4 5 alert tcp any any -> any any (msg:"Three"; sid:3;)
# 7 7 alert tcp any any -> any any (msg:"Five"; sid:5)
```

A rule continues on the next line when its line ends with a backslash. The lines of such a multiline rule are joined without the backslash and without the whitespace at the start of each line after the first, and the `raw` of each rule is its text without surrounding whitespace. Blank lines are skipped. Disabled rules are returned as well, with `rule.enabled` set to `False`, unless you pass the keyword argument `include_disabled=False`. It skips all text that starts with a `#`, which includes, as in Suricata, a multiline rule whose first line starts with a `#`.

Text that cannot be parsed as a rule is skipped and logged through the logger `suricata_check.utils.rule._file`, with the number of its last line. Text that starts with a `#` gives a warning, `Ignoring comment on line 1: # Example rules` above, and any other text an error with the reason, `Error parsing rule on line 6: alert tcp any any -> any (msg:"Four"; sid:4;) (The header has 6 fields, expected 7)` above. Rules that can be parsed are returned even when they are invalid, such as the rule on line 7, whose last option does not end with a semicolon, so you can inspect or repair them. To keep only the valid rules, filter them with {py:obj}`suricata_check.utils.regex.is_valid_rule`:

```python
from suricata_check.utils.regex import is_valid_rule

rules = [p.rule for p in parse_rules_file("example.rules") if is_valid_rule(p.rule)]
```

`parse_rules_file` reads the file as UTF-8. Pass `encoding` for a file in another encoding, as in `parse_rules_file("example.rules", encoding="latin-1")`. It raises an `OSError` when the file cannot be read, such as a `FileNotFoundError` when it does not exist, and a `UnicodeDecodeError` when the file holds bytes that are not valid in that encoding. A byte order mark at the start of the file is ignored.

Because the rules are streamed, the file is only opened once you start iterating, so these errors are raised by the iteration rather than by the call. The file is decoded in chunks while it is read, so a `UnicodeDecodeError` may come after the rules before the invalid bytes have been yielded. The file is closed when the iteration ends, or, when you stop early, when the generator is closed or garbage collected. To iterate the rules more than once, or to know how many there are, collect them first with `list(parse_rules_file(path))`.

## Processing rulesets

Similar to the CLI, it is possible to process entire rulesets at once using {py:obj}`suricata_check.process_rules_file`. This function also accepts the checkers to use. It reads the rules with `parse_rules_file`, see [Reading rules files](#reading-rules-files), as UTF-8 unless you pass another `encoding`. With `evaluate_disabled=False`, it skips disabled rules, including a multiline rule whose first line starts with a `#`, as Suricata does. It logs every rule that is not valid as an error with the reason from {py:obj}`suricata_check.utils.regex.get_invalid_rule_reason`, such as `Invalid rule on line 7: alert tcp any any -> any any (msg:"Five"; sid:5) (The last option does not end with a semicolon)`, and checks the other rules. The report of each rule holds the lines it was read from as `line_begin` and `line_end`.

```python
from suricata_check.checkers.styleguide import MetadataChecker

ruleset_report = suricata_check.process_rules_file(
    "/var/lib/suricata/rules/suricata.rules",
    evaluate_disabled=True,
    checkers=[MetadataChecker()]
)

for rule_report in ruleset_report.rules:
    has_issues = len(rule_report.issues) > 0
    if has_issues:
        print(rule_report.rule.raw)
```
