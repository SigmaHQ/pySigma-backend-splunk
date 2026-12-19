"""Tests of the search terms that prefilter the events matched by regular expressions."""

from typing import Optional

import pytest
from sigma.collection import SigmaCollection
from sigma.types import SigmaRegularExpressionFlag, SpecialChars

from sigma.backends.splunk import SplunkBackend
from sigma.backends.splunk.prefilter import regex_prefilter
from sigma.pipelines.splunk import splunk_cim_data_model


def prefilter(regex: str, *flags: SigmaRegularExpressionFlag) -> Optional[str]:
    value = regex_prefilter(regex, set(flags))
    if value is None:
        return None
    return "".join(
        "*" if part is SpecialChars.WILDCARD_MULTI else part for part in value.s
    )


@pytest.mark.parametrize(
    ("regex", "expected"),
    [
        # unanchored: the first term starts with a wildcard and isn't looked up in the index
        pytest.param("xxx.yyy", None, id="dot"),
        pytest.param("xxx[a-f]+yyy", None, id="class"),
        pytest.param("foo", None, id="literal"),
        pytest.param("\\bword\\b", None, id="word_boundary"),
        pytest.param("^.*xxx.yyy.*$", None, id="leading_dot_star"),
        # a later term starts with a literal character and is looked up in the index
        pytest.param("xxx\\W yyy", "*xxx* yyy*", id="unanchored_later_term"),
        pytest.param("foo bar.baz", "*foo bar*", id="unanchored_later_term_gap"),
        pytest.param("a\\(b[a-f]+c", "*a(b*c*", id="unanchored_bracket"),
        pytest.param("x-yy.z", None, id="unanchored_dash"),
        # anchored: a gap that may match a major breaker ends the prefilter
        pytest.param("^xxx.yyy$", "xxx*", id="anchored_dot"),
        pytest.param("^xxx.*yyy", "xxx*", id="anchored_dot_star"),
        pytest.param("^xxx[a-f]+yyy$", "xxx*yyy", id="anchored_class"),
        pytest.param("^xxx[A-Fa-f0-9_]{2,}yyy$", "xxx*yyy", id="anchored_ranges"),
        pytest.param("^xxx\\d+yyy", "xxx*yyy*", id="anchored_digits"),
        pytest.param("^xxx\\w+yyy", "xxx*yyy*", id="anchored_word_chars"),
        pytest.param("^xx[\\w.]+yy$", "xx*yy", id="anchored_class_minor_breaker"),
        pytest.param("^xx[a-z-]+yy$", "xx*", id="anchored_class_with_dash"),
        pytest.param("^xx[a-z%]+yy$", "xx*", id="anchored_class_with_percent"),
        pytest.param("^xx[^a]yy$", "xx*", id="anchored_negated_class"),
        pytest.param("^xx\\syy$", "xx*", id="anchored_whitespace"),
        pytest.param("^ab?c$", "a*c", id="anchored_optional_literal"),
        pytest.param("^a b?c$", "a *c", id="optional_literal_after_breaker"),
        pytest.param("^foo$", "foo", id="anchored_literal"),
        pytest.param("\\Afoo\\z", "foo", id="anchored_escapes"),
        # a major breaker in the literal text starts a new search term
        pytest.param("^foo bar.baz", "foo bar*", id="breaker_then_gap"),
        pytest.param("^foo .bar", "foo *bar*", id="breaker_then_leading_gap"),
        pytest.param("^foo\\(.*", "foo(*", id="literal_breaker"),
        pytest.param("x yy.z", "*x yy*", id="unanchored_breaker_then_gap"),
        pytest.param("^a-.b", "a-*", id="dash_may_start_term"),
        pytest.param("^a%.b", "a%*", id="percent_may_start_term"),
        # Splunk can't escape * in search terms
        pytest.param("^literal\\*star$", "literal*", id="literal_star"),
        pytest.param("^\\*foo$", None, id="leading_literal_star"),
        # Windows paths
        pytest.param("^C:\\\\Windows\\\\.*\\.exe$", "C:\\Windows\\*", id="path"),
        pytest.param("\\\\(?:cmd|powershell)\\.exe$", None, id="path_group"),
        pytest.param("^[^\\\\]+\\\\x$", None, id="path_negated_class"),
        # escapes
        pytest.param("^abc\\x41.d", "abcA*", id="hex_escape"),
        pytest.param("^a\\x{42}c", "aBc*", id="hex_escape_braces"),
        pytest.param("^a\\tb", "a*", id="tab"),
        pytest.param("^a\\nb", "a*", id="line_break"),
        pytest.param('say "hel+o"', '*say "he*o"*', id="double_quote"),
        pytest.param("^x\\1y", "x*", id="back_reference"),
        pytest.param("^ab\\Qc.d\\E", "ab*", id="quoted_sequence"),
        pytest.param("^a\\p{L}b", "a*", id="unicode_property"),
        pytest.param("^a\\u00e4b", "a*", id="non_ascii"),
        pytest.param("^a{b", "a{b*", id="literal_brace"),
        # groups
        pytest.param("^ab(?=c)cd$", "abcd", id="lookahead"),
        pytest.param("^ab(?<!x)cd$", "abcd", id="lookbehind"),
        pytest.param("^ab(?:cd)+ef", "ab*", id="group"),
        pytest.param("^ab(c|d)ef", "ab*", id="group_alternation"),
        pytest.param("^a(?#comment)b", "ab*", id="comment"),
        pytest.param("(?i)^abc.def", "abc*", id="inline_ignorecase"),
        pytest.param("(?s)^abc.def", "abc*", id="inline_dotall"),
        pytest.param("^ab(?i)cd", "abcd*", id="inline_flag_later"),
        pytest.param("^ab(?x)c d", "ab*", id="inline_extended"),
        # no prefilter
        pytest.param("a|b", None, id="alternation"),
        pytest.param("foo|bar.baz", None, id="alternation_with_literals"),
        pytest.param(".*", None, id="dot_star"),
        pytest.param("^[a-z]+$", None, id="class_only"),
        pytest.param("(?m)^abc", None, id="inline_multiline"),
        pytest.param("^- -$", None, id="breakers_only"),
        pytest.param("[", None, id="invalid_class"),
        pytest.param("(ab", None, id="invalid_group"),
        pytest.param("ab)", None, id="unbalanced_group"),
        pytest.param("*ab", None, id="leading_quantifier"),
        pytest.param("\\Gab", None, id="unsupported_anchor"),
    ],
)
def test_regex_prefilter(regex, expected):
    assert prefilter(regex) == expected


def test_regex_prefilter_multiline():
    """Anchors match at line breaks in multiline mode."""
    assert prefilter("^xxx.yyy$", SigmaRegularExpressionFlag.MULTILINE) is None
    assert prefilter("^a b.c", SigmaRegularExpressionFlag.MULTILINE) == "*a b*"


@pytest.mark.parametrize(
    "flag",
    [SigmaRegularExpressionFlag.IGNORECASE, SigmaRegularExpressionFlag.DOTALL],
)
def test_regex_prefilter_flags_without_effect(flag):
    assert prefilter("^xxx[a-f]+yyy$", flag) == "xxx*yyy"


def convert(detection: str, output_format: str = "default"):
    return SplunkBackend().convert(
        SigmaCollection.from_yaml("""
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
""" + detection),
        output_format,
    )


def test_splunk_regex_prefilter_anchored():
    assert convert("""
    sel:
        fieldA|re: '^xxx[a-f]+yyy$'
    condition: sel
""") == ['fieldA="xxx*yyy"\n| regex fieldA="^xxx[a-f]+yyy$"']


def test_splunk_regex_prefilter_and():
    assert (
        convert("""
    sel:
        fieldA|re: '^C:\\\\Windows\\\\.*\\.exe$'
        fieldB: foo
    condition: sel
""")
        == [
            'fieldA="C:\\\\Windows\\\\*" fieldB="foo"\n'
            '| regex fieldA="^C:\\\\\\\\Windows\\\\\\\\.*\\\\.exe$"'
        ]
    )


def test_splunk_regex_prefilter_double_quote():
    assert convert("""
    sel:
        fieldA|re: 'say "hel+o"'
    condition: sel
""") == ['fieldA="*say \\"he*o\\"*"\n| regex fieldA="say \\"hel+o\\""']


def test_splunk_regex_prefilter_alternation():
    assert convert("""
    sel:
        fieldA|re: 'foo|bar'
    condition: sel
""") == ['*\n| regex fieldA="foo|bar"']


def test_splunk_regex_prefilter_negated():
    """A negated prefilter would remove events that don't match the regular expression."""
    assert convert("""
    sel:
        fieldA: valueA
    filter:
        fieldB|re: '^xxx[a-f]+yyy$'
    condition: sel and not filter
""") == ['fieldA="valueA"\n| regex fieldB!="^xxx[a-f]+yyy$"']


def test_splunk_regex_prefilter_or():
    """An OR-ed prefilter would remove events that only match the other operand."""
    query = convert("""
    sel1:
        fieldA|re: '^xxx[a-f]+yyy$'
    sel2:
        fieldB: valueB
    condition: 1 of sel*
""")[0]
    assert "xxx*yyy" not in query


def test_splunk_regex_prefilter_keyword():
    assert convert("""
    sel:
        fieldA: valueA
    keywords:
        '|re': 'foo xxx[a-f]+yyy'
    condition: sel and keywords
""") == ['fieldA="valueA" "*foo xxx*yyy*"\n| regex _raw="foo xxx[a-f]+yyy"']


def test_splunk_regex_prefilter_unanchored():
    """A prefilter that starts with a wildcard isn't looked up in the index."""
    assert convert("""
    sel:
        fieldA|re: 'xxx[a-f]+yyy'
    condition: sel
""") == ['*\n| regex fieldA="xxx[a-f]+yyy"']


def test_splunk_regex_prefilter_single_wildcard_keyword():
    assert convert("""
    keywords:
        - 'foo xxx?yyy'
    condition: keywords
""") == ['"*foo xxx*"\n| regex _raw="(?i)foo xxx.yyy"']


def test_splunk_regex_prefilter_data_model():
    query = SplunkBackend(processing_pipeline=splunk_cim_data_model()).convert(
        SigmaCollection.from_yaml("""
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine|re: '^xxx[a-f]+yyy'
    condition: sel
"""),
        "data_model",
    )[0]
    assert ' where Processes.process="xxx*yyy*" by ' in query
    assert '| regex Processes.process="^xxx[a-f]+yyy"' in query
