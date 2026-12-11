import pytest
from sigma.backends.splunk import SplunkSPL2Backend
from sigma.collection import SigmaCollection


@pytest.fixture
def spl2_backend():
    return SplunkSPL2Backend()


def test_spl2_and_expression(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """
    )
    assert spl2_backend.convert(rule) == [
        'FROM main WHERE lower(fieldA)="valuea" AND lower(fieldB)="valueb"'
    ]


def test_spl2_or_expression(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: 1 of sel*
        """
    )
    assert spl2_backend.convert(rule) == [
        'FROM main WHERE lower(fieldA)="valuea" OR lower(fieldB)="valueb"'
    ]


def test_spl2_and_or_expression(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA1
                        - valueA2
                    fieldB:
                        - valueB1
                        - valueB2
                condition: sel
        """
    )
    assert spl2_backend.convert(rule) == [
        'FROM main WHERE (lower(fieldA) IN ("valuea1", "valuea2")) AND (lower(fieldB) IN ("valueb1", "valueb2"))'
    ]


def test_spl2_or_and_expression(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA1
                    fieldB: valueB1
                sel2:
                    fieldA: valueA2
                    fieldB: valueB2
                condition: 1 of sel*
        """
    )
    assert spl2_backend.convert(rule) == [
        'FROM main WHERE lower(fieldA)="valuea1" AND lower(fieldB)="valueb1" OR lower(fieldA)="valuea2" AND lower(fieldB)="valueb2"'
    ]


def test_spl2_in_expression(spl2_backend: SplunkSPL2Backend):
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB
                        - valueC
                condition: sel
        """
            )
        )
        == ['FROM main WHERE lower(fieldA) IN ("valuea", "valueb", "valuec")']
    )


def test_spl2_in_expression_with_wildcards(spl2_backend: SplunkSPL2Backend):
    """Wildcards in IN lists should be converted to individual LIKE expressions."""
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB*
                        - valueC
                condition: sel
        """
            )
        )
        == [
            'FROM main WHERE lower(fieldA)="valuea" OR lower(fieldA) LIKE "valueb%" OR lower(fieldA)="valuec"'
        ]
    )


def test_spl2_not_expression(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                filter:
                    fieldB: valueB
                condition: sel and not filter
        """
    )
    assert spl2_backend.convert(rule) == [
        'FROM main WHERE lower(fieldA)="valuea" AND NOT lower(fieldB)="valueb"'
    ]


def test_spl2_wildcard_match(spl2_backend: SplunkSPL2Backend):
    """Wildcards in the middle of a string should use LIKE."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: val*ue
                condition: sel
        """
    )
    assert spl2_backend.convert(rule) == ['FROM main WHERE lower(fieldA) LIKE "val%ue"']


def test_spl2_startswith(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|startswith: test
                condition: sel
        """
    )
    assert spl2_backend.convert(rule) == ['FROM main WHERE lower(fieldA) LIKE "test%"']


def test_spl2_endswith(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|endswith: .exe
                condition: sel
        """
    )
    assert spl2_backend.convert(rule) == ['FROM main WHERE lower(fieldA) LIKE "%.exe"']


def test_spl2_contains(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|contains: test
                condition: sel
        """
    )
    assert spl2_backend.convert(rule) == ['FROM main WHERE lower(fieldA) LIKE "%test%"']


def test_spl2_regex_query(spl2_backend: SplunkSPL2Backend):
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: foo.*bar
                condition: sel
        """
            )
        )
        == ["FROM main WHERE match(fieldA, /foo.*bar/)"]
    )


def test_spl2_regex_query_with_other_conditions(spl2_backend: SplunkSPL2Backend):
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: foo.*bar
                    fieldB: foo
                    fieldC: bar
                condition: sel
        """
            )
        )
        == [
            'FROM main WHERE match(fieldA, /foo.*bar/) AND lower(fieldB)="foo" AND lower(fieldC)="bar"'
        ]
    )


def test_spl2_cidr_query(spl2_backend: SplunkSPL2Backend):
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|cidr: 192.168.0.0/16
                condition: sel
        """
            )
        )
        == ['FROM main WHERE cidrmatch("192.168.0.0/16", fieldA)']
    )


def test_spl2_field_name_with_whitespace(spl2_backend: SplunkSPL2Backend):
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field name: valueA
                condition: sel
        """
            )
        )
        == ["FROM main WHERE lower('field name')=\"valuea\""]
    )


def test_spl2_exists(spl2_backend: SplunkSPL2Backend):
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|exists: yes
                        fieldB|exists: no
                    condition: sel
            """
            )
        )
        == ["FROM main WHERE fieldA IS NOT NULL AND fieldB IS NULL"]
    )


def test_spl2_null_expression(spl2_backend: SplunkSPL2Backend):
    """Test that null values produce IS NULL."""
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: null
                    condition: sel
            """
            )
        )
        == ["FROM main WHERE fieldA IS NULL"]
    )


def test_spl2_compare_gt(spl2_backend: SplunkSPL2Backend):
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|gt: 100
                condition: sel
        """
            )
        )
        == ["FROM main WHERE fieldA>100"]
    )


def test_spl2_compare_lt(spl2_backend: SplunkSPL2Backend):
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|lt: 50
                condition: sel
        """
            )
        )
        == ["FROM main WHERE fieldA<50"]
    )


def test_spl2_fields_output(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            fields:
                - fieldA
                - fieldB
            detection:
                sel:
                    fieldA: valueA
                condition: sel
        """
    )
    assert spl2_backend.convert(rule) == [
        'FROM main WHERE lower(fieldA)="valuea" | table fieldA, fieldB'
    ]


def test_spl2_module_output(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                condition: sel
        """
    )
    assert spl2_backend.convert(rule, "module") == [
        '$result = FROM main WHERE lower(fieldA)="valuea"'
    ]


def test_spl2_custom_dataset():
    backend = SplunkSPL2Backend(dataset="myindex")
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                condition: sel
        """
    )
    assert backend.convert(rule) == ['FROM myindex WHERE lower(fieldA)="valuea"']


def test_spl2_wildcard_escaping_percent(spl2_backend: SplunkSPL2Backend):
    """Literal % characters in values should be escaped."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 100%done
                condition: sel
        """
    )
    result = spl2_backend.convert(rule)
    assert result == ['FROM main WHERE lower(fieldA)="100\\%done"']


def test_spl2_wildcard_escaping_underscore(spl2_backend: SplunkSPL2Backend):
    """Literal _ characters in values should be escaped."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: some_value
                condition: sel
        """
    )
    result = spl2_backend.convert(rule)
    assert result == ['FROM main WHERE lower(fieldA)="some\\_value"']


def test_spl2_example_simple_rule(spl2_backend: SplunkSPL2Backend):
    """Test the simple example from the issue."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    ParentImage|endswith: '\\httpd.exe'
                    Image|endswith: '\\cmd.exe'
                condition: sel
        """
    )
    result = spl2_backend.convert(rule)
    assert result == [
        'FROM main WHERE lower(ParentImage) LIKE "%\\\\httpd.exe" AND lower(Image) LIKE "%\\\\cmd.exe"'
    ]


def test_spl2_backslash_escaping(spl2_backend: SplunkSPL2Backend):
    """Literal backslashes must be escaped, including a trailing one."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'C:\Temp\'
                    fieldB|endswith: 'Temp\'
                    fieldC|contains: '\a.exe'
                keywords:
                    - 'Temp\'
                condition: sel or keywords
        """
    )
    result = spl2_backend.convert(rule)
    assert result == [
        r'FROM main WHERE lower(fieldA)="c:\\temp\\" AND lower(fieldB) LIKE "%temp\\" AND '
        r'lower(fieldC) LIKE "%\\a.exe%" OR lower(_raw) LIKE "%temp\\%"'
    ]


def test_spl2_backslash_quote_cannot_break_out_of_string(
    spl2_backend: SplunkSPL2Backend,
):
    """A backslash followed by a quote must not terminate the string literal."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    Image: 'x\" OR true //'
                condition: sel
        """
    )
    result = spl2_backend.convert(rule)
    assert result == [r'FROM main WHERE lower(Image)="x\\\" or true //"']


def test_spl2_backslash_before_next_value_in_or(spl2_backend: SplunkSPL2Backend):
    """A trailing backslash must not swallow the closing quote of the next value."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    - fieldA: 'a\'
                    - fieldB: ' OR true OR fieldB='
                condition: sel
        """
    )
    result = spl2_backend.convert(rule)
    assert result == [r'FROM main WHERE lower(fieldA)="a\\" OR lower(fieldB)=" or true or fieldb="']


def test_spl2_example_exists_check(spl2_backend: SplunkSPL2Backend):
    """Test the exists check example from the issue."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    EventID: 4688
                    SubjectUserName|exists: yes
                filter:
                    TargetUserName|exists: no
                condition: sel and not filter
        """
    )
    result = spl2_backend.convert(rule)
    assert result == [
        "FROM main WHERE EventID=4688 AND SubjectUserName IS NOT NULL AND NOT TargetUserName IS NULL"
    ]


def test_spl2_backend_registration():
    """Test that the backend is properly registered."""
    from sigma.backends.splunk import backends

    assert "splunk_spl2" in backends
    assert backends["splunk_spl2"] is SplunkSPL2Backend


def test_spl2_unbound_keyword(spl2_backend: SplunkSPL2Backend):
    """Unbound keyword values should be converted to _raw LIKE expressions."""
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    - keyword1
                    - keyword2
                condition: keywords
        """
            )
        )
        == ['FROM main WHERE lower(_raw) LIKE "%keyword1%" OR lower(_raw) LIKE "%keyword2%"']
    )


def test_spl2_regex_no_double_flag(spl2_backend: SplunkSPL2Backend):
    """Regex output should not contain double (?i) flags."""
    result = spl2_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re|i: foo.*bar
                condition: sel
        """
        )
    )
    assert result == ["FROM main WHERE match(fieldA, /(?i)foo.*bar/)"]
    assert "/(?i)(?i)" not in result[0]


def test_spl2_module_output_with_fields(spl2_backend: SplunkSPL2Backend):
    """Module format should preserve table fields."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            fields:
                - fieldA
                - fieldB
            detection:
                sel:
                    fieldA: valueA
                condition: sel
        """
    )
    assert spl2_backend.convert(rule, "module") == [
        '$result = FROM main WHERE lower(fieldA)="valuea" | table fieldA, fieldB'
    ]


def test_spl2_pipeline_allowed_backends():
    """Pipelines should include splunk_spl2 in allowed_backends."""
    from sigma.pipelines.splunk import (
        splunk_windows_pipeline,
        splunk_windows_sysmon_acceleration_keywords,
        splunk_cim_data_model,
    )

    assert "splunk_spl2" in splunk_windows_pipeline().allowed_backends
    assert (
        "splunk_spl2" in splunk_windows_sysmon_acceleration_keywords().allowed_backends
    )
    assert "splunk_spl2" in splunk_cim_data_model().allowed_backends


def _convert(backend: SplunkSPL2Backend, detection: str) -> list:
    return backend.convert(
        SigmaCollection.from_yaml(
            f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
{detection}
        """
        )
    )


def test_spl2_case_insensitive_by_default(spl2_backend: SplunkSPL2Backend):
    """Plain string matches lowercase field and value because SPL2 compares case-sensitively."""
    result = _convert(
        spl2_backend,
        """
                sel:
                    Image|endswith: '\\CMD.exe'
                    CommandLine|contains: 'Invoke-Expression'
                    User: 'NT AUTHORITY\\SYSTEM'
                condition: sel
        """,
    )
    assert result == [
        'FROM main WHERE lower(Image) LIKE "%\\\\cmd.exe" AND '
        'lower(CommandLine) LIKE "%invoke-expression%" AND '
        'lower(User)="nt authority\\\\system"'
    ]


def test_spl2_cased_exact(spl2_backend: SplunkSPL2Backend):
    result = _convert(
        spl2_backend,
        """
                sel:
                    fieldA|cased: ValueA
                condition: sel
        """,
    )
    assert result == ['FROM main WHERE fieldA="ValueA"']


def test_spl2_cased_wildcards(spl2_backend: SplunkSPL2Backend):
    result = _convert(
        spl2_backend,
        """
                sel:
                    fieldA|cased|startswith: Foo
                    fieldB|cased|endswith: Bar
                    fieldC|cased|contains: Baz
                    fieldD|cased: 'A*B?C'
                condition: sel
        """,
    )
    assert result == [
        'FROM main WHERE fieldA LIKE "Foo%" AND fieldB LIKE "%Bar" AND '
        'fieldC LIKE "%Baz%" AND fieldD LIKE "A%B_C"'
    ]


def test_spl2_cased_in_list(spl2_backend: SplunkSPL2Backend):
    result = _convert(
        spl2_backend,
        """
                sel:
                    fieldA|cased:
                        - ValueA
                        - ValueB
                condition: sel
        """,
    )
    assert result == ['FROM main WHERE fieldA IN ("ValueA", "ValueB")']


def test_spl2_cased_and_uncased_values_not_merged_into_in_list(
    spl2_backend: SplunkSPL2Backend,
):
    result = _convert(
        spl2_backend,
        """
                sel1:
                    fieldA|cased: ValueA
                sel2:
                    fieldA: ValueB
                condition: 1 of sel*
        """,
    )
    assert result == ['FROM main WHERE fieldA="ValueA" OR lower(fieldA)="valueb"']


def test_spl2_numbers_in_list_not_lowercased(spl2_backend: SplunkSPL2Backend):
    result = _convert(
        spl2_backend,
        """
                sel:
                    EventID:
                        - 4624
                        - 4625
                condition: sel
        """,
    )
    assert result == ["FROM main WHERE EventID IN (4624, 4625)"]


def test_spl2_numbers_and_strings_not_merged_into_in_list(
    spl2_backend: SplunkSPL2Backend,
):
    result = _convert(
        spl2_backend,
        """
                sel:
                    fieldA:
                        - 4624
                        - Logon
                condition: sel
        """,
    )
    assert result == ['FROM main WHERE fieldA=4624 OR lower(fieldA)="logon"']


def test_spl2_regex_case_sensitive_by_default(spl2_backend: SplunkSPL2Backend):
    result = _convert(
        spl2_backend,
        """
                sel:
                    fieldA|re: 'Foo.*Bar'
                condition: sel
        """,
    )
    assert result == ["FROM main WHERE match(fieldA, /Foo.*Bar/)"]


def test_spl2_regex_flags(spl2_backend: SplunkSPL2Backend):
    result = _convert(
        spl2_backend,
        """
                sel:
                    fieldA|re|i: 'foo'
                    fieldB|re|m|s: '^a.b$'
                condition: sel
        """,
    )
    assert result == [
        "FROM main WHERE match(fieldA, /(?i)foo/) AND match(fieldB, /(?ms)^a.b$/)"
    ]


def _spl2_regex_rule(regex: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: '{regex}'
                condition: sel
        """
    )


def test_spl2_regex_backslashes_not_doubled(spl2_backend: SplunkSPL2Backend):
    """Backslashes keep their regex meaning inside the /.../ literal."""
    assert spl2_backend.convert(_spl2_regex_rule(r"\d+\.exe\\\\x")) == [
        r"FROM main WHERE match(fieldA, /\d+\.exe\\\\x/)"
    ]


def test_spl2_regex_unescaped_slash_escaped(spl2_backend: SplunkSPL2Backend):
    assert spl2_backend.convert(_spl2_regex_rule(r"a/b")) == [
        r"FROM main WHERE match(fieldA, /a\/b/)"
    ]


def test_spl2_regex_escaped_slash_kept(spl2_backend: SplunkSPL2Backend):
    assert spl2_backend.convert(_spl2_regex_rule(r"a\/b")) == [
        r"FROM main WHERE match(fieldA, /a\/b/)"
    ]


def test_spl2_regex_slash_after_escaped_backslash(spl2_backend: SplunkSPL2Backend):
    """In a\\\\/b the backslash is escaped, the / is not."""
    assert spl2_backend.convert(_spl2_regex_rule(r"a\\/b")) == [
        r"FROM main WHERE match(fieldA, /a\\\/b/)"
    ]


def test_spl2_keyword_regex_backslashes_not_doubled(spl2_backend: SplunkSPL2Backend):
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    '|re': '\d+/x'
                condition: keywords
        """
            )
        )
        == [r"FROM main WHERE match(_raw, /\d+\/x/)"]
    )


def test_spl2_regex_flags_with_backslashes_and_slash(spl2_backend: SplunkSPL2Backend):
    """Flags stay a (?...) prefix; backslashes aren't doubled and only the unescaped / is escaped."""
    assert (
        _convert(
            spl2_backend,
            r"""
                sel:
                    fieldA|re|i: '\d+/x\/y'
                condition: sel""",
        )
        == [r"FROM main WHERE match(fieldA, /(?i)\d+\/x\/y/)"]
    )


@pytest.mark.parametrize(
    "field,quoted",
    [
        ("field_A1", "field_A1"),
        ("_field", "_field"),
        ("Event.EventData.fieldA", "'Event.EventData.fieldA'"),
        ("5minutes", "'5minutes'"),
        ("c-uri", "'c-uri'"),
        ("fäld", "'fäld'"),
    ],
)
def test_spl2_field_name_quoting(spl2_backend: SplunkSPL2Backend, field, quoted):
    """Field names that aren't plain ASCII identifiers are enclosed in single quotes."""
    assert (
        spl2_backend.convert(
            SigmaCollection.from_yaml(
                f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    {field}: valueA
                condition: sel
        """
            )
        )
        == [f'FROM main WHERE lower({quoted})="valuea"']
    )


def test_spl2_fields_output_quoting(spl2_backend: SplunkSPL2Backend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            fields:
                - fieldA
                - Event.fieldB
                - 1field
                - field-c
                - field*
            detection:
                sel:
                    fieldA: valueA
                condition: sel
        """
    )
    assert spl2_backend.convert(rule) == [
        "FROM main WHERE lower(fieldA)=\"valuea\" | table fieldA, 'Event.fieldB', '1field', "
        "'field-c', 'field*'"
    ]
