import textwrap
from sigma.exceptions import SigmaError, SigmaFeatureNotSupportedByBackendError
import pytest
from sigma.backends.splunk import SplunkBackend
from sigma.backends.splunk.splunk import SplunkDeferredORRegularExpression
from sigma.collection import SigmaCollection
from sigma.types import SigmaString
from sigma.processing.pipeline import ProcessingPipeline
from sigma.pipelines.splunk import splunk_cim_data_model


@pytest.fixture
def splunk_backend():
    return SplunkBackend()


@pytest.fixture
def splunk_custom_backend():
    return SplunkBackend(
        query_settings=lambda x: {"custom.query.key": x.title},
        output_settings={"custom.key": "customvalue"},
    )


def test_splunk_and_expression(splunk_backend: SplunkBackend):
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

    assert splunk_backend.convert(rule) == ['fieldA="valueA" fieldB="valueB"']


def test_splunk_or_expression(splunk_backend: SplunkBackend):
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
    assert splunk_backend.convert(rule) == ['fieldA="valueA" OR fieldB="valueB"']


def test_splunk_and_or_expression(splunk_backend: SplunkBackend):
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
    assert splunk_backend.convert(rule) == [
        '(fieldA IN ("valueA1", "valueA2")) (fieldB IN ("valueB1", "valueB2"))'
    ]


def test_splunk_or_and_expression(splunk_backend: SplunkBackend):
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
    assert splunk_backend.convert(rule) == [
        '(fieldA="valueA1" fieldB="valueB1") OR (fieldA="valueA2" fieldB="valueB2")'
    ]


def test_splunk_or_nested_in_and_expression(splunk_backend: SplunkBackend):
    """An OR nested inside an AND must be parenthesized, otherwise the ungrouped OR
    changes the meaning of the query. See also the AND-nested-in-OR test below."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection_img:
                    - Image|endswith: '\\net.exe'
                    - OriginalFileName: 'net.exe'
                selection_cli:
                    CommandLine|contains: ' localgroup'
                condition: selection_img and selection_cli
        """
    )
    assert splunk_backend.convert(rule) == [
        '(Image="*\\\\net.exe" OR OriginalFileName="net.exe") CommandLine="* localgroup*"'
    ]


def test_splunk_and_nested_in_or_expression(splunk_backend: SplunkBackend):
    """An AND nested inside an OR must be parenthesized as well. The Splunk search
    command documents its evaluation order as parentheses, NOT, OR, AND, so without
    grouping `A B OR C D` would be read as `A AND (B OR C) AND D`."""
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                product: azure
                service: signinlogs
            detection:
                selection_50074:
                    ResultType: 50074
                    ResultDescription|contains: 'Strong Auth required'
                selection_500121:
                    ResultType: 500121
                    ResultDescription|contains: 'Authentication failed during strong authentication request'
                condition: 1 of selection_*
        """
    )
    assert splunk_backend.convert(rule) == [
        '(ResultType=50074 ResultDescription="*Strong Auth required*") OR '
        '(ResultType=500121 ResultDescription="*Authentication failed during strong authentication request*")'
    ]


def test_splunk_mixed_and_or_nesting_always_grouped(splunk_backend: SplunkBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                a:
                    fieldA: valueA
                b:
                    fieldB: valueB
                c:
                    fieldC: valueC
                d:
                    fieldD: valueD
                condition: (a and (b or c)) or d
        """
    )
    assert splunk_backend.convert(rule) == [
        '(fieldA="valueA" (fieldB="valueB" OR fieldC="valueC")) OR fieldD="valueD"'
    ]


def test_splunk_in_expression(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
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
                        - valueC*
                condition: sel
        """
            )
        )
        == ['fieldA IN ("valueA", "valueB", "valueC*")']
    )


def test_splunk_field_name_with_whitespace(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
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
        == ['"field name"="valueA"']
    )


def test_splunk_regex_query(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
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
        == ['fieldB="foo" fieldC="bar"\n| regex fieldA="foo.*bar"']
    )


def test_splunk_regex_query_implicit_or(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|re:
                            - foo.*bar
                            - boo.*foo
                        fieldB: foo
                        fieldC: bar
                    condition: sel
            """
            )
        )
        == [
            '*\n| rex field=fieldA "(?<fieldAMatch>foo.*bar)"\n| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")\n| rex field=fieldA "(?<fieldAMatch2>boo.*foo)"\n| eval fieldACondition2=if(isnotnull(fieldAMatch2), "true", "false")\n| search (fieldACondition="true" OR fieldACondition2="true") fieldB="foo" fieldC="bar"'
        ]
    )


def test_splunk_regex_query_explicit_or(splunk_backend: SplunkBackend):

    assert (
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel1:
                        fieldA|re: foo.*bar
                    sel2:
                        fieldB|re: boo.*foo
                    condition: sel1 or sel2
            """
            )
        )
        == [
            '*\n| rex field=fieldA "(?<fieldAMatch>foo.*bar)"\n| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")\n| rex field=fieldB "(?<fieldBMatch>boo.*foo)"\n| eval fieldBCondition=if(isnotnull(fieldBMatch), "true", "false")\n| search fieldACondition="true" OR fieldBCondition="true"'
        ]
    )


def test_splunk_regex_query_explicit_or_with_nested_fields():

    pipeline = ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: field_mapping
              type: field_name_mapping
              mapping:
                fieldA: Event.EventData.fieldA
                fieldB: Event.EventData.fieldB
        """
    )
    splunk_backend = SplunkBackend(pipeline)

    collection = SigmaCollection.from_yaml(
        """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel1:
                        fieldA|re: foo.*bar
                    sel2:
                        fieldB|re: boo.*foo
                    condition: sel1 or sel2
            """
    )

    assert splunk_backend.convert(collection) == [
        '*\n| rex field=Event.EventData.fieldA "(?<fieldAMatch>foo.*bar)"\n| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")\n| rex field=Event.EventData.fieldB "(?<fieldBMatch>boo.*foo)"\n| eval fieldBCondition=if(isnotnull(fieldBMatch), "true", "false")\n| search fieldACondition="true" OR fieldBCondition="true"'
    ]


def test_splunk_regex_query_explicit_or_with_add_condition():
    """Test that conditions added by processing pipelines (index, source) are
    placed before deferred rex/eval pipeline commands instead of inside
    the trailing '| search' clause."""

    pipeline = ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: prefix_source_and_index
              type: add_condition
              conditions:
                index: test
                source: test
        """
    )
    splunk_backend = SplunkBackend(pipeline)

    collection = SigmaCollection.from_yaml(
        """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    selection:
                        EventID: 4688
                        CommandLine|re:
                            - "suspicious_command"
                    selection2:
                        Image|re:
                            - "suspicious_command"
                    condition: selection or selection2
            """
    )

    assert splunk_backend.convert(collection) == [
        'index="test" source="test"\n| rex field=CommandLine "(?<CommandLineMatch>suspicious_command)"\n| eval CommandLineCondition=if(isnotnull(CommandLineMatch), "true", "false")\n| rex field=Image "(?<ImageMatch>suspicious_command)"\n| eval ImageCondition=if(isnotnull(ImageMatch), "true", "false")\n| search ((EventID=4688 CommandLineCondition="true") OR ImageCondition="true")'
    ]


def test_splunk_disjunction_with_deferred_regex_no_search_or():
    """Regression test: a top-level disjunction where one branch carries a |re modifier
    must not produce '| search OR ...' (issue #74).  The query must be valid SPL and
    semantically equivalent to the authored condition."""
    splunk_backend = SplunkBackend()
    collection = SigmaCollection.from_yaml(
        """
        title: Test
        status: test
        logsource:
            category: test_category
            product: test_product
        detection:
            selection_a:
                fieldA|endswith: 'hdiutil.exe'
            selection_b:
                fieldA|endswith: 'openssl.exe'
            filter_decrypt:
                fieldB|re: '(?i)(?:-d|--decrypt)'
            condition: selection_a or (selection_b and not filter_decrypt)
        """
    )
    result = splunk_backend.convert(collection)
    assert len(result) == 1
    query = result[0]
    # The trailing | search clause must not start with OR
    assert "\n| search OR" not in query
    # The full disjunction must appear in the final | search stage
    assert 'fieldA="*hdiutil.exe"' in query
    assert 'fieldA="*openssl.exe"' in query
    assert 'NOT fieldBCondition="true"' in query


def test_splunk_or_regex_dotted_fields_same_suffix(splunk_backend: SplunkBackend):
    """Fields a.x and b.x both clean to "x"; they must not share the rex/eval
    variables, otherwise the second eval overwrites the first."""
    SplunkDeferredORRegularExpression.reset()
    result = splunk_backend.convert(
        SigmaCollection.from_yaml(
            """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel_a:
                    a.x|re: 'A'
                filter_b:
                    b.x|re: 'B'
                condition: sel_a or not filter_b
        """
        )
    )
    assert result == [
        '*\n| rex field=a.x "(?<xMatch>A)"'
        '\n| eval xCondition=if(isnotnull(xMatch), "true", "false")'
        '\n| rex field=b.x "(?<xMatch2>B)"'
        '\n| eval xCondition2=if(isnotnull(xMatch2), "true", "false")'
        '\n| search xCondition="true" OR NOT xCondition2="true"'
    ]


def test_splunk_or_regex_dotted_fields_condition_names():
    SplunkDeferredORRegularExpression.reset()
    SplunkDeferredORRegularExpression.add_field("a.x")
    assert SplunkDeferredORRegularExpression.get_field_condition("a.x") == "xCondition"
    SplunkDeferredORRegularExpression.add_field("b.x")
    assert SplunkDeferredORRegularExpression.get_field_condition("b.x") == "xCondition2"
    assert SplunkDeferredORRegularExpression.get_field_match("b.x") == "xMatch2"
    assert SplunkDeferredORRegularExpression.get_all_condition_fields() == {
        "xCondition",
        "xCondition2",
    }
    SplunkDeferredORRegularExpression.reset()


_AND_REGEX_OR_RULE = """
    title: Test
    status: test
    logsource:
        category: test_category
        product: test_product
    detection:
        a:
            fieldA: valueA
        b:
            fieldB|re: 'foo.*bar'
        c:
            fieldC: valueC
        condition: (a and b) or c
"""


def test_splunk_no_hoisting_out_of_disjunction(splunk_backend: SplunkBackend):
    """A term of one OR branch must not be moved in front of the rex/eval pipeline,
    where it would become a conjunct of the whole disjunction."""
    assert splunk_backend.convert(SigmaCollection.from_yaml(_AND_REGEX_OR_RULE)) == [
        '*\n| rex field=fieldB "(?<fieldBMatch>foo.*bar)"'
        '\n| eval fieldBCondition=if(isnotnull(fieldBMatch), "true", "false")'
        '\n| search (fieldA="valueA" fieldBCondition="true") OR fieldC="valueC"'
    ]


def test_splunk_no_hoisting_out_of_ungrouped_disjunction():
    """Hoisting must also be skipped if the disjunction is not parenthesized. The
    subclass disables the AND-in-OR grouping to exercise the hoisting guard alone."""
    from sigma.conversion.base import TextQueryBackend

    class UngroupedSplunkBackend(SplunkBackend):
        compare_precedence = TextQueryBackend.compare_precedence

    query = UngroupedSplunkBackend().convert(
        SigmaCollection.from_yaml(_AND_REGEX_OR_RULE)
    )[0]
    assert query.startswith("*\n| rex field=fieldB ")
    assert query.endswith(
        '\n| search fieldA="valueA" fieldBCondition="true" OR fieldC="valueC"'
    )


@pytest.mark.parametrize(
    "query,expected",
    [
        ('a="1" b="2"', False),
        ('a="1" OR b="2"', True),
        ('a="1" (b="2" OR c="3")', False),
        ('(a="1" b="2") OR c="3"', True),
        ('a="x OR y" b="2"', False),
        ('a="x \\" OR y" b="2"', False),
        ('a IN ("1", "2") NOT b="3"', False),
    ],
)
def test_splunk_has_top_level_or(query, expected):
    assert SplunkBackend._has_top_level_or(query) is expected


def test_splunk_regex_group_name_is_capped_for_long_fields():
    SplunkDeferredORRegularExpression.reset()
    field = "msg_normalized_header_subject"
    SplunkDeferredORRegularExpression.add_field(field)

    field_match = SplunkDeferredORRegularExpression.get_field_match(field)

    assert (
        len(field_match) <= SplunkDeferredORRegularExpression.max_match_group_name_len
    )
    assert field_match.endswith("Match")


def test_splunk_regex_group_name_stays_unique_when_truncated():
    SplunkDeferredORRegularExpression.reset()
    field_1 = "msg_normalized_header_subject_alpha"
    field_2 = "msg_normalized_header_subject_bravo"
    SplunkDeferredORRegularExpression.add_field(field_1)
    SplunkDeferredORRegularExpression.add_field(field_2)

    field_match_1 = SplunkDeferredORRegularExpression.get_field_match(field_1)
    field_match_2 = SplunkDeferredORRegularExpression.get_field_match(field_2)

    assert (
        len(field_match_1) <= SplunkDeferredORRegularExpression.max_match_group_name_len
    )
    assert (
        len(field_match_2) <= SplunkDeferredORRegularExpression.max_match_group_name_len
    )
    assert field_match_1 != field_match_2


def test_splunk_regex_group_name_keeps_suffix_when_truncated():
    SplunkDeferredORRegularExpression.reset()
    field = "msg_normalized_header_subject_alpha"
    SplunkDeferredORRegularExpression.add_field(field)
    SplunkDeferredORRegularExpression.add_field(field)

    field_match = SplunkDeferredORRegularExpression.get_field_match(field)

    assert (
        len(field_match) <= SplunkDeferredORRegularExpression.max_match_group_name_len
    )
    assert field_match.endswith("Match2")


def test_splunk_single_regex_query(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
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
        == ['*\n| regex fieldA="foo.*bar"']
    )


def test_splunk_regex_query_and_only(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA|re: foo.*bar
                sel2:
                    fieldB|re: boo.*foo
                condition: sel1 and not sel2
        """
            )
        )
        == ['*\n| regex fieldA="foo.*bar"\n| regex fieldB!="boo.*foo"']
    )


def test_splunk_regex_query_negated_and(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldC: bar
                filter:
                    fieldA|re: foo.*bar
                    fieldB|re: boo.*foo
                condition: sel and not filter
        """
            )
        )
        == [
            'fieldC="bar"\n| rex field=fieldA "(?<fieldAMatch>foo.*bar)"\n| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")\n| rex field=fieldB "(?<fieldBMatch>boo.*foo)"\n| eval fieldBCondition=if(isnotnull(fieldBMatch), "true", "false")\n| search NOT (fieldACondition="true" fieldBCondition="true")'
        ]
    )


def test_splunk_regex_query_negated_and_with_string(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldC: bar
                filter:
                    fieldA|re: foo.*bar
                    fieldB: foo
                condition: sel and not filter
        """
            )
        )
        == [
            'fieldC="bar"\n| rex field=fieldA "(?<fieldAMatch>foo.*bar)"\n| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")\n| search NOT (fieldACondition="true" fieldB="foo")'
        ]
    )


def test_splunk_cidr_query(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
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
                    fieldB: foo
                    fieldC: bar
                condition: sel
        """
            )
        )
        == ['fieldA="192.168.0.0/16" fieldB="foo" fieldC="bar"']
    )


def test_splunk_cidr_or(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|cidr:
                            - 192.168.0.0/16
                            - 10.0.0.0/8
                        fieldB: foo
                        fieldC: bar
                    condition: sel
            """
            )
        )
        == [
            '(fieldA="192.168.0.0/16" OR fieldA="10.0.0.0/8") fieldB="foo" fieldC="bar"'
        ]
    )


def test_splunk_fieldref_query(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|fieldref: fieldD
                    fieldB: foo
                    fieldC: bar
                condition: sel
        """
            )
        )
        == ["fieldB=\"foo\" fieldC=\"bar\"\n| where 'fieldA'='fieldD'"]
    )


def test_splunk_fieldref_or(splunk_backend: SplunkBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="ORing FieldRef"):
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA|fieldref:
                            - fieldD
                            - fieldE
                        fieldB: foo
                        fieldC: bar
                    condition: sel
            """
            )
        )


def test_splunk_fieldref_negated_and(splunk_backend: SplunkBackend):
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match="Negating a group"
    ):
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldB: foo
                    filter:
                        fieldA|fieldref: fieldD
                        fieldC: bar
                    condition: sel and not filter
            """
            )
        )


def test_splunk_exists(splunk_backend: SplunkBackend):
    assert (
        splunk_backend.convert(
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
        == ["fieldA=* NOT fieldB=*"]
    )


def test_splunk_fields_output(splunk_backend: SplunkBackend):
    rule = SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            fields:
                - fieldA
            detection:
                sel:
                    fieldA: valueA
                condition: sel
        """
    )

    assert splunk_backend.convert(rule) == ['fieldA="valueA" | table fieldA']


def test_splunk_savedsearch_output(splunk_backend: SplunkBackend):
    rules = """
title: Test 1
description: |
  this is a description
  across two lines
status: test
logsource:
    category: test_category
    product: test_product
fields:
    - fieldA
detection:
    sel:
        fieldA|re: foo.*bar
        fieldB: foo
        fieldC: bar
    condition: sel
---
title: Test 2
status: test
logsource:
    category: test_category
    product: test_product
fields:
    - fieldA
    - fieldB
detection:
    sel:
        fieldA: foo
        fieldB: bar
    condition: sel
    """
    assert (
        splunk_backend.convert(SigmaCollection.from_yaml(rules), "savedsearches")
        == """
[default]
dispatch.earliest_time = -30d
dispatch.latest_time = now

[Test 1]
description = this is a descriptionacross two lines
search = fieldB="foo" fieldC="bar" \\
| regex fieldA="foo.*bar" \\
| table fieldA

[Test 2]
description = 
search = fieldA="foo" fieldB="bar" \\
| table fieldA,fieldB"""
    )


def test_splunk_savedsearch_output_custom(splunk_custom_backend: SplunkBackend):
    rules = """
title: Test 1
description: |
  this is a description
  across two lines
status: test
logsource:
    category: test_category
    product: test_product
fields:
    - fieldA
detection:
    sel:
        fieldA|re: foo.*bar
        fieldB: foo
        fieldC: bar
    condition: sel
---
title: Test 2
status: test
logsource:
    category: test_category
    product: test_product
fields:
    - fieldA
    - fieldB
detection:
    sel:
        fieldA: foo
        fieldB: bar
    condition: sel
    """
    assert (
        splunk_custom_backend.convert(SigmaCollection.from_yaml(rules), "savedsearches")
        == """
[default]
dispatch.earliest_time = -30d
dispatch.latest_time = now
custom.key = customvalue

[Test 1]
custom.query.key = Test 1
description = this is a descriptionacross two lines
search = fieldB="foo" fieldC="bar" \\
| regex fieldA="foo.*bar" \\
| table fieldA

[Test 2]
custom.query.key = Test 2
description = 
search = fieldA="foo" fieldB="bar" \\
| table fieldA,fieldB"""
    )


def test_splunk_data_model_process_creation():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Processes where
Processes.process="test" by Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process
Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user
| `drop_dm_object_name(Processes)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_registry_add():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: registry_add
    product: windows
detection:
    sel:
        TargetObject: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Registry where
Registry.registry_key_name="test" by Registry.dest Registry.registry_value_data Registry.action Registry.process_path Registry.process_guid Registry.process_id Registry.registry_key_name
| `drop_dm_object_name(Registry)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_registry_delete():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: registry_delete
    product: windows
detection:
    sel:
        TargetObject: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Registry where
Registry.action="deleted" Registry.registry_key_name="test" by Registry.dest Registry.registry_value_data Registry.action Registry.process_path Registry.process_guid Registry.process_id Registry.registry_key_name
| `drop_dm_object_name(Registry)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_registry_event():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: registry_event
    product: windows
detection:
    sel:
        TargetObject: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """
| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Registry where
Registry.registry_key_name="test" by Registry.dest Registry.registry_value_data Registry.action Registry.process_path Registry.process_guid Registry.process_id Registry.registry_key_name
| `drop_dm_object_name(Registry)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", ""
        )
    ]


def test_splunk_data_model_registry_event():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: registry_event
    product: windows
detection:
    sel:
        TargetObject: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Registry where
Registry.registry_key_name="test" by Registry.dest Registry.registry_value_data Registry.action Registry.process_path Registry.process_guid Registry.process_id Registry.registry_key_name
| `drop_dm_object_name(Registry)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_registry_set():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: registry_set
    product: windows
detection:
    sel:
        TargetObject: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Registry where
Registry.registry_key_name="test" by Registry.dest Registry.registry_value_data Registry.action Registry.process_path Registry.process_guid Registry.process_id Registry.registry_key_name
| `drop_dm_object_name(Registry)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_file_event():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: file_event
    product: windows
detection:
    sel:
        TargetFilename: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Filesystem where
Filesystem.file_path="test" by Filesystem.dest Filesystem.file_create_time Filesystem.process_path Filesystem.process_guid Filesystem.process_id Filesystem.file_path
| `drop_dm_object_name(Filesystem)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_process_creation_linux():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: linux
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Processes where
Processes.process="test" by Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process
Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user
| `drop_dm_object_name(Processes)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_network_connection():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: network_connection
    product: windows
detection:
    sel:
        SourceIp: 10.0.0.5
        SourcePort: 49152
        DestinationIp: 192.0.2.1
        DestinationPort: 443
        DestinationHostname: example.com
        Protocol: tcp
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Network_Traffic.All_Traffic where
All_Traffic.src_ip="10.0.0.5" All_Traffic.src_port=49152 All_Traffic.dest_ip="192.0.2.1" All_Traffic.dest_port=443 All_Traffic.dest="example.com" All_Traffic.transport="tcp"
by All_Traffic.dest All_Traffic.dest_ip All_Traffic.dest_port All_Traffic.app All_Traffic.transport All_Traffic.src All_Traffic.src_ip All_Traffic.src_port All_Traffic.user
| `drop_dm_object_name(All_Traffic)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime) """.replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_network_connection_unsupported_field():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: network_connection
    product: windows
detection:
    sel:
        Image: C:\\test.exe
    condition: sel
    """
    with pytest.raises(SigmaError, match="network_connection"):
        splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model")


def test_splunk_data_model_dns_query():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: network
    service: dns
detection:
    sel:
        destination.ip: 2001:db8::1
        destination.port: 53
        dns.id: 1
        dns.question.name: example.com
        dns.question.type: AAAA
        source.ip: 2001:db8::2
        source.port: 53
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Network_Resolution.DNS where
DNS.dest="2001:db8::1" DNS.dest_port=53 DNS.transaction_id=1 DNS.query="example.com" DNS.query_type="AAAA" DNS.src="2001:db8::2" DNS.src_port=53
by DNS.dest DNS.dest_port DNS.answer DNS.ttl DNS.record_type DNS.transaction_id DNS.query DNS.query_type DNS.reply_code_id DNS.src DNS.src_port
| `drop_dm_object_name(DNS)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime) """.replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_dns_answer():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: network
    service: dns
detection:
    sel:
        destination.ip: 2001:db8::1
        destination.port: 53
        dns.id: 1
        dns.answers.name: cname.example.com
        dns.answers.type: CNAME
        dns.answers.ttl: 600
        source.ip: 2001:db8::2
        source.port: 53
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Network_Resolution.DNS where
DNS.dest="2001:db8::1" DNS.dest_port=53 DNS.transaction_id=1 DNS.answer="cname.example.com" DNS.record_type="CNAME" DNS.ttl=600 DNS.src="2001:db8::2" DNS.src_port=53
by DNS.dest DNS.dest_port DNS.answer DNS.ttl DNS.record_type DNS.transaction_id DNS.query DNS.query_type DNS.reply_code_id DNS.src DNS.src_port
| `drop_dm_object_name(DNS)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime) """.replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_process_creation_with_regex():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        ParentImage|endswith: explorer.exe
        CommandLine|re: foo.*bar
    condition: sel
    """
    result = splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model")
    assert result == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Processes where
Processes.parent_process_path="*explorer.exe" by Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process
Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user
| regex Processes.process="foo.*bar"
| `drop_dm_object_name(Processes)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_process_creation_with_or_regex():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel_img:
        ParentImage|endswith: explorer.exe
    sel_cmd:
        - CommandLine|contains: test_value
        - CommandLine|re: foo.*bar
    condition: all of sel_*
    """
    result = splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model")
    assert result == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Processes where
Processes.parent_process_path="*explorer.exe" by Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process
Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user
| rex field=Processes.process "(?<processMatch>foo.*bar)"
| eval processCondition=if(isnotnull(processMatch), "true", "false")
| search Processes.parent_process_path="*explorer.exe" (Processes.process="*test_value*" OR processCondition="true")
| `drop_dm_object_name(Processes)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_no_data_model_specified():
    splunk_backend = SplunkBackend()
    rule = """
title: Test
status: test
logsource:
    product: windows
    service: security
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match="No data model specified"
    ):
        splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model")


# --- Configurable data model (tstats) query settings -------------------------


def test_splunk_data_model_summariesonly_backend_option():
    splunk_backend = SplunkBackend(
        processing_pipeline=splunk_cim_data_model(), summariesonly=True
    )
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=true allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Processes where
Processes.process="test" by Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process
Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user
| `drop_dm_object_name(Processes)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_summariesonly_pipeline_state_overrides_option():
    # Pipeline processing state takes precedence over the backend option.
    pipeline = splunk_cim_data_model() + ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: set_summariesonly
              type: set_state
              key: summariesonly
              val: false
        """
    )
    splunk_backend = SplunkBackend(processing_pipeline=pipeline, summariesonly=True)
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Processes where
Processes.process="test" by Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process
Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user
| `drop_dm_object_name(Processes)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_summariesonly_invalid_string_raises():
    pipeline = splunk_cim_data_model() + ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: set_summariesonly
              type: set_state
              key: summariesonly
              val: maybe
        """
    )
    splunk_backend = SplunkBackend(processing_pipeline=pipeline)
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match="Invalid 'summariesonly'"
    ):
        splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model")


def test_splunk_data_model_tstats_aggregations():
    pipeline = splunk_cim_data_model() + ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: set_aggregations
              type: set_state
              key: tstats_aggregations
              val:
                - func: values
                  field: Processes.process_name
                  as: process_names
                - func: sum
                  field: Processes.count
        """
    )
    splunk_backend = SplunkBackend(processing_pipeline=pipeline)
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime values(Processes.process_name) as process_names sum(Processes.count) from datamodel=Endpoint.Processes where
Processes.process="test" by Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process
Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user
| `drop_dm_object_name(Processes)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_tstats_aggregation_raw_string():
    pipeline = splunk_cim_data_model() + ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: set_aggregation
              type: set_state
              key: tstats_aggregation
              val: values(Processes.user) as users
        """
    )
    splunk_backend = SplunkBackend(processing_pipeline=pipeline)
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime values(Processes.user) as users from datamodel=Endpoint.Processes where
Processes.process="test" by Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process
Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user
| `drop_dm_object_name(Processes)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_tstats_aggregation_invalid_function_raises():
    pipeline = splunk_cim_data_model() + ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: set_aggregations
              type: set_state
              key: tstats_aggregations
              val:
                - func: eval
                  field: Processes.user
        """
    )
    splunk_backend = SplunkBackend(processing_pipeline=pipeline)
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError,
        match="Unsupported tstats aggregation function",
    ):
        splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model")


def test_splunk_data_model_tstats_aggregation_invalid_field_raises():
    pipeline = splunk_cim_data_model() + ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: set_aggregations
              type: set_state
              key: tstats_aggregations
              val:
                - func: values
                  field: "Processes.user | delete"
        """
    )
    splunk_backend = SplunkBackend(processing_pipeline=pipeline)
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match="Invalid field name"
    ):
        splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model")


def test_splunk_data_model_tstats_span():
    pipeline = splunk_cim_data_model() + ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: set_span
              type: set_state
              key: tstats_span
              val: 1h
        """
    )
    splunk_backend = SplunkBackend(processing_pipeline=pipeline)
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    assert splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model") == [
        """| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Processes where
Processes.process="test" by _time Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process
Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user span=1h
| `drop_dm_object_name(Processes)`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )
    ]


def test_splunk_data_model_tstats_span_invalid_raises():
    pipeline = splunk_cim_data_model() + ProcessingPipeline.from_yaml(
        """
        name: Test
        priority: 100
        transformations:
            - id: set_span
              type: set_state
              key: tstats_span
              val: "1h | delete"
        """
    )
    splunk_backend = SplunkBackend(processing_pipeline=pipeline)
    rule = """
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine: test
    condition: sel
    """
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError, match="Invalid 'tstats_span'"
    ):
        splunk_backend.convert(SigmaCollection.from_yaml(rule), "data_model")


def test_splunk_escaped_wildcard_as_regex(splunk_backend: SplunkBackend):
    """The search command can't escape *, so a literal * is matched with a regular expression."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'foo\*bar'
                    fieldB|contains: 'x\*y'
                    fieldC: valueC
                condition: sel
        """
    )

    assert splunk_backend.convert(rule) == [
        'fieldA="foo*" fieldC="valueC"\n| regex fieldA="(?i)^foo\\\\*bar$"\n| regex fieldB="(?i)^.*x\\\\*y.*$"'
    ]


def test_splunk_escaped_wildcard_not_in_in_expression(splunk_backend: SplunkBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldC: valueC
                    fieldA:
                        - 'foo\*bar'
                        - valueA
                condition: sel
        """
    )

    assert splunk_backend.convert(rule) == [
        'fieldC="valueC"\n| rex field=fieldA "(?<fieldAMatch>(?i)^foo\\\\*bar$)"\n| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")\n| search (fieldACondition="true" OR fieldA="valueA")'
    ]


def test_splunk_escaped_wildcard_keyword(splunk_backend: SplunkBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    - 'foo\*bar'
                condition: keywords
        """
    )

    assert splunk_backend.convert(rule) == ['*\n| regex _raw="(?i)foo\\\\*bar"']


def test_splunk_escaped_wildcard_prefilter(splunk_backend: SplunkBackend):
    """The part before the first literal * is used as search term to use the search index."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|startswith: 'C:\Temp\foo\*'
                condition: sel
        """
    )

    assert splunk_backend.convert(rule) == [
        'fieldA="C:\\\\Temp\\\\foo*"\n| regex fieldA="(?i)^C:\\\\\\\\Temp\\\\\\\\foo\\\\*.*$"'
    ]


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(r"\*foo", id="leading_literal_wildcard"),
        pytest.param(r"?foo", id="leading_single_wildcard"),
    ],
)
def test_splunk_escaped_wildcard_no_prefilter(splunk_backend: SplunkBackend, value):
    rule = SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: '{value}'
                condition: sel
        """
    )

    assert splunk_backend.convert(rule)[0].startswith("*\n| regex fieldA=")


def test_splunk_escaped_wildcard_negated_no_prefilter(splunk_backend: SplunkBackend):
    """A negated prefilter would remove events that don't match the value."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldC: valueC
                filter:
                    fieldA: 'foo\*bar'
                condition: sel and not filter
        """
    )

    assert splunk_backend.convert(rule) == [
        'fieldC="valueC"\n| regex fieldA!="(?i)^foo\\\\*bar$"'
    ]


def keyword_regex_rule(condition: str, regex: str = "foo.*bar") -> SigmaCollection:
    return SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                keywords:
                    '|re': '{regex}'
                condition: {condition}
        """
    )


def test_splunk_keyword_regex_query(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(keyword_regex_rule("keywords")) == [
        '*\n| regex _raw="foo.*bar"'
    ]


def test_splunk_keyword_regex_query_and(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(keyword_regex_rule("sel and keywords")) == [
        'fieldA="valueA"\n| regex _raw="foo.*bar"'
    ]


def test_splunk_keyword_regex_query_not(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(keyword_regex_rule("sel and not keywords")) == [
        'fieldA="valueA"\n| regex _raw!="foo.*bar"'
    ]


def test_splunk_keyword_regex_query_savedsearches(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(
        keyword_regex_rule("sel and keywords"), "savedsearches"
    ).endswith('\nsearch = fieldA="valueA" \\\n| regex _raw="foo.*bar"')


def test_splunk_keyword_regex_pipe_stays_quoted(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(
        keyword_regex_rule("keywords", "x | delete | search y")
    ) == ['*\n| regex _raw="x | delete | search y"']


def test_splunk_keyword_regex_quote_and_backslash_escaped(
    splunk_backend: SplunkBackend,
):
    assert splunk_backend.convert(
        keyword_regex_rule("keywords", 'a" | delete\\\\')
    ) == ['*\n| regex _raw="a\\" | delete\\\\\\\\"']


KEYWORD_REGEX_REX = (
    '*\n| rex field=_raw "(?<keywordRegexMatch>foo.*bar)"'
    '\n| eval keywordRegexCondition=if(isnotnull(keywordRegexMatch), "true", "false")'
)


def test_splunk_keyword_regex_in_or(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(keyword_regex_rule("sel or keywords")) == [
        KEYWORD_REGEX_REX + '\n| search fieldA="valueA" OR keywordRegexCondition="true"'
    ]


def test_splunk_keyword_regex_in_negated_group(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(keyword_regex_rule("not (sel and keywords)")) == [
        KEYWORD_REGEX_REX
        + '\n| search NOT (fieldA="valueA" keywordRegexCondition="true")'
    ]


def test_splunk_keyword_regex_negated_in_or(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(keyword_regex_rule("sel or not keywords")) == [
        KEYWORD_REGEX_REX
        + '\n| search fieldA="valueA" OR NOT keywordRegexCondition="true"'
    ]


def test_splunk_keyword_regex_in_or_savedsearches(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(
        keyword_regex_rule("sel or keywords"), "savedsearches"
    ).endswith(
        'search = * \\\n| rex field=_raw "(?<keywordRegexMatch>foo.*bar)" \\\n'
        '| eval keywordRegexCondition=if(isnotnull(keywordRegexMatch), "true", "false") \\\n'
        '| search fieldA="valueA" OR keywordRegexCondition="true"'
    )


def test_splunk_keyword_regex_in_or_with_keyword_string(
    splunk_backend: SplunkBackend,
):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords_str:
                    - evil
                    - bad
                keywords_re:
                    '|re': 'foo.*bar'
                filter:
                    fieldA: valueA
                condition: 1 of keywords_* and not filter
        """
    )
    assert splunk_backend.convert(rule) == [
        KEYWORD_REGEX_REX
        + '\n| search ("evil" OR "bad" OR keywordRegexCondition="true") NOT fieldA="valueA"'
    ]


def test_splunk_keyword_regex_in_or_hoists_leading_terms(
    splunk_backend: SplunkBackend,
):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                keywords:
                    - evil
                    - '|re': 'foo.*bar'
                condition: sel and keywords
        """
    )
    assert splunk_backend.convert(rule) == [
        'fieldA="valueA"\n| rex field=_raw "(?<keywordRegexMatch>foo.*bar)"'
        '\n| eval keywordRegexCondition=if(isnotnull(keywordRegexMatch), "true", "false")'
        '\n| search ("evil" OR keywordRegexCondition="true")'
    ]


def test_splunk_keyword_regex_in_or_numbered_and_with_field_regex(
    splunk_backend: SplunkBackend,
):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                kw1:
                    '|re': 'foo'
                kw2:
                    '|re': 'bar'
                sel:
                    fieldB|re: 'b+'
                condition: kw1 or kw2 or sel
        """
    )
    assert splunk_backend.convert(rule) == [
        '*\n| rex field=_raw "(?<keywordRegexMatch>foo)"'
        '\n| eval keywordRegexCondition=if(isnotnull(keywordRegexMatch), "true", "false")'
        '\n| rex field=_raw "(?<keywordRegexMatch2>bar)"'
        '\n| eval keywordRegexCondition2=if(isnotnull(keywordRegexMatch2), "true", "false")'
        '\n| rex field=fieldB "(?<fieldBMatch>b+)"'
        '\n| eval fieldBCondition=if(isnotnull(fieldBMatch), "true", "false")'
        '\n| search keywordRegexCondition="true" OR keywordRegexCondition2="true" OR fieldBCondition="true"'
    ]


def test_splunk_keyword_regex_in_or_pipe_stays_quoted(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(
        keyword_regex_rule("sel or keywords", "x | delete | search y")
    ) == [
        '*\n| rex field=_raw "(?<keywordRegexMatch>x | delete | search y)"'
        '\n| eval keywordRegexCondition=if(isnotnull(keywordRegexMatch), "true", "false")'
        '\n| search fieldA="valueA" OR keywordRegexCondition="true"'
    ]


def test_splunk_keyword_regex_in_or_with_raw_field_regex(
    splunk_backend: SplunkBackend,
):
    """A regular expression on a field named _raw keeps its names."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                kw:
                    '|re': 'foo'
                sel:
                    _raw|re: 'bar'
                condition: kw or sel
        """
    )
    assert splunk_backend.convert(rule) == [
        '*\n| rex field=_raw "(?<keywordRegexMatch>foo)"'
        '\n| eval keywordRegexCondition=if(isnotnull(keywordRegexMatch), "true", "false")'
        '\n| rex field=_raw "(?<_rawMatch>bar)"'
        '\n| eval _rawCondition=if(isnotnull(_rawMatch), "true", "false")'
        '\n| search keywordRegexCondition="true" OR _rawCondition="true"'
    ]


@pytest.mark.parametrize("condition", ["sel or keywords", "sel and keywords"])
def test_splunk_keyword_regex_line_break_unsupported_in_or(
    splunk_backend: SplunkBackend, condition
):
    rule = SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                keywords:
                    '|re': "x\\n| delete"
                condition: {condition}
        """
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Line breaks"):
        splunk_backend.convert(rule)


@pytest.mark.parametrize("fmt", ["default", "savedsearches"])
@pytest.mark.parametrize("line_break", ["\\n", "\\r", "\\r\\n"])
def test_splunk_keyword_regex_line_break_unsupported(
    splunk_backend: SplunkBackend, fmt, line_break
):
    # double-quoted YAML: the escape becomes a real line break in the expression
    rule = SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                keywords:
                    '|re': "x{line_break}| search y=1 | table z"
                condition: sel and keywords
        """
    )
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Line breaks"):
        splunk_backend.convert(rule, fmt)


def test_splunk_keyword_regex_escaped_line_break_kept(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(keyword_regex_rule("keywords", "a\\nb")) == [
        '*\n| regex _raw="a\\\\nb"'
    ]


def test_splunk_or_regex_with_search_command_text_not_hoisted(
    splunk_backend: SplunkBackend,
):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    CommandLine|re: "x\n| search a=1|stats count"
                sel2:
                    Image: foo
                condition: sel1 or sel2
        """
    )
    assert splunk_backend.convert(rule) == [
        '*\n| rex field=CommandLine "(?<CommandLineMatch>x\n| search a=1|stats count)"'
        '\n| eval CommandLineCondition=if(isnotnull(CommandLineMatch), "true", "false")'
        '\n| search CommandLineCondition="true" OR Image="foo"'
    ]


def test_splunk_hoisting_ignores_search_command_text_in_regex(
    splunk_backend: SplunkBackend,
):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldC: bar
                filter:
                    fieldA|re: "x\n| search a=1"
                    fieldB|re: b
                condition: sel and not filter
        """
    )
    assert splunk_backend.convert(rule) == [
        'fieldC="bar"'
        '\n| rex field=fieldA "(?<fieldAMatch>x\n| search a=1)"'
        '\n| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")'
        '\n| rex field=fieldB "(?<fieldBMatch>b)"'
        '\n| eval fieldBCondition=if(isnotnull(fieldBMatch), "true", "false")'
        '\n| search NOT (fieldACondition="true" fieldBCondition="true")'
    ]


def test_splunk_hoisting_value_with_escaped_quote(splunk_backend: SplunkBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldC: 'x"'
                    fieldD: 'y\'
                filter:
                    fieldA|re: a
                    fieldB|re: b
                condition: sel and not filter
        """
    )
    assert splunk_backend.convert(rule) == [
        'fieldC="x\\"" fieldD="y\\\\"'
        '\n| rex field=fieldA "(?<fieldAMatch>a)"'
        '\n| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")'
        '\n| rex field=fieldB "(?<fieldBMatch>b)"'
        '\n| eval fieldBCondition=if(isnotnull(fieldBMatch), "true", "false")'
        '\n| search NOT (fieldACondition="true" fieldBCondition="true")'
    ]


DATA_MODEL_PREFIX = '| tstats summariesonly=false allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime from datamodel=Endpoint.Processes where '
DATA_MODEL_BY = " by Processes.process Processes.dest Processes.process_current_directory Processes.process_path Processes.process_integrity_level Processes.original_file_name Processes.parent_process Processes.parent_process_path Processes.parent_process_guid Processes.parent_process_id Processes.process_guid Processes.process_id Processes.user"
DATA_MODEL_SUFFIX = ' | `drop_dm_object_name(Processes)` | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime) | convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime) '


def data_model_rule(detection: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        f"""
title: Test
status: test
logsource:
    category: process_creation
    product: windows
detection:
{detection}
"""
    )


def test_splunk_data_model_value_with_pipeline_text():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = data_model_rule(
        r"""    sel:
        CommandLine: "x\n| search a=1 | table b\n| "
    condition: sel"""
    )
    assert splunk_backend.convert(rule, "data_model") == [
        DATA_MODEL_PREFIX
        + 'Processes.process="x | search a=1 | table b | "'
        + DATA_MODEL_BY
        + DATA_MODEL_SUFFIX
    ]


def test_splunk_data_model_regex_with_search_command_text():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = data_model_rule(
        r"""    sel:
        ParentImage|endswith: explorer.exe
        CommandLine|re: "x\n| search a=1"
    condition: sel"""
    )
    assert splunk_backend.convert(rule, "data_model") == [
        DATA_MODEL_PREFIX
        + 'Processes.parent_process_path="*explorer.exe"'
        + DATA_MODEL_BY
        + ' | regex Processes.process="x | search a=1"'
        + DATA_MODEL_SUFFIX
    ]


def test_splunk_data_model_or_regex_with_search_command_text():
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = data_model_rule(
        r"""    sel_img:
        ParentImage|endswith: explorer.exe
    sel_cmd:
        - CommandLine|contains: "y\n| search b=2\n| "
        - CommandLine|re: "x\n| search a=1"
    condition: all of sel_*"""
    )
    main = 'Processes.parent_process_path="*explorer.exe" (Processes.process="*y | search b=2 | *" OR processCondition="true")'
    assert splunk_backend.convert(rule, "data_model") == [
        DATA_MODEL_PREFIX
        + 'Processes.parent_process_path="*explorer.exe"'
        + DATA_MODEL_BY
        + ' | rex field=Processes.process "(?<processMatch>x | search a=1)"'
        + ' | eval processCondition=if(isnotnull(processMatch), "true", "false")'
        + " | search "
        + main
        + DATA_MODEL_SUFFIX
    ]


DATA_MODEL_PREFIX_NO_WHERE = DATA_MODEL_PREFIX.removesuffix(" where ")


def test_splunk_data_model_or_regex_without_independent_terms():
    # The condition field is created by eval after tstats: it can't be in the WHERE clause.
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = data_model_rule(
        """    sel:
        - CommandLine|contains: test_value
        - CommandLine|re: foo.*bar
    condition: sel"""
    )
    main = 'Processes.process="*test_value*" OR processCondition="true"'
    assert splunk_backend.convert(rule, "data_model") == [
        DATA_MODEL_PREFIX_NO_WHERE
        + DATA_MODEL_BY
        + ' | rex field=Processes.process "(?<processMatch>foo.*bar)"'
        + ' | eval processCondition=if(isnotnull(processMatch), "true", "false")'
        + " | search "
        + main
        + DATA_MODEL_SUFFIX
    ]


def test_splunk_data_model_or_regex_top_level_or():
    # A term of a top-level OR can't be moved into the WHERE clause as a conjunct.
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    rule = data_model_rule(
        """    sel_img:
        ParentImage|endswith: explorer.exe
    sel_cmd:
        CommandLine|re: foo.*bar
    condition: 1 of sel_*"""
    )
    main = 'Processes.parent_process_path="*explorer.exe" OR processCondition="true"'
    assert splunk_backend.convert(rule, "data_model") == [
        DATA_MODEL_PREFIX_NO_WHERE
        + DATA_MODEL_BY
        + ' | rex field=Processes.process "(?<processMatch>foo.*bar)"'
        + ' | eval processCondition=if(isnotnull(processMatch), "true", "false")'
        + " | search "
        + main
        + DATA_MODEL_SUFFIX
    ]


@pytest.mark.parametrize(
    "field,name",
    [
        ("c-uri", "c_uri"),
        ("1field", "_1field"),
        ("Event.1x-y", "_1x_y"),
        ("fäld", "f_ld"),
        ("a.", "_"),
    ],
)
def test_splunk_or_regex_group_names_valid(splunk_backend: SplunkBackend, field, name):
    """The rex group and eval field names are valid PCRE group and eval field names."""
    result = splunk_backend.convert(
        SigmaCollection.from_yaml(
            f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    {field}|re: foo
                sel2:
                    fieldB: bar
                condition: sel1 or sel2
        """
        )
    )
    assert result == [
        f'*\n| rex field={field} "(?<{name}Match>foo)"'
        f'\n| eval {name}Condition=if(isnotnull({name}Match), "true", "false")'
        f'\n| search {name}Condition="true" OR fieldB="bar"'
    ]


def test_splunk_single_wildcard_as_regex(splunk_backend: SplunkBackend):
    """The search command has no single character wildcard: ? is matched with a regex."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'foo?bar'
                    fieldB|contains: 'x?y'
                    fieldC: valueC
                condition: sel
        """
    )

    assert splunk_backend.convert(rule) == [
        'fieldA="foo*" fieldC="valueC"\n| regex fieldA="(?i)^foo.bar$"\n| regex fieldB="(?i)^.*x.y.*$"'
    ]


def test_splunk_single_wildcard_escaped_kept(splunk_backend: SplunkBackend):
    """An escaped ? is a literal question mark and stays in the search expression."""
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: 'foo\?bar'
                condition: sel
        """
    )

    assert splunk_backend.convert(rule) == ['fieldA="foo?bar"']


def test_splunk_single_wildcard_in_or(splunk_backend: SplunkBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldC: valueC
                    fieldA:
                        - 'foo?bar'
                        - valueA
                condition: sel
        """
    )

    assert splunk_backend.convert(rule) == [
        'fieldC="valueC"\n| rex field=fieldA "(?<fieldAMatch>(?i)^foo.bar$)"\n| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")\n| search (fieldACondition="true" OR fieldA="valueA")'
    ]


def test_splunk_single_wildcard_negated(splunk_backend: SplunkBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldC: valueC
                filter:
                    fieldA: 'foo?bar'
                condition: sel and not filter
        """
    )

    assert splunk_backend.convert(rule) == [
        'fieldC="valueC"\n| regex fieldA!="(?i)^foo.bar$"'
    ]


def test_splunk_single_wildcard_keyword(splunk_backend: SplunkBackend):
    rule = SigmaCollection.from_yaml(
        r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    - 'foo?bar'
                condition: keywords
        """
    )

    assert splunk_backend.convert(rule) == ['*\n| regex _raw="(?i)foo.bar"']


def test_splunk_fieldref_special_characters(splunk_backend: SplunkBackend):
    """Field names in the where command are only enclosed in single quotes."""
    assert (
        splunk_backend.convert(
            SigmaCollection.from_yaml(
                """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    c-uri|fieldref: cs-host
                condition: sel
        """
            )
        )
        == ["*\n| where 'c-uri'='cs-host'"]
    )


def test_splunk_savedsearches_duplicate_titles(splunk_backend: SplunkBackend):
    """Splunk merges stanzas with the same name, so each rule gets a unique stanza."""
    rule = """
title: {title}
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel:
        fieldA: {value}
    condition: sel
"""
    rules = "---".join(
        rule.format(title=title, value=value)
        for title, value in [
            ("Test", "a"),
            ("Test", "b"),
            ("Test (2)", "c"),
            ("Other", "d"),
            ("Test", "e"),
        ]
    )
    output = splunk_backend.convert(SigmaCollection.from_yaml(rules), "savedsearches")
    stanzas = [line for line in output.split("\n") if line.startswith("[")]
    assert stanzas == [
        "[default]",
        "[Test]",
        "[Test (2)]",
        "[Test (2) (2)]",
        "[Other]",
        "[Test (3)]",
    ]
    assert '[Test (2)]\ndescription = \nsearch = fieldA="b"' in output


@pytest.mark.parametrize("span", ["1mon", "1month", "2months"])
def test_splunk_data_model_tstats_span_month_units(span):
    assert SplunkBackend._data_model_span_re.match(span)


def test_splunk_data_model_tstats_span_misspelled_month():
    assert not SplunkBackend._data_model_span_re.match("1mont")


def test_splunk_or_regex_numbering_after_failed_rule():
    """A rule that fails to convert must not change the query of the next rule."""
    rule = """
title: Test
status: test
logsource:
    category: test_category
    product: test_product
detection:
    sel_re:
        fieldA|re: foo.*
    sel_other:
        {other}
    condition: sel_re or sel_other
"""
    failing = rule.format(other="fieldB|fieldref: fieldC")
    valid = rule.format(other="fieldB: bar")
    expected = SplunkBackend().convert(SigmaCollection.from_yaml(valid))

    backend = SplunkBackend(collect_errors=True)
    result = backend.convert(SigmaCollection.from_yaml(failing + "---" + valid))

    assert len(backend.errors) == 1
    assert result == expected
    assert "fieldAMatch2" not in result[0]


@pytest.mark.parametrize(
    ("value", "prefilter"),
    [
        pytest.param(r"f*oo\*bar", "f*", id="wildcard_before_literal_wildcard"),
        pytest.param(r"f*o?o", "f*", id="wildcard_before_single_wildcard"),
    ],
)
def test_splunk_escaped_wildcard_prefilter_before_wildcard(
    splunk_backend: SplunkBackend, value, prefilter
):
    """The prefilter ends at the first wildcard, which a trailing wildcard replaces."""
    rule = SigmaCollection.from_yaml(
        f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: '{value}'
                condition: sel
        """
    )

    assert splunk_backend.convert(rule)[0].startswith(
        f'fieldA="{prefilter}"\n| regex fieldA='
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param("foo*bar", True, id="middle"),
        pytest.param("a*b*c", True, id="multiple"),
        pytest.param("foo*bar*", True, id="middle_and_trailing"),
        pytest.param("foo bar*baz", True, id="second_term"),
        pytest.param("-enc*bypass", True, id="leading_minor_breaker"),
        pytest.param("foo*bar.", True, id="trailing_minor_breaker"),
        pytest.param("x--foo*bar", True, id="double_dash"),
        pytest.param("*x--foo*bar", True, id="double_dash_after_leading_wildcard"),
        pytest.param("x%20foo*bar", True, id="percent_escape"),
        pytest.param("foo*", False, id="trailing"),
        pytest.param("*foo*bar*", False, id="leading"),
        pytest.param("foo *bar*baz", False, id="second_term_leading"),
        pytest.param("foo", False, id="no_wildcard"),
        pytest.param("x.foo*bar", False, id="minor_breaker_before"),
        pytest.param("foo*-bar", False, id="minor_breaker_after"),
        pytest.param("ab_*d", False, id="underscore"),
        pytest.param("C:\\Windows\\\\*\\cmd.exe", False, id="path"),
    ],
)
def test_splunk_unindexed_wildcard(value, expected):
    assert SplunkBackend._has_unindexed_wildcard(SigmaString(value)) == expected


def unindexed_wildcard_rule(detection: str) -> SigmaCollection:
    return SigmaCollection.from_yaml(
        """
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
        """
        + textwrap.indent(textwrap.dedent(detection), " " * 16)
    )


def test_splunk_unindexed_wildcard_as_regex(splunk_backend: SplunkBackend):
    """
    A wildcard in the middle of a term doesn't find values with a major breaker in the part
    matched by the wildcard: the value is matched with a regular expression and the part before
    the wildcard is used as prefilter.
    """
    assert splunk_backend.convert(
        unindexed_wildcard_rule(
            """
            sel:
                fieldA: 'foo*bar'
                fieldB|startswith: 'C:\\Windows\\\\*\\cmd.exe'
            condition: sel
            """
        )
    ) == [
        'fieldA="foo*" fieldB="C:\\\\Windows\\\\*\\\\cmd.exe*"\n'
        '| regex fieldA="(?i)^foo.*bar$"'
    ]


def test_splunk_unindexed_wildcard_keyword(splunk_backend: SplunkBackend):
    assert splunk_backend.convert(
        unindexed_wildcard_rule(
            """
            keywords:
                - 'foo*bar'
            condition: keywords
            """
        )
    ) == ['*\n| regex _raw="(?i)foo.*bar"']


def test_splunk_unindexed_wildcard_in_list(splunk_backend: SplunkBackend):
    """Values matched with a regular expression aren't part of an IN list."""
    query = splunk_backend.convert(
        unindexed_wildcard_rule(
            """
            sel:
                fieldA:
                    - 'foo*bar'
                    - 'valueA'
            condition: sel
            """
        )
    )[0]
    assert " IN " not in query
    assert 'rex field=fieldA "(?<fieldAMatch>(?i)^foo.*bar$)"' in query
    assert 'fieldACondition="true"' in query
    assert 'fieldA="valueA"' in query
