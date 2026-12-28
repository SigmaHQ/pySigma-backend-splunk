import pytest
from test_backend_splunk import splunk_backend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.splunk import splunk_cim_data_model


def test_event_count_correlation_rule_stats_query(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
        - fieldD
    timespan: 15m
    condition:
        gte: 10
            """
    )
    assert splunk_backend.convert(correlation_rule) == [
        """fieldA="value1" fieldB="value2"

| bin _time span=15m
| stats count as event_count by _time fieldC fieldD

| search event_count >= 10"""
    ]


def test_value_count_correlation_rule_stats_query(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Multiple occurrences of base event
status: test
correlation:
    type: value_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 15m
    condition:
        lt: 10
        field: fieldD
            """
    )
    assert splunk_backend.convert(correlation_rule) == [
        """fieldA="value1" fieldB="value2"

| bin _time span=15m
| stats dc(fieldD) as value_count by _time fieldC

| search value_count < 10"""
    ]


def test_temporal_correlation_rule_stats_query(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule 1
name: base_rule_1
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Base rule 2
name: base_rule_2
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value3
        fieldB: value4
    condition: selection
---
title: Temporal correlation rule
status: test
correlation:
    type: temporal
    rules:
        - base_rule_1
        - base_rule_2
    aliases:
        field:
            base_rule_1: fieldC
            base_rule_2: fieldD
    group-by:
        - fieldC
    timespan: 15m
"""
    )
    assert splunk_backend.convert(correlation_rule) == [
        """| multisearch
[ search fieldA="value1" fieldB="value2" | eval event_type="base_rule_1" | rename fieldC as field ]
[ search fieldA="value3" fieldB="value4" | eval event_type="base_rule_2" | rename fieldD as field ]

| bin _time span=15m
| stats dc(event_type) as event_type_count by _time fieldC

| search event_type_count >= 2"""
    ]


def test_temporal_extended_correlation_rule_stats_query(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule 1
name: base_rule_1
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Base rule 2
name: base_rule_2
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value3
        fieldB: value4
    condition: selection
---
title: Base rule 3
name: base_rule_3
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value5
        fieldB: value6
    condition: selection
---
title: Temporal correlation rule
status: test
correlation:
    type: temporal
    aliases:
        field:
            base_rule_1: fieldC
            base_rule_2: fieldD
    group-by:
        - fieldC
    condition: base_rule_1 and base_rule_2 and not base_rule_3
    timespan: 15m
"""
    )
    assert splunk_backend.convert(correlation_rule) == [
        """| multisearch
[ search fieldA="value1" fieldB="value2" | eval event_type="base_rule_1" | rename fieldC as field ]
[ search fieldA="value3" fieldB="value4" | eval event_type="base_rule_2" | rename fieldD as field ]
[ search fieldA="value5" fieldB="value6" | eval event_type="base_rule_3" ]

| bin _time span=15m
| stats values(event_type) as event_types by _time fieldC

| search event_types="base_rule_1"   event_types="base_rule_2"   NOT event_types="base_rule_3\""""
    ]


def test_temporal_ordered_correlation_rule_stats_query(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule 1
name: base_rule_1
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Base rule 2
name: base_rule_2
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value3
        fieldB: value4
    condition: selection
---
title: Temporal ordered correlation rule
status: test
correlation:
    type: temporal_ordered
    rules:
        - base_rule_1
        - base_rule_2
    aliases:
        field:
            base_rule_1: fieldC
            base_rule_2: fieldD
    group-by:
        - fieldC
    timespan: 15m
            """
    )
    assert splunk_backend.convert(correlation_rule) == [
        """| multisearch
[ search fieldA="value1" fieldB="value2" | eval event_type="base_rule_1" | rename fieldC as field ]
[ search fieldA="value3" fieldB="value4" | eval event_type="base_rule_2" | rename fieldD as field ]

| eval _sigma_event_time=_time
| bin _time span=15m
| stats dc(event_type) as event_type_count min(eval(if(event_type="base_rule_1",_sigma_event_time,null()))) as first_base_rule_1 min(eval(if(event_type="base_rule_2",_sigma_event_time,null()))) as first_base_rule_2 by _time fieldC

| search event_type_count >= 2
| where first_base_rule_1 < first_base_rule_2"""
    ]


def test_event_count_correlation_rule_with_regex_deferred(splunk_backend):
    """Test that deferred regex expressions are included in correlation sub-queries."""
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Base rule 2
name: base_rule2
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB|re: value2
    condition: selection
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
        - base_rule2
    group-by:
        - fieldC
        - fieldD
    timespan: 15m
    condition:
        gte: 10
            """
    )
    assert splunk_backend.convert(correlation_rule) == [
        """| multisearch
[ search fieldA="value1" fieldB="value2" | eval event_type="base_rule" ]
[ search fieldA="value1"
| regex fieldB="value2" | eval event_type="base_rule2" ]

| bin _time span=15m
| stats count as event_count by _time fieldC fieldD

| search event_count >= 10"""
    ]


def test_single_rule_correlation_with_regex_deferred(splunk_backend):
    """Test that deferred regex expressions are included in single-rule correlation queries."""
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB|re: value2
    condition: selection
---
title: Single rule correlation
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 15m
    condition:
        gte: 10
            """
    )
    assert splunk_backend.convert(correlation_rule) == [
        """fieldA="value1"
| regex fieldB="value2"

| bin _time span=15m
| stats count as event_count by _time fieldC

| search event_count >= 10"""
    ]


def test_event_count_correlation_rule_with_regex_or_deferred(splunk_backend):
    """Test that deferred OR regex expressions (rex) are included in correlation sub-queries."""
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
title: Base rule 2
name: base_rule2
status: test
logsource:
    category: test
detection:
    sel1:
        fieldA|re: value1
    sel2:
        fieldB|re: value2
    condition: sel1 or sel2
---
title: Correlation
status: test
correlation:
    type: event_count
    rules:
        - base_rule
        - base_rule2
    group-by:
        - fieldC
    timespan: 15m
    condition:
        gte: 10
            """
    )
    assert splunk_backend.convert(correlation_rule) == [
        """| multisearch
[ search fieldA="value1" fieldB="value2" | eval event_type="base_rule" ]
[ search *\n| rex field=fieldA "(?<fieldAMatch>value1)"
| eval fieldACondition=if(isnotnull(fieldAMatch), "true", "false")
| rex field=fieldB "(?<fieldBMatch>value2)"
| eval fieldBCondition=if(isnotnull(fieldBMatch), "true", "false")
| search fieldACondition="true" OR fieldBCondition="true" | eval event_type="base_rule2" ]

| bin _time span=15m
| stats count as event_count by _time fieldC

| search event_count >= 10"""
    ]


def test_correlation_rule_subrule_fields_in_stats_output(splunk_backend):
    """Test that sub-rule fields are retained as values() aggregations."""
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
    condition: selection
fields:
    - fieldA
    - fieldB
---
title: Correlation
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 15m
    condition:
        gte: 10
            """
    )
    result = splunk_backend.convert(correlation_rule)
    assert "table" not in result[0]
    assert result == [
        """fieldA="value1"

| bin _time span=15m
| stats count as event_count values(fieldA) as fieldA values(fieldB) as fieldB by _time fieldC

| search event_count >= 10"""
    ]


def test_temporal_extended_correlation_and_nested_in_or(splunk_backend):
    """The extended condition is evaluated by the search command, so an AND nested in
    an OR must be grouped there too."""
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule 1
name: base_rule_1
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
    condition: selection
---
title: Base rule 2
name: base_rule_2
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value2
    condition: selection
---
title: Base rule 3
name: base_rule_3
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value3
    condition: selection
---
title: Temporal correlation rule
status: test
correlation:
    type: temporal
    group-by:
        - fieldC
    condition: (base_rule_1 and base_rule_2) or base_rule_3
    timespan: 15m
"""
    )
    query = splunk_backend.convert(correlation_rule)[0]
    assert " ".join(query.split()).endswith(
        '| search (event_types="base_rule_1" event_types="base_rule_2") OR event_types="base_rule_3"'
    )


@pytest.mark.parametrize(
    "timespan,span",
    [
        ("30s", "30s"),
        ("15m", "15m"),
        ("2h", "2h"),
        ("3d", "3d"),
        ("1w", "7d"),
        ("2w", "14d"),
        ("2M", "2mon"),
        ("1y", "12mon"),
    ],
)
def test_correlation_timespan_units(splunk_backend, timespan, span):
    correlation_rule = SigmaCollection.from_yaml(
        f"""
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
    condition: selection
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: {timespan}
    condition:
        gte: 10
            """
    )
    assert splunk_backend.convert(correlation_rule) == [
        f"""fieldA="value1"

| bin _time span={span}
| stats count as event_count by _time fieldC

| search event_count >= 10"""
    ]


streamstats_base_rule = """
title: Base rule 1
name: base_rule_1
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB: value2
    condition: selection
---
"""

streamstats_base_rules = (
    streamstats_base_rule
    + """
title: Base rule 2
name: base_rule_2
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value3
        fieldB: value4
    condition: selection
---
"""
)


def test_correlation_methods_default_is_stats(splunk_backend):
    assert splunk_backend.default_correlation_method == "stats"
    assert set(splunk_backend.correlation_methods) == {"stats", "streamstats"}


def test_event_count_correlation_rule_streamstats_query(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        streamstats_base_rule
        + """
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule_1
    group-by:
        - fieldC
        - fieldD
    timespan: 15m
    condition:
        gte: 10
"""
    )
    assert splunk_backend.convert(
        correlation_rule, correlation_method="streamstats"
    ) == [
        """fieldA="value1" fieldB="value2"

| sort 0 _time
| streamstats time_window=15m count as event_count by fieldC fieldD

| search event_count >= 10"""
    ]


def test_event_count_correlation_rule_streamstats_query_without_group_by(
    splunk_backend,
):
    correlation_rule = SigmaCollection.from_yaml(
        streamstats_base_rule
        + """
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule_1
    timespan: 1h
    condition:
        gte: 10
"""
    )
    assert splunk_backend.convert(
        correlation_rule, correlation_method="streamstats"
    ) == [
        """fieldA="value1" fieldB="value2"

| sort 0 _time
| streamstats time_window=1h count as event_count

| search event_count >= 10"""
    ]


def test_value_count_correlation_rule_streamstats_query(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        streamstats_base_rule
        + """
title: Many distinct values
status: test
correlation:
    type: value_count
    rules:
        - base_rule_1
    group-by:
        - fieldC
    timespan: 15m
    condition:
        gte: 10
        field: fieldD
"""
    )
    assert splunk_backend.convert(
        correlation_rule, correlation_method="streamstats"
    ) == [
        """fieldA="value1" fieldB="value2"

| sort 0 _time
| streamstats time_window=15m dc(fieldD) as value_count by fieldC

| search value_count >= 10"""
    ]


def test_temporal_correlation_rule_streamstats_query(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        streamstats_base_rules
        + """
title: Temporal correlation rule
status: test
correlation:
    type: temporal
    rules:
        - base_rule_1
        - base_rule_2
    aliases:
        field:
            base_rule_1: fieldC
            base_rule_2: fieldD
    group-by:
        - fieldC
    timespan: 15m
"""
    )
    assert splunk_backend.convert(
        correlation_rule, correlation_method="streamstats"
    ) == [
        """| multisearch
[ search fieldA="value1" fieldB="value2" | eval event_type="base_rule_1" | rename fieldC as field ]
[ search fieldA="value3" fieldB="value4" | eval event_type="base_rule_2" | rename fieldD as field ]

| sort 0 _time
| streamstats time_window=15m dc(event_type) as event_type_count by fieldC

| search event_type_count >= 2"""
    ]


def test_temporal_extended_correlation_rule_streamstats_query(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        streamstats_base_rules
        + """
title: Temporal correlation rule
status: test
correlation:
    type: temporal
    group-by:
        - fieldC
    condition: base_rule_1 and base_rule_2
    timespan: 15m
"""
    )
    assert splunk_backend.convert(
        correlation_rule, correlation_method="streamstats"
    ) == [
        """| multisearch
[ search fieldA="value1" fieldB="value2" | eval event_type="base_rule_1" ]
[ search fieldA="value3" fieldB="value4" | eval event_type="base_rule_2" ]

| sort 0 _time
| streamstats time_window=15m values(event_type) as event_types by fieldC

| search event_types="base_rule_1"   event_types="base_rule_2\""""
    ]


def test_correlation_rule_subrule_fields_in_streamstats_output(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
    condition: selection
fields:
    - fieldA
    - fieldB
---
title: Correlation
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 1M
    condition:
        gte: 10
"""
    )
    assert splunk_backend.convert(
        correlation_rule, correlation_method="streamstats"
    ) == [
        """fieldA="value1"

| sort 0 _time
| streamstats time_window=1mon count as event_count values(fieldA) as fieldA values(fieldB) as fieldB by fieldC

| search event_count >= 10"""
    ]


def test_event_count_correlation_rule_with_regex_deferred_streamstats(splunk_backend):
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
        fieldB|re: value2
    condition: selection
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - fieldC
    timespan: 15m
    condition:
        gte: 10
"""
    )
    assert splunk_backend.convert(
        correlation_rule, correlation_method="streamstats"
    ) == [
        """fieldA="value1"
| regex fieldB="value2"

| sort 0 _time
| streamstats time_window=15m count as event_count by fieldC

| search event_count >= 10"""
    ]


CORRELATION_WITH_BASE_RULE = """
title: Multiple failed logons
id: a8418a5a-5fc4-46b5-b23b-6c73beb19d41
description: Detects multiple failed logins within a certain amount of time
name: multiple_failed_login
correlation:
    type: event_count
    rules:
        - failed_login
    group-by:
        - User
    timespan: 10m
    condition:
        gte: 10
---
title: Single failed login
id: 53ba33fd-3a50-4468-a5ef-c583635cfa92
name: failed_login
logsource:
    category: test
detection:
    selection:
        EventID:
            - 529
            - 4625
    condition: selection
"""


def test_correlation_rule_data_model_not_supported():
    correlation_rule = SigmaCollection.from_yaml(
        """
title: Base rule
name: base_rule
status: test
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        CommandLine: value1
    condition: selection
---
title: Multiple occurrences of base event
status: test
correlation:
    type: event_count
    rules:
        - base_rule
    group-by:
        - ComputerName
    timespan: 15m
    condition:
        gte: 10
"""
    )
    splunk_backend = SplunkBackend(processing_pipeline=splunk_cim_data_model())
    with pytest.raises(
        SigmaFeatureNotSupportedByBackendError,
        match="Correlation rules are not supported by the 'data_model' output format",
    ):
        splunk_backend.convert(correlation_rule, "data_model")


def test_correlation_rule_savedsearches_uses_correlation_metadata(splunk_backend):
    # Regression test for issue #41: the stanza must carry the correlation rule's title and
    # description, not the referenced rule's, and the referenced rule is not output on its own.
    output = splunk_backend.convert(
        SigmaCollection.from_yaml(CORRELATION_WITH_BASE_RULE), "savedsearches"
    )
    assert "\n[Multiple failed logons]\n" in output
    assert (
        "description = Detects multiple failed logins within a certain amount of time" in output
    )
    assert "[Single failed login]" not in output
    assert "| stats count as event_count by _time User" in output

