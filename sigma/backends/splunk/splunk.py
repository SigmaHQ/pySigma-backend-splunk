import hashlib
import re
import string
from sigma.conversion.state import ConversionState
from sigma.modifiers import SigmaRegularExpression
from sigma.correlations import (
    SigmaCorrelationRule,
    SigmaCorrelationTimespan,
    CorrelationConditionAND,
    CorrelationConditionOR,
)
from sigma.rule import SigmaRule, SigmaDetection
from sigma.conversion.base import TextQueryBackend, DeferredQueryExpression
from sigma.conversion.deferred import DeferredTextQueryExpression
from sigma.conditions import (
    ConditionFieldEqualsValueExpression,
    ConditionOR,
    ConditionAND,
    ConditionNOT,
    ConditionItem,
    ConditionValueExpression,
)
from sigma.types import (
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError, SigmaError
from sigma.pipelines.splunk.splunk import (
    splunk_sysmon_process_creation_cim_mapping,
    splunk_windows_registry_cim_mapping,
    splunk_windows_file_event_cim_mapping,
    splunk_web_proxy_cim_mapping,
    splunk_network_connection_cim_mapping,
    splunk_dns_cim_mapping,
)
import sigma
from typing import (
    Any,
    Callable,
    ClassVar,
    Dict,
    List,
    Optional,
    Pattern,
    Set,
    Tuple,
    Union,
)

# Characters that must never appear in a field name that is interpolated into SPL. Field names
# are emitted either unquoted or wrapped in quotes without escaping, so any of these would allow
# rule content to terminate the enclosing syntax element and inject SPL (e.g. a pipe followed by
# an arbitrary command) or break out of a savedsearches.conf line.
_unsafe_identifier_re: Pattern = re.compile(r"[\"'`\\|\x00-\x1f\x7f]")
# Major and minor breakers of the default Splunk segmentation (segmenters.conf).
_major_breakers: Set[str] = set("[]<>(){}|!;,'\"*&?+") | set(string.whitespace)
_minor_breakers: Set[str] = set("/:=@.-$#%\\_")
# Field names used unquoted in deferred pipeline commands (regex, rex, where).
_deferred_field_re: Pattern = re.compile(r"^[\w.\-]+$")
# Field names that can be emitted unquoted in a `| table` command.
_table_field_re: Pattern = re.compile(r"^[\w.*\-]+$")
# Line breaks that end a savedsearches.conf line.
_line_break_re: Pattern = re.compile(r"\r\n|\r|\n")


def check_identifier(
    name: Optional[str], kind: str = "field name", source: Any = None
) -> Optional[str]:
    """Reject identifiers that could break out of the SPL syntax element they are placed in."""
    if name is not None and _unsafe_identifier_re.search(name):
        raise SigmaFeatureNotSupportedByBackendError(
            f"Splunk backend does not support {kind} {name!r}: it contains a quote, backslash, "
            "backtick, pipe or control character",
            source=source,
        )
    return name


def check_deferred_field(name: Optional[str], source: Any = None) -> Optional[str]:
    """Field names in deferred regex/rex/where commands are emitted unquoted."""
    if name is not None and not _deferred_field_re.match(name):
        raise SigmaFeatureNotSupportedByBackendError(
            f"Splunk backend does not support field name {name!r} in regular expression or "
            "field reference matching: only letters, digits, '_', '.' and '-' are allowed",
            source=source,
        )
    return name


def convert_cidr(
    backend: TextQueryBackend, cond: ConditionFieldEqualsValueExpression
) -> str:
    """
    Fill the backend's CIDR template with an escaped and quoted field name.

    pySigma's TextQueryBackend.convert_condition_field_eq_val_cidr inserts the field name as it
    is, so it would bypass the check in escape_and_quote_field.
    """
    cidr = cond.value
    if not isinstance(cidr, SigmaCIDRExpression):
        raise TypeError(
            f"Expected SigmaCIDRExpression for cond.value, got {type(cidr)}"
        )
    return backend.cidr_expression.format(
        field=backend.escape_and_quote_field(cond.field),
        value=str(cidr.network),
        network=cidr.network.network_address,
        prefixlen=cidr.network.prefixlen,
        netmask=cidr.network.netmask,
    )


def table_fields(
    fields: List[str],
    quote: str,
    source: Any = None,
    bare_field_re: Pattern = _table_field_re,
) -> List[str]:
    """Validate `fields:` of a rule and quote those that can't be emitted bare."""
    result = []
    for field in fields:
        check_identifier(field, "table field", source)
        result.append(field if bare_field_re.match(field) else quote + field + quote)
    return result


class SplunkDeferredRegularExpression(DeferredTextQueryExpression):
    template = 'regex {field}{op}"{value}"'
    operators = {
        True: "!=",
        False: "=",
    }
    default_field = "_raw"


class SplunkDeferredORRegularExpression(DeferredTextQueryExpression):
    field_counts = {}
    default_field = "_raw"
    max_match_group_name_len = 32
    operators = {
        True: "!=",
        False: "=",
    }

    # Name of the capture group and eval field of a regular expression without field, which is
    # matched against _raw. The names must not start with an underscore.
    keyword_name = "keywordRegex"

    def __init__(self, state, field, arg, name=None) -> None:
        # name: the field the capture group and the eval field are named after
        name = name or field
        self.add_field(name)
        field_condition = self.get_field_condition(name)
        field_match = self.get_field_match(name)
        self.template = 'rex field={{field}} "(?<{field_match}>{{value}})"\n| eval {field_condition}=if(isnotnull({field_match}), "true", "false")'.format(
            field_match=field_match, field_condition=field_condition
        )
        return super().__init__(state, field, arg)

    @staticmethod
    def clean_field(field):
        """
        Derive the base of the rex group and eval field names from a field name.

        The name becomes a PCRE named group (?<name>...), which must start with an ASCII
        letter or underscore and contain only ASCII letters, digits and underscores, and an
        eval field name, where a - would be a subtraction. Everything up to the last dot is
        removed, other characters are replaced by _ and a leading digit is prefixed with _.
        """
        name = re.sub(r"[^A-Za-z0-9_]", "_", re.sub(r".*\.", "", field))
        if not name or name[0].isdigit():
            name = "_" + name
        return name

    @classmethod
    def add_field(cls, field):
        # Count by the cleaned name: fields like a.x and b.x both map to the
        # variable prefix "x" and must get different suffixes.
        cleaned_field = cls.clean_field(field)
        cls.field_counts[cleaned_field] = (
            cls.field_counts.get(cleaned_field, 0) + 1
        )  # increment the field count

    @classmethod
    def get_field_suffix(cls, field):
        index_suffix = cls.field_counts.get(cls.clean_field(field), "")
        if index_suffix == 1:
            index_suffix = ""
        return index_suffix

    @classmethod
    def construct_field_variable(cls, field, variable):
        cleaned_field = cls.clean_field(field)
        index_suffix = cls.get_field_suffix(field)
        return f"{cleaned_field}{variable}{index_suffix}"

    @classmethod
    def construct_field_match(cls, field):
        cleaned_field = cls.clean_field(field)
        suffix = f"Match{cls.get_field_suffix(field)}"
        field_match = f"{cleaned_field}{suffix}"

        if len(field_match) <= cls.max_match_group_name_len:
            return field_match

        digest = hashlib.blake2s(cleaned_field.encode()).hexdigest()[:8]
        prefix_len = max(
            cls.max_match_group_name_len - len(suffix) - len(digest),
            0,
        )
        return f"{cleaned_field[:prefix_len]}{digest}{suffix}"

    @classmethod
    def get_field_match(cls, field):
        return cls.construct_field_match(field)

    @classmethod
    def get_field_condition(cls, field):
        return cls.construct_field_variable(field, "Condition")

    @classmethod
    def get_all_condition_fields(cls):
        """Return the set of all condition field names created by deferred OR regex expressions."""
        result = set()
        for field, count in cls.field_counts.items():
            cleaned = cls.clean_field(field)
            for i in range(1, count + 1):
                suffix = "" if i == 1 else str(i)
                result.add(f"{cleaned}Condition{suffix}")
        return result

    @classmethod
    def reset(cls):
        cls.field_counts = {}


class SplunkDeferredFieldRefExpression(DeferredTextQueryExpression):
    template = "where {op}'{field}'='{value}'"
    operators = {
        True: "NOT ",
        False: "",
    }
    default_field = "_raw"


class SplunkBackend(TextQueryBackend):
    """Splunk SPL backend."""

    name: ClassVar[str] = (
        "Splunk SPL & tstats data model queries"  # A descriptive name of the backend
    )
    formats: ClassVar[Dict[str, str]] = (
        {  # Output formats provided by the backend as name -> description mapping. The name should match to finalize_output_<name>.
            "default": "Plain SPL queries",
            "savedsearches": "Plain SPL in a savedsearches.conf file",
            "data_model": "Data model queries with tstats",
        }
    )
    requires_pipeline: ClassVar[bool] = (
        True  # Does the backend requires that a processing pipeline is provided?
    )

    precedence: ClassVar[Tuple[ConditionItem, ConditionItem, ConditionItem]] = (
        ConditionNOT,
        ConditionAND,
        ConditionOR,
    )
    group_expression: ClassVar[str] = "({expr})"

    bool_values = {True: "true", False: "false"}
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = " "
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = "="

    field_quote: ClassVar[str] = '"'
    field_quote_pattern: ClassVar[Pattern] = re.compile(r"^[\w.]+$")

    str_quote: ClassVar[str] = '"'
    escape_char: ClassVar[str] = "\\"
    wildcard_multi: ClassVar[str] = "*"
    wildcard_single: ClassVar[str] = "*"
    add_escaped: ClassVar[str] = "\\"

    re_expression: ClassVar[str] = "{regex}"
    re_escape_char: ClassVar[str] = "\\"
    re_escape: ClassVar[Tuple[str]] = ('"',)

    cidr_expression: ClassVar[str] = '{field}="{value}"'

    compare_op_expression: ClassVar[str] = "{field}{operator}{value}"
    compare_operators: ClassVar[Dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    field_equals_field_expression: ClassVar[str] = "{field2}"
    # The fields are placed in single quotes by SplunkDeferredFieldRefExpression (field names
    # in the where command), so they must not be quoted again.
    field_equals_field_escaping_quoting: ClassVar[Tuple[bool, bool]] = (False, False)
    field_null_expression: ClassVar[str] = "NOT {field}=*"

    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = True
    field_in_list_expression: ClassVar[str] = "{field} {op} ({list})"
    or_in_operator: ClassVar[Optional[str]] = "IN"
    list_separator: ClassVar[str] = ", "
    field_exists_expression: ClassVar[str] = "{field}=*"
    field_not_exists_expression: ClassVar[str] = "NOT {field}=*"

    unbound_value_str_expression: ClassVar[str] = "{value}"
    unbound_value_num_expression: ClassVar[str] = "{value}"
    unbound_value_re_expression: ClassVar[str] = "{value}"

    deferred_start: ClassVar[str] = "\n| "
    deferred_separator: ClassVar[str] = "\n| "
    deferred_only_query: ClassVar[str] = "*"
    # Separates the rex/eval commands of deferred OR-ed regular expressions from the main search.
    _search_marker: ClassVar[str] = "\n| search "

    # Pattern matching a leading field=value term in a query string.
    _field_eq_val_re: ClassVar[Pattern] = re.compile(
        r'([\w.]+)(?:="(?:[^"\\]|\\.)*"|=[^\s")]+)\s*'
    )

    # Correlations
    correlation_methods: ClassVar[Dict[str, str]] = {
        "stats": "Correlation using stats command (more efficient, static time window)",
        "streamstats": (
            "Correlation using streamstats command (sliding time window, "
            "emits every event whose trailing window matches the condition)"
        ),
    }
    default_correlation_method: ClassVar[str] = "stats"
    default_correlation_query: ClassVar[str] = {
        "stats": "{search}\n\n{aggregate}\n\n{condition}",
        "streamstats": "{search}\n\n{aggregate}\n\n{condition}",
    }

    correlation_search_single_rule_expression: ClassVar[str] = "{query}"
    correlation_search_multi_rule_expression: ClassVar[str] = "| multisearch\n{queries}"
    correlation_search_multi_rule_query_expression: ClassVar[str] = (
        '[ search {query} | eval event_type="{ruleid}"{normalization} ]'
    )
    correlation_search_multi_rule_query_expression_joiner: ClassVar[str] = "\n"

    correlation_search_field_normalization_expression: ClassVar[str] = (
        " | rename {field} as {alias}"
    )
    correlation_search_field_normalization_expression_joiner: ClassVar[str] = ""

    # The "stats" method buckets events into fixed, non-overlapping windows. The
    # "streamstats" method implements the sliding window of the Sigma correlation
    # specification: for every event, the aggregate covers the events of the same
    # group within the preceding timespan. streamstats time_window requires the
    # events to be ordered by time, so they are sorted explicitly (multisearch does
    # not guarantee a time-ordered output).
    event_count_aggregation_expression: ClassVar[Dict[str, str]] = {
        "stats": "| bin _time span={timespan}\n| stats count as event_count{fields} by _time{groupby}",
        "streamstats": "| sort 0 _time\n| streamstats time_window={timespan} count as event_count{fields}{groupby}",
    }
    value_count_aggregation_expression: ClassVar[Dict[str, str]] = {
        "stats": "| bin _time span={timespan}\n| stats dc({field}) as value_count{fields} by _time{groupby}",
        "streamstats": "| sort 0 _time\n| streamstats time_window={timespan} dc({field}) as value_count{fields}{groupby}",
    }
    temporal_aggregation_expression: ClassVar[Dict[str, str]] = {
        "stats": "| bin _time span={timespan}\n| stats dc(event_type) as event_type_count{fields} by _time{groupby}",
        "streamstats": "| sort 0 _time\n| streamstats time_window={timespan} dc(event_type) as event_type_count{fields}{groupby}",
    }
    temporal_extended_aggregation_expression: ClassVar[Dict[str, str]] = {
        "stats": "| bin _time span={timespan}\n| stats values(event_type) as event_types{fields} by _time{groupby}",
        "streamstats": "| sort 0 _time\n| streamstats time_window={timespan} values(event_type) as event_types{fields}{groupby}",
    }

    correlation_fields_expression: ClassVar[Dict[str, str]] = {
        "stats": "{fields}",
        "streamstats": "{fields}",
    }
    correlation_fields_field_expression: ClassVar[Dict[str, str]] = {
        "stats": " values({field}) as {field}",
        "streamstats": " values({field}) as {field}",
    }
    correlation_fields_field_expression_joiner: ClassVar[Dict[str, str]] = {
        "stats": "",
        "streamstats": "",
    }

    timespan_mapping: ClassVar[Dict[str, str]] = {
        "M": "mon",
    }
    # Sigma timespan units not supported by the span option of bin, converted into supported
    # units as (multiplier, unit).
    timespan_conversion: ClassVar[Dict[str, Tuple[int, str]]] = {
        "w": (7, "d"),
        "y": (12, "mon"),
    }

    def convert_timespan(
        self,
        timespan: SigmaCorrelationTimespan,
        output_format: Optional[str] = None,
        method: Optional[str] = None,
    ) -> str:
        """bin span supports no weeks and years, so these are converted into days and months."""
        if timespan.unit in self.timespan_conversion:
            multiplier, unit = self.timespan_conversion[timespan.unit]
            return f"{timespan.count * multiplier}{unit}"
        return super().convert_timespan(timespan, output_format, method)

    groupby_expression: ClassVar[Dict[str, str]] = {
        "stats": " {fields}",
        "streamstats": " by {fields}",
    }
    groupby_field_expression: ClassVar[Dict[str, str]] = {
        "stats": "{field}",
        "streamstats": "{field}",
    }
    groupby_field_expression_joiner: ClassVar[Dict[str, str]] = {
        "stats": " ",
        "streamstats": " ",
    }

    event_count_condition_expression: ClassVar[Dict[str, str]] = {
        "stats": "| search event_count {op} {count}",
        "streamstats": "| search event_count {op} {count}",
    }
    value_count_condition_expression: ClassVar[Dict[str, str]] = {
        "stats": "| search value_count {op} {count}",
        "streamstats": "| search value_count {op} {count}",
    }
    temporal_condition_expression: ClassVar[Dict[str, str]] = {
        "stats": "| search event_type_count {op} {count}",
        "streamstats": "| search event_type_count {op} {count}",
    }
    temporal_extended_condition_expression: ClassVar[dict[str, str]] = {
        "stats": "| search {extended_condition}",
        "streamstats": "| search {extended_condition}",
    }

    extended_correlation_condition_rule_reference_expression: ClassVar[dict[str, str]] = {
        "stats": 'event_types="{ruleid}"',
        "streamstats": 'event_types="{ruleid}"',
    }

    # Splunk stats/tstats functions allowed in the `tstats_aggregations` data model setting.
    data_model_aggregation_functions: ClassVar[Set[str]] = {
        "avg",
        "dc",
        "distinct_count",
        "earliest",
        "estdc",
        "first",
        "last",
        "latest",
        "list",
        "max",
        "mean",
        "median",
        "min",
        "mode",
        "range",
        "stdev",
        "stdevp",
        "sum",
        "sumsq",
        "values",
        "var",
        "varp",
    }
    _data_model_identifier_re: ClassVar[Pattern] = re.compile(r"^[\w.]+$")
    _data_model_span_re: ClassVar[Pattern] = re.compile(
        r"^\d+(?:s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|mon|month|months)?$"
    )

    def __init__(
        self,
        processing_pipeline: Optional[
            "sigma.processing.pipeline.ProcessingPipeline"
        ] = None,
        collect_errors: bool = False,
        min_time: str = "-30d",
        max_time: str = "now",
        summariesonly: bool = False,
        query_settings: Callable[[SigmaRule], Dict[str, str]] = lambda x: {},
        output_settings: Dict = {},
        **kwargs,
    ):
        super().__init__(processing_pipeline, collect_errors, **kwargs)
        self.summariesonly = summariesonly
        self.query_settings = query_settings
        self.output_settings = {
            "dispatch.earliest_time": min_time,
            "dispatch.latest_time": max_time,
        }
        self.output_settings.update(output_settings)

    @staticmethod
    def _generate_settings(settings):
        """Format a settings dict into newline separated k=v string. Escape multi-line values."""
        output = ""
        for k, v in settings.items():
            # Normalize CRLF to LF and strip bare CR so they don't become continuation lines
            v = v.replace("\r\n", "\n").replace("\r", "")
            output += f"\n{k} = " + " \\\n".join(
                v.split("\n")
            )  # cannot use \ in f-strings
        return output

    def escape_and_quote_field(self, field_name: str) -> str:
        """Field names are quoted but not escaped: reject names that could break out of the quotes."""
        check_identifier(field_name)
        return super().escape_and_quote_field(field_name)

    def convert_condition_field_eq_val_cidr(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: "sigma.conversion.state.ConversionState",
    ) -> str:
        return convert_cidr(self, cond)

    def compare_precedence(self, outer, inner) -> bool:
        """
        Always group an AND nested inside an OR (and, via the precedence tuple, an OR nested
        inside an AND).

        The Splunk `search` command documents its Boolean evaluation order as parentheses,
        NOT, OR, AND, i.e. OR binds tighter than the implicit AND, which is the opposite of
        the order used by `eval`/`where`. Grouping every mixed AND/OR nesting makes the
        emitted query independent of which of the two orders applies.
        """
        if isinstance(outer, (ConditionOR, CorrelationConditionOR)) and isinstance(
            inner, (ConditionAND, CorrelationConditionAND)
        ):
            return False
        return super().compare_precedence(outer, inner)

    @staticmethod
    def _is_pipeline_filter(
        cond: Union[ConditionFieldEqualsValueExpression, ConditionValueExpression],
    ) -> bool:
        """
        Return True if cond can be applied as its own pipeline command after the main search.

        Consecutive pipeline commands are ANDed, and only a deferred expression that is the
        direct operand of a NOT is negated. The condition qualifies only if it is negated
        directly at most and every other enclosing operator is an AND.
        """
        chain = cond.parent_chain_condition_classes()
        if chain and chain[0] is ConditionNOT:
            chain = chain[1:]
        return all(c is ConditionAND for c in chain)

    def convert_condition_and(
        self,
        cond: ConditionAND,
        state: "sigma.conversion.state.ConversionState",
    ) -> Union[str, DeferredQueryExpression, None]:
        deferred_count = len(state.deferred)
        result = super().convert_condition_and(cond, state)
        if (
            result is None
            and len(state.deferred) > deferred_count
            and not cond.parent_chain_condition_classes()
        ):
            # Every operand of the top-level AND was moved to a pipeline command, so the
            # main search has to match everything.
            return self.deferred_only_query
        return result

    @staticmethod
    def _has_literal_wildcard(value: Any) -> bool:
        """
        Return True if value is a string that contains a literal * character.

        The Splunk search command can't escape the * wildcard, so such a value can't be matched
        exactly by a search expression.
        """
        return isinstance(value, SigmaString) and any(
            isinstance(part, str) and "*" in part for part in value.s
        )

    @staticmethod
    def _has_single_wildcard(value: Any) -> bool:
        """
        Return True if value is a string that contains the single character wildcard ?.

        The search command has no single character wildcard: ? would have to become *, which
        matches any number of characters.
        """
        return isinstance(value, SigmaString) and any(
            part is SpecialChars.WILDCARD_SINGLE for part in value.s
        )

    @staticmethod
    def _has_unindexed_wildcard(value: Any) -> bool:
        """
        Return True if value contains a wildcard that Splunk may not find in the index.

        Splunk splits events into terms at major breakers like spaces or brackets when indexing
        them, and looks up the terms of a search value in the index. A term with a wildcard
        followed by more characters, e.g. foo*bar, doesn't find values whose part matched by
        the wildcard contains a major breaker, like "foo x bar". This doesn't happen if the
        term starts with a wildcard, which isn't looked up in the index, or if it contains a
        minor breaker like . or \\ other than at its start or end. -- and %-escapes like %20
        are treated as major breakers.
        """
        if not isinstance(value, SigmaString):
            return False
        chars: List[Union[str, SpecialChars]] = []
        for part in value.s:
            if isinstance(part, str):
                chars.extend(part)
            elif part is SpecialChars.WILDCARD_MULTI:
                chars.append(part)
            else:
                return False
        terms: List[List[Union[str, SpecialChars]]] = [[]]
        i = 0
        while i < len(chars):
            c = chars[i]
            if c in _major_breakers:
                terms.append([])
                i += 1
            elif chars[i : i + 2] == ["-", "-"]:
                terms.append([])
                i += 2
            elif (
                c == "%"
                and len(chars) > i + 2
                and all(
                    isinstance(h, str) and h in string.hexdigits
                    for h in chars[i + 1 : i + 3]
                )
            ):
                terms.append([])
                i += 3
            else:
                terms[-1].append(c)
                i += 1
        for term in terms:
            if not term or term[0] is SpecialChars.WILDCARD_MULTI:
                continue
            if SpecialChars.WILDCARD_MULTI not in term:
                continue
            first_wildcard = term.index(SpecialChars.WILDCARD_MULTI)
            if all(c is SpecialChars.WILDCARD_MULTI for c in term[first_wildcard:]):
                continue  # a wildcard at the end of a term is found in the index
            inner = term
            while inner and inner[0] in _minor_breakers:
                inner = inner[1:]
            while inner and inner[-1] in _minor_breakers:
                inner = inner[:-1]
            if not any(c in _minor_breakers for c in inner):
                return True
        return False

    @classmethod
    def _needs_regex(cls, value: Any) -> bool:
        """Return True if value can't be matched exactly by a search expression."""
        return (
            cls._has_literal_wildcard(value)
            or cls._has_single_wildcard(value)
            or cls._has_unindexed_wildcard(value)
        )

    def _convert_literal_wildcard_as_re(
        self,
        cond: Union[ConditionFieldEqualsValueExpression, ConditionValueExpression],
        field: str,
        anchored: bool,
        state: ConversionState,
    ) -> Union[str, DeferredQueryExpression]:
        """
        Match a string value that contains a literal *, the single character wildcard ? or a
        wildcard that Splunk may not find in the index with a case-insensitive regular
        expression.
        """
        regex = cond.value.convert(
            escape_char="\\",
            wildcard_multi=".*",
            wildcard_single=".",
            add_escaped=".*+?^$[](){}\\|",
        )
        if anchored:
            regex = f"^{regex}$"
        regex_value = SigmaRegularExpression(regex)
        regex_value.add_flag(SigmaRegularExpressionFlag.IGNORECASE)
        cond_re = ConditionFieldEqualsValueExpression(field, regex_value)
        cond_re.postprocess(None, cond.parent, cond.source)
        return self.convert_condition_field_eq_val_re(cond_re, state)

    @staticmethod
    def _literal_wildcard_prefilter(value: SigmaString) -> Optional[SigmaString]:
        """
        Return a search value that matches a superset of the events matched by value, which is
        matched with a regular expression: the part before the first literal * or wildcard
        followed by a wildcard.

        Splunk splits values at * when indexing them, so a search term with a wildcard in the
        middle of a word doesn't find them. A wildcard at the end of the term does. Return None
        if there is no such part.
        """
        prefix_len = 0
        for part in value.s:
            if part in (SpecialChars.WILDCARD_SINGLE, SpecialChars.WILDCARD_MULTI):
                break
            if not isinstance(part, str):
                return None
            if "*" in part:
                prefix_len += part.index("*")
                break
            prefix_len += len(part)
        if prefix_len == 0:
            return None
        return value[:prefix_len] + SpecialChars.WILDCARD_MULTI

    def convert_condition_field_eq_val_str(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: ConversionState,
    ) -> Union[str, DeferredQueryExpression]:
        if self._needs_regex(cond.value):
            result = self._convert_literal_wildcard_as_re(cond, cond.field, True, state)
            prefilter = self._literal_wildcard_prefilter(cond.value)
            # The regular expression is a pipeline command after the main search if the value is
            # only combined by AND. Then the main search can use the search index to retrieve a
            # superset of the matching events. A negated or OR-ed prefilter would remove events.
            if prefilter is not None and all(
                c is ConditionAND for c in cond.parent_chain_condition_classes()
            ):
                cond_prefilter = ConditionFieldEqualsValueExpression(cond.field, prefilter)
                cond_prefilter.postprocess(None, cond.parent, cond.source)
                return super().convert_condition_field_eq_val_str(cond_prefilter, state)
            return result
        return super().convert_condition_field_eq_val_str(cond, state)

    def convert_condition_val_str(
        self,
        cond: ConditionValueExpression,
        state: ConversionState,
    ) -> Union[str, DeferredQueryExpression]:
        if self._needs_regex(cond.value):
            # keywords match anywhere in the raw event
            return self._convert_literal_wildcard_as_re(cond, "_raw", False, state)
        return super().convert_condition_val_str(cond, state)

    def decide_convert_condition_as_in_expression(
        self,
        cond: Union[ConditionOR, ConditionAND],
        state: ConversionState,
    ) -> bool:
        # values with a literal *, a ? wildcard or a wildcard that may not be found in the index
        # are converted into regular expressions
        if any(self._needs_regex(getattr(arg, "value", None)) for arg in cond.args):
            return False
        return super().decide_convert_condition_as_in_expression(cond, state)

    def convert_condition_field_eq_val_re(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: "sigma.conversion.state.ConversionState",
    ) -> SplunkDeferredRegularExpression:
        """
        Defer regular expression matching to pipelined regex command after main search expression.

        If the regular expression is part of an OR or of a negated group, a pipelined regex
        command cannot express it. It is evaluated by rex and eval commands instead, and the
        main search expression is applied afterwards with a search command.
        """
        check_deferred_field(cond.field, cond.source)

        if not self._is_pipeline_filter(cond):
            # adding the deferred to the state
            SplunkDeferredORRegularExpression(
                state,
                cond.field,
                super().convert_condition_field_eq_val_re(cond, state),
            ).postprocess(None, cond)

            cond_true = ConditionFieldEqualsValueExpression(
                SplunkDeferredORRegularExpression.get_field_condition(cond.field),
                SigmaString("true"),
            )
            # returning fieldX=true
            return super().convert_condition_field_eq_val_str(cond_true, state)
        return SplunkDeferredRegularExpression(
            state, cond.field, super().convert_condition_field_eq_val_re(cond, state)
        ).postprocess(None, cond)

    def convert_condition_val_re(
        self,
        cond: ConditionValueExpression,
        state: "sigma.conversion.state.ConversionState",
    ) -> Union[str, SplunkDeferredRegularExpression]:
        """
        Match a regular expression without field against _raw with a regex or rex command.

        The search command has no regular expression syntax, so the expression can't be part
        of the main search expression. If it is only ANDed (or negated directly), it is
        deferred to a pipelined regex command. Under an OR or in a negated group, rex and eval
        commands evaluate it like a field-bound regular expression instead.
        """
        regex = self.convert_value_re(cond.value, state)
        if "\n" in regex or "\r" in regex:
            # Line breaks separate the pipeline commands of the generated query, which the
            # output formats rely on. Use \n or \r in the regular expression instead.
            raise SigmaFeatureNotSupportedByBackendError(
                "Line breaks in a regular expression without field are not supported by "
                "Splunk backend",
                source=cond.source,
            )
        if not self._is_pipeline_filter(cond):
            SplunkDeferredORRegularExpression(
                state,
                SplunkDeferredORRegularExpression.default_field,
                regex,
                name=SplunkDeferredORRegularExpression.keyword_name,
            ).postprocess(None, cond)
            cond_true = ConditionFieldEqualsValueExpression(
                SplunkDeferredORRegularExpression.get_field_condition(
                    SplunkDeferredORRegularExpression.keyword_name
                ),
                SigmaString("true"),
            )
            return super().convert_condition_field_eq_val_str(cond_true, state)
        return SplunkDeferredRegularExpression(
            state, SplunkDeferredRegularExpression.default_field, regex
        ).postprocess(None, cond)

    def convert_condition_field_eq_field(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: "sigma.conversion.state.ConversionState",
    ) -> SplunkDeferredFieldRefExpression:
        """Defer FieldRef matching to pipelined with `where` command after main search expression."""
        check_deferred_field(cond.field, cond.source)
        check_deferred_field(cond.value.field, cond.source)
        if cond.parent_condition_chain_contains(ConditionOR):
            raise SigmaFeatureNotSupportedByBackendError(
                "ORing FieldRef matching is not yet supported by Splunk backend",
                source=cond.source,
            )
        if not self._is_pipeline_filter(cond):
            raise SigmaFeatureNotSupportedByBackendError(
                "Negating a group with FieldRef matching is not yet supported by Splunk backend",
                source=cond.source,
            )
        return SplunkDeferredFieldRefExpression(
            state, cond.field, super().convert_condition_field_eq_field(cond, state)
        ).postprocess(None, cond)

    def convert_rule(self, rule: SigmaRule, *args, **kwargs) -> List[Any]:
        # A rule that failed to convert never reaches the reset in finish_query, and its
        # field counts would change the variable names in the query of the next rule.
        SplunkDeferredORRegularExpression.reset()
        return super().convert_rule(rule, *args, **kwargs)

    def finish_query(
        self,
        rule: Union[SigmaRule, SigmaCorrelationRule],
        query: Union[str, DeferredQueryExpression],
        state: ConversionState,
    ) -> Union[str, DeferredQueryExpression]:
        if isinstance(query, DeferredQueryExpression):
            query = self.deferred_only_query

        main_query = query
        or_prefix = ""
        if state.has_deferred():
            deferred_regex_or_expressions = []
            remaining_deferred = []

            for deferred_expression in state.deferred:
                if isinstance(deferred_expression, SplunkDeferredORRegularExpression):
                    deferred_regex_or_expressions.append(
                        deferred_expression.finalize_expression()
                    )
                else:
                    remaining_deferred.append(deferred_expression)

            if deferred_regex_or_expressions:
                # Collect all condition field names created by deferred OR
                # regex expressions before resetting, so finalize methods
                # can identify which query parts don't depend on them.
                state.processing_state["deferred_or_condition_fields"] = (
                    SplunkDeferredORRegularExpression.get_all_condition_fields()
                )
                SplunkDeferredORRegularExpression.reset()
                state.deferred[:] = remaining_deferred
                # The rex/eval commands need events from a preceding search expression:
                # a query starting with a pipeline command doesn't match anything.
                or_prefix = (
                    self.deferred_only_query
                    + self.deferred_start
                    + self.deferred_separator.join(deferred_regex_or_expressions)
                )
                query = or_prefix + self._search_marker + query

        result = super().finish_query(rule, query, state)
        if isinstance(result, str) and result.startswith(query):
            # Remember where the parts of the query are, so the output formats don't have to
            # find them again in the text, which also contains values from the rule.
            state.processing_state["splunk_query_parts"] = (
                result,
                or_prefix,
                main_query,
                result[len(query) :],
            )
        return result

    @staticmethod
    def _query_parts(
        query: str, state: ConversionState
    ) -> Optional[Tuple[str, str, str]]:
        """
        Return the parts of a query recorded by finish_query: the rex/eval commands of deferred
        OR-ed regular expressions, the main search expression and the deferred commands
        appended to it. None if the query isn't the one finish_query returned.
        """
        parts = state.processing_state.get("splunk_query_parts")
        if parts is None or parts[0] != query:
            return None
        return parts[1], parts[2], parts[3]

    @staticmethod
    def _has_top_level_or(query: str) -> bool:
        """Return True if query contains an OR token outside of quotes and parentheses."""
        depth = 0
        in_quote = False
        escaped = False
        token = ""
        for c in query + " ":
            if in_quote:
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == '"':
                    in_quote = False
                continue
            if c == '"':
                in_quote = True
                token = ""
            elif c == "(":
                depth += 1
                token = ""
            elif c == ")":
                depth -= 1
                token = ""
            elif c.isspace():
                if token == "OR" and depth == 0:
                    return True
                token = ""
            else:
                token += c
        return False

    def _independent_prefix(
        self, search_query: str, deferred_condition_fields: Set[str]
    ) -> Tuple[List[str], int]:
        """
        Return the leading field=value terms of a search expression that don't refer to a
        condition field created by the rex/eval commands of deferred OR-ed regular
        expressions, and the position in the search expression after them.

        These terms can be evaluated before the rex/eval commands. Moving a term in front of
        them makes it a conjunct of the whole search. That is only equivalent if the search
        expression is a top-level conjunction: if it contains an OR outside of parentheses,
        no terms are returned.
        """
        if self._has_top_level_or(search_query):
            return [], 0
        prefix_parts = []
        pos = 0
        while pos < len(search_query):
            m = self._field_eq_val_re.match(search_query, pos)
            if m and m.group(1) not in deferred_condition_fields:
                prefix_parts.append(m.group().strip())
                pos = m.end()
            else:
                break
        return prefix_parts, pos

    def finalize_query_default(
        self,
        rule: Union[SigmaRule, SigmaCorrelationRule],
        query: str,
        index: int,
        state: ConversionState,
    ) -> str:
        # When OR-ed regex expressions are deferred, extract leading field=value
        # conditions that don't depend on any deferred eval field and place them
        # before the deferred rex/eval pipeline commands. This ensures conditions
        # like index/source are at the beginning of the query for efficient
        # initial data retrieval.
        deferred_condition_fields = state.processing_state.get(
            "deferred_or_condition_fields"
        )
        parts = self._query_parts(query, state)
        if deferred_condition_fields and parts is not None and parts[0]:
            deferred_part, search_query, deferred_suffix = parts

            prefix_parts, pos = self._independent_prefix(
                search_query, deferred_condition_fields
            )
            remaining_query = search_query[pos:] + deferred_suffix
            if prefix_parts:
                prefix = " ".join(prefix_parts)
                # the hoisted terms replace the match-all search expression
                deferred_part = deferred_part.removeprefix(self.deferred_only_query)
                query = prefix + deferred_part + self._search_marker + remaining_query

        if isinstance(rule, SigmaRule) and rule.fields:
            return (
                query
                + " | table "
                + ",".join(table_fields(rule.fields, self.field_quote, rule.source))
            )
        return query

    def finalize_query_savedsearches(
        self,
        rule: Union[SigmaRule, SigmaCorrelationRule],
        query: str,
        index: int,
        state: ConversionState,
    ) -> str:
        # remove brackets and line breaks from title: it becomes the stanza header
        clean_title = " ".join(
            _line_break_re.split(rule.title.translate({ord(c): None for c in "[]"}))
        )
        query_settings = self.query_settings(rule)
        query_settings["description"] = (
            rule.description.strip() if rule.description else ""
        )
        query_settings["search"] = query + (
            "\n| table "
            + ",".join(table_fields(rule.fields, self.field_quote, rule.source))
            if isinstance(rule, SigmaRule) and rule.fields
            else ""
        )

        return f"\n[{clean_title}]" + self._generate_settings(query_settings)

    @staticmethod
    def _unique_stanza_names(queries: List[str]) -> List[str]:
        """
        Make the stanza names of savedsearches.conf queries unique.

        The stanza name is the rule title. Splunk merges stanzas with the same name, so only
        one of several rules with the same title would remain. A counter is appended to the
        second and further occurrences: [Title (2)], [Title (3)], ...
        """
        names = set()
        result = []
        for query in queries:
            if not query.startswith("\n[") or "]" not in query:
                result.append(query)
                continue
            end = query.index("]")
            name = query[2:end]
            unique_name = name
            counter = 2
            while unique_name in names:
                unique_name = f"{name} ({counter})"
                counter += 1
            names.add(unique_name)
            result.append(f"\n[{unique_name}" + query[end:])
        return result

    def finalize_output_savedsearches(self, queries: List[str]) -> str:
        return (
            f"\n[default]"
            + self._generate_settings(self.output_settings)
            + "\n"
            + "\n".join(self._unique_stanza_names(queries))
        )

    def convert_correlation_temporal_ordered_rule(
        self,
        rule: SigmaCorrelationRule,
        output_format: Optional[str] = None,
        method: str = "default",
    ) -> List[str]:
        """Convert a temporal_ordered correlation rule.

        Extends the temporal correlation by tracking the first occurrence time for each
        referenced event type and verifying events happened in the declared sequence order.
        """
        if method not in self.default_correlation_query:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Correlation method '{method}' is not supported by backend for "
                "correlation type 'temporal_ordered'.",
                source=rule.source,
            )

        rule_ids = [rr.rule.name or str(rr.rule.id) for rr in rule.referenced_rules]
        for rid in rule_ids:
            check_identifier(rid, "rule name", rule.source)

        search = self.convert_correlation_search(rule)
        timespan = self.convert_timespan(rule.timespan, method)
        groupby = self.convert_correlation_aggregation_groupby_from_template(
            rule.group_by, method
        )
        fields_expr = self.convert_correlation_aggregation_fields_from_template(
            rule.fields, rule.referenced_rules, rule.group_by, method
        )

        # Generate per-rule first-occurrence stats. Field aliases use only word chars so
        # they are safe as unquoted Splunk field names in | where expressions.
        safe_ids = [re.sub(r"[^\w]", "_", rid) for rid in rule_ids]     # TODO: in Python 3.11 f-strings can't contain a backslash. If this Python version is deprecated, the code can be simplified.
        # The event time is saved before | bin _time rounds it down to the start of the time
        # bucket. Otherwise all events of a bucket would have the same time and their order
        # couldn't be compared.
        first_time_stats = "".join(
            f' min(eval(if(event_type="{rid}",_sigma_event_time,null())))'
            f" as first_{safe_id}"
            for rid, safe_id in zip(rule_ids, safe_ids)
        )

        aggregate = (
            f"| eval _sigma_event_time=_time\n"
            f"| bin _time span={timespan}\n"
            f"| stats dc(event_type) as event_type_count"
            f"{fields_expr}{first_time_stats} by _time{groupby}"
        )

        cond_op = self.correlation_condition_mapping[rule.condition.op]
        condition = f"| search event_type_count {cond_op} {rule.condition.count}"

        if len(rule_ids) > 1:
            ordering = " AND ".join(
                f"first_{safe_ids[i]} < first_{safe_ids[i + 1]}"
                for i in range(len(safe_ids) - 1)
            )
            condition += f"\n| where {ordering}"

        return [
            self.default_correlation_query[method].format(
                search=search,
                aggregate=aggregate,
                condition=condition,
            )
        ]

    def finalize_query_data_model(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> str:
        data_model = None
        data_set = None
        cim_fields = None
        if rule.logsource.category == "network_connection":
            data_model = "Network_Traffic"
            data_set = "All_Traffic"
            cim_fields = " ".join(splunk_network_connection_cim_mapping.values())

        elif rule.logsource.product and rule.logsource.category:
            if rule.logsource.product == "windows":
                if rule.logsource.category == "process_creation":
                    data_model = "Endpoint"
                    data_set = "Processes"
                    cim_fields = " ".join(
                        splunk_sysmon_process_creation_cim_mapping.values()
                    )
                elif rule.logsource.category in [
                    "registry_add",
                    "registry_delete",
                    "registry_event",
                    "registry_set",
                ]:
                    data_model = "Endpoint"
                    data_set = "Registry"
                    cim_fields = " ".join(splunk_windows_registry_cim_mapping.values())
                elif rule.logsource.category == "file_event":
                    data_model = "Endpoint"
                    data_set = "Filesystem"
                    cim_fields = " ".join(
                        splunk_windows_file_event_cim_mapping.values()
                    )
            elif rule.logsource.product == "linux":
                if rule.logsource.category == "process_creation":
                    data_model = "Endpoint"
                    data_set = "Processes"
                    cim_fields = " ".join(
                        splunk_sysmon_process_creation_cim_mapping.values()
                    )

        elif rule.logsource.category == "proxy":
            data_model = "Web"
            data_set = "Proxy"
            cim_fields = " ".join(splunk_web_proxy_cim_mapping.values())

        elif rule.logsource.category == "network":
            if rule.logsource.service == "dns":
                data_model = "Network_Resolution"
                data_set = "DNS"
                cim_fields = " ".join(splunk_dns_cim_mapping.values())

        try:
            data_model_set = state.processing_state["data_model_set"]
        except KeyError:
            raise SigmaFeatureNotSupportedByBackendError(
                "No data model specified by processing pipeline"
            )

        if not data_model_set:
            raise SigmaFeatureNotSupportedByBackendError(
                "No data set specified by processing pipeline"
            )

        if "." in data_model_set:
            parts = data_model_set.split(".")
            if len(parts) != 2 or not all(parts):
                raise SigmaFeatureNotSupportedByBackendError(
                    "Expected format 'data_model.data_set', but got: {}".format(
                        data_model_set
                    )
                )
            data_set = parts[1]

        try:
            fields = " ".join(state.processing_state["fields"])
        except KeyError:
            raise SigmaFeatureNotSupportedByBackendError(
                "No fields specified by processing pipeline"
            )

        # Separate deferred expressions (regex/rex/eval/where) from the WHERE clause.
        # Deferred expressions cannot be placed inside a tstats WHERE clause. The parts are
        # taken from finish_query: values from the rule can contain the same text.
        parts = self._query_parts(query, state)
        if parts is None:
            raise SigmaFeatureNotSupportedByBackendError(
                "Data model query can't be built from a query changed after conversion"
            )
        or_prefix, search_query, deferred_part = parts
        where_query = search_query
        if or_prefix:
            # rex/eval commands of OR-ed regular expressions, then the main search again.
            # The events are provided by tstats instead of the match-all search expression.
            or_prefix = or_prefix.removeprefix(self.deferred_only_query)
            deferred_part = (
                or_prefix + deferred_part + self._search_marker + search_query
            )
            # The condition fields are only created by the eval commands after tstats, so
            # the tstats WHERE clause can only contain the terms that don't refer to them.
            # Without such terms, tstats returns all events of the data set.
            prefix_parts, _ = self._independent_prefix(
                search_query,
                state.processing_state.get("deferred_or_condition_fields", set()),
            )
            where_query = " ".join(prefix_parts)
        where_clause = f" where {where_query}" if where_query else ""

        summariesonly = self._data_model_summariesonly(state)
        aggregation = self._data_model_aggregation(state)
        time_prefix, span_suffix = self._data_model_span(state)

        return f"""| tstats summariesonly={summariesonly} allow_old_summaries=true fillnull_value="null" count min(_time) as firstTime max(_time) as lastTime{aggregation} from datamodel={data_model_set}{where_clause} by {time_prefix}{fields}{span_suffix}{deferred_part}
| `drop_dm_object_name({data_set})`
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(firstTime)
| convert timeformat="%Y-%m-%dT%H:%M:%S" ctime(lastTime)
""".replace(
            "\n", " "
        )

    def _data_model_summariesonly(self, state: ConversionState) -> str:
        """Resolve tstats `summariesonly` from pipeline state, falling back to the backend option."""
        value = state.processing_state.get("summariesonly", self.summariesonly)
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in ("true", "t", "yes", "1"):
                return "true"
            if normalized in ("false", "f", "no", "0"):
                return "false"
            raise SigmaFeatureNotSupportedByBackendError(
                f"Invalid 'summariesonly' value for tstats data model query: {value!r}"
            )
        return self.bool_values[bool(value)]

    def _data_model_aggregation(self, state: ConversionState) -> str:
        """Render extra tstats aggregation functions from pipeline state, appended to the default count."""
        raw = state.processing_state.get("tstats_aggregation")
        if raw is not None:
            raw = str(raw).strip()
            return f" {raw}" if raw else ""
        specs = state.processing_state.get("tstats_aggregations")
        if not specs:
            return ""
        return "".join(
            f" {self._render_data_model_aggregation(spec)}" for spec in specs
        )

    def _render_data_model_aggregation(self, spec: Dict[str, str]) -> str:
        if not isinstance(spec, dict):
            raise SigmaFeatureNotSupportedByBackendError(
                f"Each 'tstats_aggregations' entry must be a mapping, got: {spec!r}"
            )
        func = str(spec.get("func", "")).strip().lower()
        if func not in self.data_model_aggregation_functions:
            raise SigmaFeatureNotSupportedByBackendError(
                f"Unsupported tstats aggregation function: {spec.get('func')!r}"
            )
        field = spec.get("field")
        if not field:
            raise SigmaFeatureNotSupportedByBackendError(
                f"tstats aggregation function '{func}' requires a 'field'"
            )
        field = str(field).strip()
        if not self._data_model_identifier_re.match(field):
            raise SigmaFeatureNotSupportedByBackendError(
                f"Invalid field name in 'tstats_aggregations': {field!r}"
            )
        token = f"{func}({field})"
        alias = spec.get("as") or spec.get("alias")
        if alias:
            alias = str(alias).strip()
            if not self._data_model_identifier_re.match(alias):
                raise SigmaFeatureNotSupportedByBackendError(
                    f"Invalid alias in 'tstats_aggregations': {alias!r}"
                )
            token += f" as {alias}"
        return token

    def _data_model_span(self, state: ConversionState) -> Tuple[str, str]:
        """Return the `_time`/`span=` fragments for tstats time bucketing from pipeline state."""
        span = state.processing_state.get("tstats_span")
        if span is None:
            return "", ""
        span = str(span).strip()
        if not self._data_model_span_re.match(span):
            raise SigmaFeatureNotSupportedByBackendError(
                f"Invalid 'tstats_span' value for tstats data model query: {span!r}"
            )
        return "_time ", f" span={span}"

    def finalize_output_data_model(self, queries: List[str]) -> List[str]:
        return queries
