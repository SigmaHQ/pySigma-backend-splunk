import re
from sigma.conversion.state import ConversionState
from sigma.conversion.base import TextQueryBackend, DeferredQueryExpression
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionItem,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.types import (
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaRegularExpression,
    SigmaString,
)
import sigma
from typing import ClassVar, Dict, List, Optional, Pattern, Tuple, Union
from sigma.backends.splunk.splunk import check_identifier, convert_cidr, table_fields


class SplunkSPL2Backend(TextQueryBackend):
    """Splunk SPL2 backend."""

    name: ClassVar[str] = "Splunk SPL2 queries"
    formats: ClassVar[Dict[str, str]] = {
        "default": "Plain SPL2 queries",
        "module": "SPL2 module output with $result = FROM ... assignments",
    }
    requires_pipeline: ClassVar[bool] = True

    precedence: ClassVar[Tuple[ConditionItem, ConditionItem, ConditionItem]] = (
        ConditionNOT,
        ConditionAND,
        ConditionOR,
    )
    group_expression: ClassVar[str] = "({expr})"

    bool_values = {True: "true", False: "false"}
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = "="

    field_quote: ClassVar[str] = "'"
    # SPL2 field names that start with anything other than an ASCII letter or _, or that
    # contain anything other than ASCII letters, digits and _ (e.g. ., -, * or non-ASCII
    # letters), must be enclosed in single quotes.
    field_quote_pattern: ClassVar[Pattern] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    str_quote: ClassVar[str] = '"'
    escape_char: ClassVar[str] = "\\"
    wildcard_multi: ClassVar[str] = "%"
    wildcard_single: ClassVar[str] = "_"
    # The backslash is the SPL2 string escape character, so literal backslashes must
    # be escaped too. Otherwise a value ending in a backslash escapes the closing quote
    # (or a following quote-escape) and lets rule content change the query structure.
    add_escaped: ClassVar[str] = "%_\\"

    # SPL2 compares strings case-sensitively (=, IN, LIKE), but Sigma string matching is
    # case-insensitive by default. Both sides are lowercased: the field with lower(), the
    # value at conversion time. The |cased modifier keeps the plain case-sensitive comparison.
    eq_expression: ClassVar[str] = "lower({field})={value}"
    wildcard_match_expression: ClassVar[str] = "lower({field}) LIKE {value}"
    case_sensitive_match_expression: ClassVar[str] = "{field}={value}"
    case_sensitive_wildcard_match_expression: ClassVar[str] = "{field} LIKE {value}"

    # Regular expressions are case-sensitive as in Sigma. Flags (i, m, s) are prepended as (?ims).
    re_expression: ClassVar[str] = "match({field}, /{regex}/)"
    re_escape_char: ClassVar[str] = "\\"
    # The regular expression is placed in a /.../ literal as it is: backslashes keep their
    # meaning in the regular expression and are not doubled. Only a / that isn't already
    # escaped ends the literal and is escaped (see convert_value_re).
    re_escape: ClassVar[Tuple[str]] = ()
    re_escape_escape_char: ClassVar[bool] = False
    re_flag_prefix: ClassVar[bool] = True

    cidr_expression: ClassVar[str] = 'cidrmatch("{value}", {field})'

    compare_op_expression: ClassVar[str] = "{field}{operator}{value}"
    compare_operators: ClassVar[Dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    field_equals_field_expression: ClassVar[str] = "{field1}={field2}"
    field_null_expression: ClassVar[str] = "{field} IS NULL"

    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = False
    # IN is case-sensitive, so |cased lists can use it. Evaluated by pySigma versions that convert
    # lists of |cased values into separate conditions by default and ignored by older ones.
    in_expressions_allow_cased: ClassVar[bool] = True
    field_in_list_expression: ClassVar[str] = "{field} {op} ({list})"
    field_in_list_lower_expression: ClassVar[str] = "lower({field}) {op} ({list})"
    or_in_operator: ClassVar[Optional[str]] = "IN"
    list_separator: ClassVar[str] = ", "
    field_exists_expression: ClassVar[str] = "{field} IS NOT NULL"
    field_not_exists_expression: ClassVar[str] = "{field} IS NULL"

    unbound_value_str_expression: ClassVar[str] = 'lower(_raw) LIKE "%{value}%"'
    unbound_value_num_expression: ClassVar[str] = '_raw LIKE "%{value}%"'
    unbound_value_re_expression: ClassVar[str] = "match(_raw, /{value}/)"

    deferred_start: ClassVar[str] = "\n| "
    deferred_separator: ClassVar[str] = "\n| "
    deferred_only_query: ClassVar[str] = "*"

    # Use FROM dataset WHERE query pattern
    query_expression: ClassVar[str] = "FROM {state[dataset]} WHERE {query}"
    state_defaults: ClassVar[Dict[str, str]] = {"dataset": "main"}

    def __init__(
        self,
        processing_pipeline: Optional[
            "sigma.processing.pipeline.ProcessingPipeline"
        ] = None,
        collect_errors: bool = False,
        dataset: str = "main",
        **kwargs,
    ):
        super().__init__(processing_pipeline, collect_errors, **kwargs)
        self.dataset = dataset
        # Override state_defaults with the user-provided dataset
        self.state_defaults = {"dataset": dataset}

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Convert unbound string value expressions to _raw LIKE searches."""
        cond_value = cond.value
        if not isinstance(cond_value, SigmaString):
            raise TypeError(
                f"Expected SigmaString for cond.value, got {type(cond_value)}"
            )
        cased = isinstance(cond_value, SigmaCasedString)
        if not cased:
            cond_value = cond_value.lower()
        # Convert to plain string without quotes, escaping LIKE special chars
        converted = cond_value.convert(
            self.escape_char,
            self.wildcard_multi,
            self.wildcard_single,
            self.str_quote + self.add_escaped,
            self.filter_chars,
        )
        if cased:
            return f'_raw LIKE "%{converted}%"'
        return f'lower(_raw) LIKE "%{converted}%"'

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Case-insensitive string match: lower(field) compared with the lowercased value."""
        value = cond.value
        if not isinstance(value, SigmaString):
            raise TypeError(f"Expected SigmaString for cond.value, got {type(value)}")
        expr = (
            self.wildcard_match_expression
            if value.contains_special()
            else self.eq_expression
        )
        return expr.format(
            field=self.escape_and_quote_field(cond.field),
            value=self.convert_value_str(value.lower(), state),
        )

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Case-sensitive string match (|cased): plain = or LIKE without lower()."""
        value = cond.value
        if not isinstance(value, SigmaString):
            raise TypeError(f"Expected SigmaString for cond.value, got {type(value)}")
        expr = (
            self.case_sensitive_wildcard_match_expression
            if value.contains_special()
            else self.case_sensitive_match_expression
        )
        return expr.format(
            field=self.escape_and_quote_field(cond.field),
            value=self.convert_value_str(value, state),
        )

    def decide_convert_condition_as_in_expression(
        self, cond: Union[ConditionOR, ConditionAND], state: ConversionState
    ) -> bool:
        """IN lists are only built from values that share one matching mode: all
        case-insensitive strings, all |cased strings or all numbers."""
        if not super().decide_convert_condition_as_in_expression(cond, state):
            return False
        kinds = {self._in_value_kind(arg.value) for arg in cond.args}
        return len(kinds) == 1

    @staticmethod
    def _in_value_kind(value) -> str:
        if isinstance(value, SigmaCasedString):
            return "cased"
        if isinstance(value, SigmaString):
            return "str"
        return "num"

    def convert_condition_as_in_expression(
        self, cond: Union[ConditionOR, ConditionAND], state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        first = cond.args[0].value
        if self._in_value_kind(first) != "str":
            return super().convert_condition_as_in_expression(cond, state)
        return self.field_in_list_lower_expression.format(
            field=self.escape_and_quote_field(cond.args[0].field),
            op=(
                self.or_in_operator
                if isinstance(cond, ConditionOR)
                else self.and_in_operator
            ),
            list=self.list_separator.join(
                self.convert_value_str(arg.value.lower(), state) for arg in cond.args
            ),
        )

    def convert_value_re(
        self, r: SigmaRegularExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """
        Escape every / that isn't escaped yet, so it doesn't end the /.../ literal.

        A / that is already escaped (an odd number of backslashes in front of it) stays as it
        is. Escaping it again would turn the escaping backslash into a literal one and end the
        literal at the /.
        """
        regex = super().convert_value_re(r, state)
        result = []
        escaped = False
        for c in regex:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == "/":
                result.append("\\")
            result.append(c)
        if escaped:
            # A trailing backslash would escape the closing / of the literal.
            raise SigmaFeatureNotSupportedByBackendError(
                "Regular expressions ending with a single backslash are not supported by "
                "Splunk SPL2 backend"
            )
        return "".join(result)

    def escape_and_quote_field(self, field_name: str) -> str:
        """Field names are quoted but not escaped: reject names that could break out of the quotes."""
        check_identifier(field_name)
        return super().escape_and_quote_field(field_name)

    def convert_condition_field_eq_val_cidr(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        return convert_cidr(self, cond)

    def _table_fields(self, rule: SigmaRule) -> str:
        if not rule.fields:
            return ""
        return " | table " + ", ".join(
            table_fields(
                rule.fields, self.field_quote, rule.source, self.field_quote_pattern
            )
        )

    def finalize_query_default(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> str:
        table_fields = self._table_fields(rule)
        return query + table_fields

    def finalize_query_module(
        self, rule: SigmaRule, query: str, index: int, state: ConversionState
    ) -> str:
        table_fields = self._table_fields(rule)
        return "$result = " + query + table_fields

    def finalize_output_module(self, queries: List[str]) -> List[str]:
        return queries
