"""
Derive search terms from regular expressions that retrieve a superset of the matching events.

The Splunk search command has no regular expression syntax, so the backend matches regular
expressions with a regex command after the main search. Without a search term for the value,
the main search retrieves all events of the searched indexes. This module derives a wildcard
value from a regular expression, e.g. ``^xxx[a-f]+yyy$`` becomes ``xxx*yyy``, that the main
search can use as prefilter.

Splunk looks up search terms in the index lexicon, which contains the tokens of the indexed
events. Events are split into tokens at major breakers like spaces, brackets or ``*``. A search
term with a wildcard in the middle of a word only finds events whose value matched by the
wildcard contains no major breaker: ``xxx*yyy`` doesn't find ``xxx yyy`` or ``xxx(yyy``. A
search term is split at the major breakers of its literal text, and a term that starts with a
wildcard isn't looked up in the lexicon. Therefore, a part of the regular expression is replaced
by a wildcard only if it can't match a major breaker or if the term it belongs to starts with a
wildcard. Otherwise the prefilter ends with a wildcard at this point.

A prefilter is only derived if one of its terms starts with a literal character. Splunk reads all
events for a prefilter whose terms all start with a wildcard, e.g. ``*xxx*yyy*`` for the
unanchored regular expression ``xxx.yyy``, so it would only make the query longer.

The analysis is conservative: constructs that aren't understood end the prefilter or prevent
it. Zero-width assertions are dropped, which can only widen the set of matching values.
"""

import re
import string
from typing import List, Optional, Set, Tuple, Union

from sigma.types import SigmaRegularExpressionFlag, SigmaString, SpecialChars

# Major breakers of the default Splunk segmentation (segmenters.conf). Escape sequences like
# %20 or the sequence -- are major breakers too, so - and % are treated as possible term
# boundaries.
_major_breakers: Set[str] = set("[]<>(){}|!;,'\"*&?+") | set(string.whitespace)
_term_boundaries: Set[str] = _major_breakers | {"-", "%"}
# Characters that a wildcard in the middle of a term may match: letters, digits and minor
# breakers that don't start a major breaker sequence.
_safe_gap_chars: Set[str] = set(string.ascii_letters + string.digits + "_/:=@.$#\\")
# Characters that may appear literally in a prefilter value.
_printable_chars: Set[str] = set(string.printable) - set(string.whitespace) | {" "}

_inline_flags_re = re.compile(r"^\?[A-Za-z-]+$")
_class_escapes_safe = set("dw")
_class_escapes_unsafe = set("DWsShHvVRNX")
_control_escapes = set("tnrfea")


class _Unsupported(Exception):
    """The regular expression can't be analyzed."""


# Items of the analyzed regular expression: a literal character, a part that matches unknown
# characters (gap) that is safe if it can only match characters of _safe_gap_chars, and the end
# of the analyzable part.
_Literal = Tuple[str, str]
_Gap = Tuple[str, bool]
_Stop = Tuple[str]
_Item = Union[_Literal, _Gap, _Stop]

_STOP: _Stop = ("stop",)


def _gap(safe: bool) -> _Gap:
    return ("gap", safe)


class _RegexParser:
    """Minimal parser of PCRE syntax that recognizes literal characters, gaps and anchors."""

    def __init__(self, regex: str, multiline: bool):
        self.p = regex
        self.i = 0
        self.multiline = multiline
        self.items: List[_Item] = []
        self.anchored_start = False
        self.anchored_end = False

    def peek(self, offset: int = 0) -> Optional[str]:
        i = self.i + offset
        return self.p[i] if i < len(self.p) else None

    def parse(self) -> None:
        if self._has_top_level_alternation():
            raise _Unsupported()
        while self.i < len(self.p):
            item = self._parse_atom()
            if item is None:  # zero-width or anchor
                continue
            if item == _STOP:
                self.items.append(item)
                return
            if self._parse_quantifier():
                if item[0] == "lit":
                    item = _gap(item[1] in _safe_gap_chars)
            self.items.append(item)

    def _has_top_level_alternation(self) -> bool:
        depth = 0
        i = 0
        p = self.p
        while i < len(p):
            c = p[i]
            if c == "\\":
                i += 2
                continue
            if c == "[":
                i = self._class_end(i)
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth < 0:
                    raise _Unsupported()
            elif c == "|" and depth == 0:
                return True
            i += 1
        if depth != 0:
            raise _Unsupported()
        return False

    def _class_end(self, i: int) -> int:
        """Return the index after the character class that starts at index i."""
        p = self.p
        i += 1
        if i < len(p) and p[i] == "^":
            i += 1
        if i < len(p) and p[i] == "]":
            i += 1
        while i < len(p):
            c = p[i]
            if c == "\\":
                i += 2
            elif c == "[" and p.startswith("[:", i):
                end = p.find(":]", i + 2)
                if end < 0:
                    raise _Unsupported()
                i = end + 2
            elif c == "]":
                return i + 1
            else:
                i += 1
        raise _Unsupported()

    def _group_end(self, i: int) -> int:
        """Return the index after the group that starts at index i."""
        p = self.p
        depth = 0
        while i < len(p):
            c = p[i]
            if c == "\\":
                i += 2
                continue
            if c == "[":
                i = self._class_end(i)
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
        raise _Unsupported()

    def _parse_quantifier(self) -> bool:
        """Consume a quantifier at the current position and return True if there was one."""
        c = self.peek()
        if c in ("*", "+", "?"):
            self.i += 1
        elif c == "{":
            end = self.p.find("}", self.i)
            body = self.p[self.i + 1 : end] if end >= 0 else ""
            parts = body.split(",")
            if (
                end < 0
                or len(parts) > 2
                or not all(
                    part.strip().isdigit() or part.strip() == "" for part in parts
                )
                or not any(part.strip() for part in parts)
            ):
                return False  # a literal {
            self.i = end + 1
        else:
            return False
        if self.peek() in ("?", "+"):  # lazy or possessive
            self.i += 1
        return True

    def _parse_atom(self) -> Optional[_Item]:
        c = self.p[self.i]
        if c == "^":
            self.i += 1
            # Only zero-width items can precede the anchor.
            if not self.multiline and not self.items:
                self.anchored_start = True
            return None
        if c == "$":
            self.i += 1
            if not self.multiline and self.i == len(self.p):
                self.anchored_end = True
            return None
        if c == "\\":
            return self._parse_escape()
        if c == ".":
            self.i += 1
            return _gap(False)
        if c == "[":
            return self._parse_class()
        if c == "(":
            return self._parse_group()
        if c in ("*", "+", "?", ")"):
            raise _Unsupported()
        if c == "{" and self._parse_quantifier():
            raise _Unsupported()
        self.i += 1
        return ("lit", c)

    def _parse_escape(self) -> Optional[_Item]:
        n = self.peek(1)
        if n is None:
            raise _Unsupported()
        self.i += 2
        if n == "A":
            if not self.items:
                self.anchored_start = True
            return None
        if n in ("z", "Z"):
            if self.i == len(self.p):
                self.anchored_end = True
            return None
        if n in ("b", "B", "E"):
            return None
        if n in _class_escapes_safe:
            return _gap(True)
        if n in _class_escapes_unsafe or n in _control_escapes:
            return _gap(False)
        if n in ("p", "P"):
            if self.peek() == "{":
                end = self.p.find("}", self.i)
                if end < 0:
                    raise _Unsupported()
                self.i = end + 1
            else:
                self.i += 1
            return _gap(False)
        if n == "x":
            if self.peek() == "{":
                end = self.p.find("}", self.i)
                digits = self.p[self.i + 1 : end] if end >= 0 else ""
                self.i = end + 1
            else:
                digits = self.p[self.i : self.i + 2]
                self.i += len(digits)
            try:
                ch = chr(int(digits, 16))
            except ValueError:
                raise _Unsupported()
            return self._literal(ch)
        if n.isalnum():
            # back references, octal escapes, \G, \K, \Q and others
            return _STOP
        return self._literal(n)

    def _literal(self, ch: str) -> _Item:
        if ch == "*" or ch not in _printable_chars:
            # Splunk can't escape * in search terms
            return _gap(False)
        return ("lit", ch)

    def _parse_class(self) -> _Item:
        start = self.i
        end = self._class_end(start)
        self.i = end
        body = self.p[start + 1 : end - 1]
        if body.startswith("^"):
            return _gap(False)
        return _gap(self._class_is_safe(body))

    @staticmethod
    def _class_is_safe(body: str) -> bool:
        """Return True if the character class can only match characters of _safe_gap_chars."""
        i = 0
        while i < len(body):
            c = body[i]
            if c == "\\":
                n = body[i + 1]
                if n in _class_escapes_safe:
                    i += 2
                    continue
                if n.isalnum():
                    return False
                c = n
                i += 2
            elif c == "[":
                return False  # POSIX classes
            else:
                i += 1
            if body[i : i + 1] == "-" and i + 1 < len(body):
                hi = body[i + 1]
                if hi == "\\":
                    return False
                i += 2
                if not any(
                    lo_set.find(c) >= 0 and lo_set.find(hi) >= lo_set.find(c)
                    for lo_set in (
                        string.ascii_lowercase,
                        string.ascii_uppercase,
                        string.digits,
                    )
                ):
                    return False
            elif c not in _safe_gap_chars:
                return False
        return True

    def _parse_group(self) -> Optional[_Item]:
        start = self.i
        end = self._group_end(start)
        body = self.p[start + 1 : end - 1]
        self.i = end
        if body.startswith(("?=", "?!", "?<=", "?<!", "?#")):
            # zero-width assertions and comments
            self._parse_quantifier()
            return None
        if _inline_flags_re.match(body):
            # Case-insensitivity and . matching line breaks don't change the analysis, other
            # flags like m or x do.
            return None if set(body[1:]) <= set("is-") else _STOP
        return _gap(False)


def regex_prefilter(
    regex: str,
    flags: Optional[Set[SigmaRegularExpressionFlag]] = None,
) -> Optional[SigmaString]:
    """
    Return a wildcard value that matches a superset of the values matched by the regular
    expression, or None if there is no such value that Splunk can look up in the index.

    The value is matched case-insensitively like Splunk search terms.
    """
    multiline = SigmaRegularExpressionFlag.MULTILINE in (flags or set())
    parser = _RegexParser(regex, multiline)
    try:
        parser.parse()
    except (_Unsupported, IndexError):
        return None

    parts: List[Union[str, SpecialChars]] = []

    def add_wildcard():
        if not parts or parts[-1] is not SpecialChars.WILDCARD_MULTI:
            parts.append(SpecialChars.WILDCARD_MULTI)

    # term_start: the next item starts a new search term
    # term_wildcard: the current search term starts with a wildcard
    # indexed: a search term starts with a literal character and is looked up in the index
    term_start = True
    term_wildcard = False
    indexed = False
    if not parser.anchored_start:
        add_wildcard()
        term_start = False
        term_wildcard = True
    stopped = False
    for item in parser.items:
        if item[0] == "lit":
            ch = item[1]
            parts.append(ch)
            if ch in _major_breakers:
                term_start = True
            elif ch in _term_boundaries:
                # - or % may start a major breaker sequence: the next term may start here
                # without a wildcard.
                term_start = False
                term_wildcard = False
            elif term_start:
                term_start = False
                term_wildcard = False
                indexed = True
        elif item[0] == "gap":
            if term_start:
                term_start = False
                term_wildcard = True
            elif not (item[1] or term_wildcard):
                stopped = True
            add_wildcard()
            if stopped:
                break
        else:
            stopped = True
            add_wildcard()
            break
    if not stopped and not parser.anchored_end:
        add_wildcard()

    if not indexed:
        return None
    value = SigmaString()
    value.s = parts
    return value._merge_strs()
