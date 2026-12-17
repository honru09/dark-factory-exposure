"""Exact 4-ecosystem version parser, total order, canonical equivalence, and ranges."""

from __future__ import annotations

import functools
import re
from typing import Any

from .errors import validation_failed

VALID_ECOSYSTEMS: tuple[str, ...] = ("plain", "wren", "heron", "crane")
VALID_ECOSYSTEM_SET: frozenset[str] = frozenset(VALID_ECOSYSTEMS)

MAX_VERSION_LEN = 64

_NUM_PAT = r"(?:0|[1-9][0-9]{0,8})"
NUMBER_RE = re.compile(rf"\A{_NUM_PAT}\Z", re.ASCII)
PLAIN_RE = re.compile(rf"\A({_NUM_PAT})\.({_NUM_PAT})\.({_NUM_PAT})\Z", re.ASCII)
WREN_IDENT_LIST_RE = re.compile(r"\A[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*\Z", re.ASCII)
DIGITS_ONLY_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
HERON_RE = re.compile(
    rf"\A(?:({_NUM_PAT})!)?({_NUM_PAT}(?:\.{_NUM_PAT}){{0,4}})(?:(a|b|rc|\.post|\.dev)({_NUM_PAT}))?\Z",
    re.ASCII,
)
CRANE_PART_RE = re.compile(r"\A[0-9A-Za-z.+~]+\Z", re.ASCII)
CRANE_DIGIT_RUN_RE = re.compile(r"[0-9]+", re.ASCII)
CRANE_SPLIT_RE = re.compile(r"([^0-9]*)([0-9]*)", re.ASCII)

HERON_SUFFIX_RANK: dict[str | None, int] = {
    ".dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    ".post": 5,
}


def _crane_char_rank(ch: str) -> int:
    """Crane non-digit character rank: ~ < end-of-run (0) < A-Z < a-z < . < +."""
    if ch == "~":
        return -1
    if ch == ".":
        return 200
    if ch == "+":
        return 201
    # ASCII letters A-Z (65..90) and a-z (97..122)
    return ord(ch)


def _compare_crane_nondigit(a: str, b: str) -> int:
    """Compare two crane non-digit runs character-by-character with ~ < end < letters < . < +."""
    la = len(a)
    lb = len(b)
    limit = la if la > lb else lb
    for i in range(limit):
        ra = _crane_char_rank(a[i]) if i < la else 0
        rb = _crane_char_rank(b[i]) if i < lb else 0
        if ra != rb:
            return -1 if ra < rb else 1
    return 0


def _compare_crane_parts(
    a: tuple[tuple[str, int], ...], b: tuple[tuple[str, int], ...]
) -> int:
    """Compare two normalized crane upstream/revision parts."""
    la = len(a)
    lb = len(b)
    limit = la if la > lb else lb
    for i in range(limit):
        nd_a, d_a = a[i] if i < la else ("", 0)
        nd_b, d_b = b[i] if i < lb else ("", 0)
        c = _compare_crane_nondigit(nd_a, nd_b)
        if c != 0:
            return c
        if d_a != d_b:
            return -1 if d_a < d_b else 1
    return 0


def _parse_crane_part(part: str, field: str, require_leading_digit: bool) -> tuple[tuple[str, int], ...]:
    if not part or not CRANE_PART_RE.match(part):
        raise validation_failed(f"Field '{field}' contains invalid crane version characters")
    if require_leading_digit and not ("0" <= part[0] <= "9"):
        raise validation_failed(f"Field '{field}' crane upstream must start with a digit")
    for m in CRANE_DIGIT_RUN_RE.finditer(part):
        if len(m.group(0)) > 9:
            raise validation_failed(
                f"Field '{field}' crane digit run exceeds 9 digits"
            )
    pairs: list[tuple[str, int]] = []
    pos = 0
    n = len(part)
    while pos < n:
        m = CRANE_SPLIT_RE.match(part, pos)
        assert m is not None
        nd = m.group(1)
        dg = m.group(2)
        pos = m.end()
        pairs.append((nd, int(dg) if dg else 0))
    while pairs and pairs[-1] == ("", 0):
        pairs.pop()
    return tuple(pairs)


@functools.total_ordering
class ParsedVersion:
    """Parsed version within a specific ecosystem supporting exact total ordering."""

    __slots__ = ("ecosystem", "text", "canon_key", "_payload")

    def __init__(
        self,
        ecosystem: str,
        text: str,
        canon_key: str,
        payload: Any,
    ) -> None:
        self.ecosystem = ecosystem
        self.text = text
        self.canon_key = canon_key
        self._payload = payload

    def compare(self, other: ParsedVersion) -> int:
        if self.ecosystem != other.ecosystem:
            raise ValueError(
                f"Cannot compare versions across ecosystems ({self.ecosystem} vs {other.ecosystem})"
            )
        if self.ecosystem == "crane":
            e1, up1, rev1 = self._payload
            e2, up2, rev2 = other._payload
            if e1 != e2:
                return -1 if e1 < e2 else 1
            c = _compare_crane_parts(up1, up2)
            if c != 0:
                return c
            return _compare_crane_parts(rev1, rev2)
        # plain, wren, heron payloads are exact total-order Python tuples
        p1 = self._payload
        p2 = other._payload
        if p1 < p2:
            return -1
        if p1 > p2:
            return 1
        return 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ParsedVersion):
            return NotImplemented
        return self.ecosystem == other.ecosystem and self.compare(other) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, ParsedVersion):
            return NotImplemented
        return self.compare(other) < 0

    def __repr__(self) -> str:
        return f"ParsedVersion({self.ecosystem!r}, {self.text!r})"


ParsedRange = tuple[ParsedVersion | None, ParsedVersion | None]


def validate_ecosystem(value: Any, field: str = "ecosystem") -> str:
    if type(value) is not str or value not in VALID_ECOSYSTEM_SET:
        raise validation_failed(
            f"Field '{field}' must be one of plain, wren, heron, crane"
        )
    return value


def parse_version(ecosystem: str, value: Any, field: str = "version") -> ParsedVersion:
    """Validate and parse a version string according to the given ecosystem."""
    validate_ecosystem(ecosystem, "ecosystem")
    if type(value) is not str or len(value) == 0:
        raise validation_failed(f"Field '{field}' must be a non-empty version string")
    if len(value) > MAX_VERSION_LEN:
        raise validation_failed(
            f"Field '{field}' must be at most {MAX_VERSION_LEN} characters"
        )

    if ecosystem == "plain":
        m = PLAIN_RE.match(value)
        if not m:
            raise validation_failed(
                f"Field '{field}' must be a valid plain MAJOR.MINOR.PATCH version"
            )
        maj, min_, pat = int(m.group(1)), int(m.group(2)), int(m.group(3))
        return ParsedVersion(
            "plain", value, f"{maj}.{min_}.{pat}", (maj, min_, pat)
        )

    if ecosystem == "wren":
        # MAJOR.MINOR.PATCH[-prerelease][+build]
        if "+" in value:
            main_and_pre, build = value.split("+", 1)
            if not WREN_IDENT_LIST_RE.match(build):
                raise validation_failed(
                    f"Field '{field}' has invalid wren build metadata"
                )
        else:
            main_and_pre = value

        if "-" in main_and_pre:
            core_str, pre_str = main_and_pre.split("-", 1)
            if not WREN_IDENT_LIST_RE.match(pre_str):
                raise validation_failed(
                    f"Field '{field}' has invalid wren pre-release"
                )
        else:
            core_str = main_and_pre
            pre_str = None

        m = PLAIN_RE.match(core_str)
        if not m:
            raise validation_failed(
                f"Field '{field}' has invalid wren MAJOR.MINOR.PATCH core"
            )
        maj, min_, pat = int(m.group(1)), int(m.group(2)), int(m.group(3))

        if pre_str is None:
            payload = (maj, min_, pat, 1, ())
            canon = f"{maj}.{min_}.{pat}"
        else:
            idents: list[tuple[int, int | str]] = []
            for ident in pre_str.split("."):
                if DIGITS_ONLY_RE.match(ident):
                    if not NUMBER_RE.match(ident):
                        raise validation_failed(
                            f"Field '{field}' has invalid numeric wren pre-release identifier '{ident}'"
                        )
                    # Spec rule 3: numeric identifier is NEWER (greater) than alphanumeric
                    idents.append((1, int(ident)))
                else:
                    idents.append((0, ident))
            payload = (maj, min_, pat, 0, tuple(idents))
            canon = f"{maj}.{min_}.{pat}-{pre_str}"
        return ParsedVersion("wren", value, canon, payload)

    if ecosystem == "heron":
        m = HERON_RE.match(value)
        if not m:
            raise validation_failed(
                f"Field '{field}' must be a valid heron version"
            )
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        rel_parts = [int(x) for x in m.group(2).split(".")]
        while len(rel_parts) < 5:
            rel_parts.append(0)
        r0, r1, r2, r3, r4 = rel_parts
        suffix_kind = m.group(3)
        suffix_rank = HERON_SUFFIX_RANK[suffix_kind]
        suffix_num = int(m.group(4)) if m.group(4) is not None else 0
        payload = (epoch, r0, r1, r2, r3, r4, suffix_rank, suffix_num)
        canon = f"{epoch}!{r0}.{r1}.{r2}.{r3}.{r4}:{suffix_rank}:{suffix_num}"
        return ParsedVersion("heron", value, canon, payload)

    # ecosystem == "crane"
    if ":" in value:
        epoch_str, rest = value.split(":", 1)
        if not NUMBER_RE.match(epoch_str):
            raise validation_failed(
                f"Field '{field}' has invalid crane epoch"
            )
        epoch = int(epoch_str)
    else:
        epoch = 0
        rest = value

    if "-" in rest:
        upstream_str, revision_str = rest.split("-", 1)
        if not revision_str:
            raise validation_failed(
                f"Field '{field}' has empty crane revision"
            )
    else:
        upstream_str = rest
        revision_str = "0"

    up_pairs = _parse_crane_part(upstream_str, field, require_leading_digit=True)
    rev_pairs = _parse_crane_part(revision_str, field, require_leading_digit=False)

    up_key = ",".join(f"{nd}:{dg}" for nd, dg in up_pairs)
    rev_key = ",".join(f"{nd}:{dg}" for nd, dg in rev_pairs)
    canon = f"{epoch}/{up_key}/{rev_key}"
    return ParsedVersion("crane", value, canon, (epoch, up_pairs, rev_pairs))


def compare_versions(ecosystem: str, a: str, b: str) -> int:
    """Compare two version strings in the given ecosystem (-1, 0, or 1)."""
    pa = parse_version(ecosystem, a, "a")
    pb = parse_version(ecosystem, b, "b")
    return pa.compare(pb)


def canonical_key(ecosystem: str, text: str) -> str:
    """Return a deterministic canonical equivalence key for a version in ecosystem."""
    return parse_version(ecosystem, text, "version").canon_key


def version_in_ranges(
    ecosystem: str,
    ver: ParsedVersion | str,
    ranges: list[ParsedRange],
) -> bool:
    """Return True iff ver lies inside at least one half-open [introduced, fixed) range."""
    pv = ver if isinstance(ver, ParsedVersion) else parse_version(ecosystem, ver)
    for intro, fixed in ranges:
        if (intro is None or pv >= intro) and (fixed is None or pv < fixed):
            return True
    return False
