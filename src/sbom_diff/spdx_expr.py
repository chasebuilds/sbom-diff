"""SPDX license expression parser (SPDX spec 2.3 Annex D).

Grammar, lowest precedence first:

    expression := and-expr ( OR and-expr )*
    and-expr   := with-expr ( AND with-expr )*
    with-expr  := primary ( WITH exception-id )?
    primary    := '(' expression ')' | license-id '+'? | LicenseRef-x | DocumentRef-x:LicenseRef-y

Operators are accepted in upper case or all lower case. Unknown license ids parse
fine (the bundled list is a subset) and are reported by ``unknown_ids``; pass
``strict=True`` to turn them into errors.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .licenses import LicenseDB, load_db

_ID_RE = re.compile(r"^[A-Za-z0-9.\-]+$")
_REF_RE = re.compile(r"^(?:DocumentRef-[A-Za-z0-9.\-]+:)?LicenseRef-[A-Za-z0-9.\-]+$")
_OPS = {"AND", "OR", "WITH"}


class ExpressionError(ValueError):
    def __init__(self, message: str, expression: str, position: int | None = None):
        self.message = message
        self.expression = expression
        self.position = position
        where = f" at position {position}" if position is not None else ""
        super().__init__(f"{message}{where} in {expression!r}")


@dataclass(frozen=True)
class License:
    id: str
    or_later: bool = False

    @property
    def is_ref(self) -> bool:
        return "LicenseRef-" in self.id

    def __str__(self) -> str:
        return self.id + ("+" if self.or_later else "")


@dataclass(frozen=True)
class With:
    license: License
    exception: str

    def __str__(self) -> str:
        return f"{self.license} WITH {self.exception}"


@dataclass(frozen=True)
class And:
    args: tuple

    def __str__(self) -> str:
        return " AND ".join(f"({a})" if isinstance(a, Or) else str(a) for a in self.args)


@dataclass(frozen=True)
class Or:
    args: tuple

    def __str__(self) -> str:
        return " OR ".join(str(a) for a in self.args)


Node = License | With | And | Or


@dataclass(frozen=True)
class _Tok:
    kind: str  # 'lparen' | 'rparen' | 'op' | 'word'
    value: str
    pos: int


def _tokenize(text: str) -> list[_Tok]:
    toks: list[_Tok] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch == "(":
            toks.append(_Tok("lparen", ch, i))
            i += 1
        elif ch == ")":
            toks.append(_Tok("rparen", ch, i))
            i += 1
        elif ch.isalnum() or ch in ".-:+":
            start = i
            while i < n and (text[i].isalnum() or text[i] in ".-:+"):
                i += 1
            word = text[start:i]
            if word.upper() in _OPS and (word.isupper() or word.islower()):
                toks.append(_Tok("op", word.upper(), start))
            else:
                toks.append(_Tok("word", word, start))
        else:
            raise ExpressionError(f"unexpected character {ch!r}", text, i)
    return toks


class _Parser:
    def __init__(self, text: str, db: LicenseDB, strict: bool):
        self.text = text
        self.db = db
        self.strict = strict
        self.toks = _tokenize(text)
        self.i = 0

    def peek(self) -> _Tok | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self) -> _Tok:
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def fail(self, message: str, tok: _Tok | None = None) -> ExpressionError:
        return ExpressionError(message, self.text, tok.pos if tok else len(self.text))

    def parse(self) -> Node:
        if not self.toks:
            raise ExpressionError("empty license expression", self.text, 0)
        node = self.expression(0)
        tok = self.peek()
        if tok is not None:
            if tok.kind == "rparen":
                raise self.fail("unbalanced ')'", tok)
            raise self.fail(f"expected AND, OR or WITH before {tok.value!r}", tok)
        return node

    def expression(self, depth: int) -> Node:
        if depth > 200:
            raise self.fail("expression nested too deeply", self.peek())
        args = [self.and_expr(depth)]
        while (tok := self.peek()) and tok.kind == "op" and tok.value == "OR":
            self.take()
            args.append(self.and_expr(depth))
        return args[0] if len(args) == 1 else Or(_flatten(Or, args))

    def and_expr(self, depth: int) -> Node:
        args = [self.with_expr(depth)]
        while (tok := self.peek()) and tok.kind == "op" and tok.value == "AND":
            self.take()
            args.append(self.with_expr(depth))
        return args[0] if len(args) == 1 else And(_flatten(And, args))

    def with_expr(self, depth: int) -> Node:
        node = self.primary(depth)
        tok = self.peek()
        if tok and tok.kind == "op" and tok.value == "WITH":
            self.take()
            if not isinstance(node, License):
                raise self.fail("WITH must follow a single license id", tok)
            exc = self.peek()
            if exc is None or exc.kind != "word":
                raise self.fail("WITH needs an exception id after it", exc)
            self.take()
            if not _ID_RE.match(exc.value):
                raise self.fail(f"invalid exception id {exc.value!r}", exc)
            known = self.db.canonical_exception(exc.value)
            if known is None and self.strict:
                raise self.fail(f"unknown license exception {exc.value!r}", exc)
            node = With(node, known or exc.value)
        return node

    def primary(self, depth: int) -> Node:
        tok = self.peek()
        if tok is None:
            raise self.fail("expression ends where a license id was expected")
        if tok.kind == "lparen":
            self.take()
            node = self.expression(depth + 1)
            close = self.peek()
            if close is None or close.kind != "rparen":
                raise self.fail("missing ')'", close)
            self.take()
            return node
        if tok.kind == "rparen":
            raise self.fail("unexpected ')'", tok)
        if tok.kind == "op":
            raise self.fail(f"operator {tok.value} where a license id was expected", tok)
        self.take()
        return self.license(tok)

    def license(self, tok: _Tok) -> License:
        word = tok.value
        or_later = word.endswith("+")
        if or_later:
            word = word[:-1]
        if not word or "+" in word:
            raise self.fail(f"misplaced '+' in {tok.value!r}", tok)
        if "LicenseRef-" in word or word.startswith("DocumentRef-"):
            if not _REF_RE.match(word):
                raise self.fail(f"invalid license reference {word!r}", tok)
            if or_later:
                raise self.fail("'+' cannot follow a LicenseRef", tok)
            return License(word)
        if ":" in word or not _ID_RE.match(word):
            raise self.fail(f"invalid license id {word!r}", tok)
        canonical = self.db.canonical_id(word)
        if canonical is None and self.strict:
            raise self.fail(f"unknown license id {word!r}", tok)
        return License(canonical or word, or_later)


def _flatten(cls: type, args: list) -> tuple:
    out: list = []
    for a in args:
        out.extend(a.args if isinstance(a, cls) else [a])
    return tuple(out)


def parse(text: str, strict: bool = False, db: LicenseDB | None = None) -> Node:
    if not isinstance(text, str):
        raise ExpressionError("license expression must be a string", repr(text), None)
    return _Parser(text, db or load_db(), strict).parse()


def normalize(text: str) -> str:
    """Canonical spelling of an expression (canonical id case, minimal parentheses)."""
    return str(parse(text))


def leaves(node: Node) -> list[License | With]:
    if isinstance(node, (License, With)):
        return [node]
    return [leaf for a in node.args for leaf in leaves(a)]


def license_ids(node: Node) -> list[str]:
    seen: list[str] = []
    for leaf in leaves(node):
        lic = leaf.license if isinstance(leaf, With) else leaf
        if lic.id not in seen:
            seen.append(lic.id)
    return seen


def unknown_ids(node: Node, db: LicenseDB | None = None) -> list[str]:
    db = db or load_db()
    out = []
    for leaf in leaves(node):
        lic = leaf.license if isinstance(leaf, With) else leaf
        if not lic.is_ref and db.lookup(lic.id, lic.or_later) is None:
            out.append(str(lic))
        if isinstance(leaf, With) and db.canonical_exception(leaf.exception) is None:
            out.append(leaf.exception)
    return out


ALLOW, UNKNOWN, DENY = "allow", "unknown", "deny"
_RANK = {DENY: 0, UNKNOWN: 1, ALLOW: 2}


def evaluate(node: Node, leaf_verdict: Callable[[License | With], str]) -> str:
    """Three-valued evaluation: OR takes the best branch, AND the worst."""
    if isinstance(node, (License, With)):
        return leaf_verdict(node)
    results = [evaluate(a, leaf_verdict) for a in node.args]
    pick = max if isinstance(node, Or) else min
    return pick(results, key=_RANK.__getitem__)


def choices(node: Node, limit: int = 64) -> list[tuple[License | With, ...]]:
    """Disjunctive normal form: each tuple is one set of licenses you could comply with."""
    if isinstance(node, (License, With)):
        return [(node,)]
    if isinstance(node, Or):
        out: list = []
        for a in node.args:
            out.extend(choices(a, limit))
        return out[:limit]
    combos: list[tuple] = [()]
    for a in node.args:
        combos = [c + d for c in combos for d in choices(a, limit)][:limit]
    return combos
