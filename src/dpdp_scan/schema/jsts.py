"""JavaScript and TypeScript model declarations, read without a TypeScript compiler.

A small tokenizer (identifiers, strings, numbers and punctuation; comments,
template literals and regular expressions skipped) plus bracket matching is
enough to read the shapes that declare data:

- ``interface User { email: string }`` and ``type User = { ... }``, in files
  named like models, DTOs, entities, schemas or types (elsewhere an interface
  is usually component props)
- classes: every property in an ``@Entity()`` / ``@Schema()`` / ``@ObjectType()``
  class or in a model-named file; elsewhere, properties carrying a field
  decorator (TypeORM ``@Column``, Mongoose ``@Prop``, ``@ApiProperty``,
  class-validator ``@Is*``)
- Mongoose ``new Schema({ ... })`` and Zod ``z.object({ ... })``, nested
  objects included
- Sanity ``defineType({ name, fields: [defineField({ name, ... })] })``

Exotic syntax is missed rather than parsed: the bench measures the misses.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from dpdp_scan.schema.parsers import Field


@dataclass(frozen=True, slots=True)
class Tok:
    kind: str  # "id", "str", "num", "tmpl" or "p" (one punctuation character)
    value: str
    line: int


_ID = re.compile(r"[A-Za-z_$][\w$]*")
_NUM = re.compile(r"\d[\w.]*")
#: After these, a "/" starts a regular expression rather than a division.
_REGEX_AFTER_P = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_AFTER_ID = frozenset(
    {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw"}
)
_OPEN = {"{": "}", "[": "]", "(": ")"}


def _skip_string(text: str, i: int) -> int:
    """Index just past the quoted string starting at ``i`` (or at the line end)."""
    quote, j, n = text[i], i + 1, len(text)
    while j < n and text[j] != quote and text[j] != "\n":
        j += 2 if text[j] == "\\" else 1
    return min(j + 1, n)


def _skip_template(text: str, i: int) -> int:
    """Index just past the template literal starting at ``i``."""
    j, n, depth = i + 1, len(text), 0
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if depth == 0:
            if c == "`":
                return j + 1
            if text.startswith("${", j):
                depth, j = 1, j + 2
                continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c in "'\"":
            j = _skip_string(text, j)
            continue
        elif c == "`":
            j = _skip_template(text, j)
            continue
        j += 1
    return n


def _skip_regex(text: str, i: int) -> int | None:
    """Index just past the regex literal at ``i``, or None if it is not one."""
    j, n, in_class = i + 1, len(text), False
    while j < n:
        c = text[j]
        if c == "\n":
            return None
        if c == "\\":
            j += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "/":
            j += 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            return j
        j += 1
    return None


def tokenize(text: str) -> list[Tok]:
    toks: list[Tok] = []
    i, n, line = 0, len(text), 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch.isspace() or ch == "﻿":
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                end = text.find("\n", i)
                i = n if end == -1 else end
                continue
            if nxt == "*":
                end = text.find("*/", i + 2)
                end = n if end == -1 else end + 2
                line += text.count("\n", i, end)
                i = end
                continue
            prev = toks[-1] if toks else None
            if (
                prev is None
                or (prev.kind == "p" and prev.value in _REGEX_AFTER_P)
                or (prev.kind == "id" and prev.value in _REGEX_AFTER_ID)
            ):
                end_re = _skip_regex(text, i)
                if end_re is not None:
                    i = end_re
                    continue
        if ch in "'\"":
            end = _skip_string(text, i)
            toks.append(Tok("str", text[i + 1 : end - 1], line))
            i = end
            continue
        if ch == "`":
            end = _skip_template(text, i)
            toks.append(Tok("tmpl", "", line))
            line += text.count("\n", i, end)
            i = end
            continue
        m = _ID.match(text, i) or _NUM.match(text, i)
        if m:
            toks.append(Tok("id" if not ch.isdigit() else "num", m.group(0), line))
            i = m.end()
            continue
        toks.append(Tok("p", ch, line))
        i += 1
    return toks


def _pairs(toks: list[Tok]) -> tuple[dict[int, int], dict[int, int]]:
    """Opener index -> closer index (len(toks) if unclosed), and closer -> opener.
    A stray closer closes the nearest matching opener and everything inside it."""
    close: dict[int, int] = {}
    opener: dict[int, int] = {}
    stack: list[int] = []
    for i, t in enumerate(toks):
        if t.kind != "p":
            continue
        if t.value in _OPEN:
            stack.append(i)
        elif t.value in ")]}":
            for k in range(len(stack) - 1, -1, -1):
                if _OPEN[toks[stack[k]].value] == t.value:
                    for j in stack[k:]:
                        close[j] = i
                    opener[i] = stack[k]
                    del stack[k:]
                    break
    for j in stack:
        close[j] = len(toks)
    return close, opener


class _Src:
    def __init__(self, text: str) -> None:
        self.t = tokenize(text)
        self.close, self.opener = _pairs(self.t)
        self.n = len(self.t)

    def p(self, i: int, value: str) -> bool:
        """Is token ``i`` the punctuation ``value``?"""
        return 0 <= i < self.n and self.t[i].kind == "p" and self.t[i].value == value

    def id(self, i: int, value: str | None = None) -> bool:
        return (
            0 <= i < self.n
            and self.t[i].kind == "id"
            and (value is None or self.t[i].value == value)
        )

    def end_of(self, i: int) -> int:
        return self.close.get(i, i)

    def skip_angle(self, i: int) -> int:
        """If token ``i`` opens a type argument list ``<...>``, the index after it."""
        if not self.p(i, "<"):
            return i
        depth = 0
        while i < self.n:
            if self.p(i, "<"):
                depth += 1
            elif self.p(i, ">"):
                depth -= 1
                if depth == 0:
                    return i + 1
            elif self.t[i].kind == "p" and self.t[i].value in _OPEN:
                i = self.end_of(i)
            i += 1
        return i

    def items(self, lo: int) -> Iterator[tuple[int, int]]:
        """(start, end) of each comma-separated item inside the bracket at ``lo``."""
        hi = self.end_of(lo)
        i = lo + 1
        while i < hi:
            j = i
            while j < hi and not self.p(j, ","):
                if self.t[j].kind == "p" and self.t[j].value in _OPEN:
                    j = self.end_of(j)
                j += 1
            if j > i:
                yield i, j
            i = j + 1

    def props(self, lo: int) -> dict[str, tuple[int, int, int]]:
        """Object literal at ``lo``: key -> (key index, value start, value end)."""
        out: dict[str, tuple[int, int, int]] = {}
        for start, end in self.items(lo):
            t = self.t[start]
            if t.kind in ("id", "str", "num") and self.p(start + 1, ":") and start + 2 < end:
                out.setdefault(t.value, (start, start + 2, end))
        return out

    def assigned_name(self, i: int) -> str:
        """``const userSchema = <token i>`` (or ``const userSchema: T = ...``, or
        ``userSchema = ...``) -> ``userSchema``; "" when token ``i`` is not assigned."""
        if not self.p(i - 1, "="):
            return ""
        for j in range(i - 2, max(i - 16, 0) - 1, -1):
            if self.p(j, ";") or self.p(j, "}"):
                break
            if self.id(j) and self.t[j].value in ("const", "let", "var") and self.id(j + 1):
                return self.t[j + 1].value
        return self.t[i - 2].value if self.id(i - 2) else ""


def _model_name(var: str, fallback: str) -> str:
    """``userSchema`` -> ``user``, ``UserModel`` -> ``User``; the container label."""
    stripped = re.sub(r"(?i)_?(schema|model|validator|shape)$", "", var)
    return stripped or var or fallback


# ---- interfaces, type literals and classes ---------------------------------

_MODIFIERS = frozenset(
    {"readonly", "public", "private", "protected", "static", "declare", "abstract", "override"}
)
#: Class decorators that make every property a declared field.
_MODEL_CLASS_DECORATORS = frozenset(
    {"Entity", "ViewEntity", "Schema", "ObjectType", "InputType", "ArgsType", "Table", "Embeddable"}
)
#: Property decorators that mark a declared field in any class.
_FIELD_DECORATORS = frozenset(
    {
        "Column",
        "PrimaryColumn",
        "PrimaryGeneratedColumn",
        "CreateDateColumn",
        "UpdateDateColumn",
        "Prop",
        "Field",
        "Property",
        "ApiProperty",
        "ApiPropertyOptional",
    }
)


def _is_field_decorator(name: str) -> bool:
    return name in _FIELD_DECORATORS or (name.startswith("Is") and name[2:3].isupper())


def _decorator(src: _Src, i: int, hi: int) -> tuple[str, int]:
    """At ``@``: the decorator's last name and the index after it."""
    j, name = i + 1, ""
    while j < hi and (src.id(j) or src.p(j, ".")):
        if src.id(j):
            name = src.t[j].value
        j += 1
    if src.p(j, "("):
        j = src.end_of(j) + 1
    return name, j


def _members(
    src: _Src, lo: int, container: str, out: list[Field], *, nested: bool, decorated_only: bool
) -> None:
    """Fields declared in the body ``{ ... }`` at ``lo``: an interface, a type
    literal or a class. A member starts a line or follows ``;`` ``,`` or a
    decorator, and is a name followed by ``:`` or ``=`` (methods are skipped)."""
    hi = src.end_of(lo)
    i, boundary, decorated = lo + 1, True, False
    while i < hi:
        t = src.t[i]
        at_start = boundary or t.line > src.t[i - 1].line
        boundary = False
        if t.kind == "p":
            if t.value == "@":
                name, i = _decorator(src, i, hi)
                decorated = decorated or _is_field_decorator(name)
                boundary = True
                continue
            if t.value in _OPEN:
                i = src.end_of(i) + 1
                continue
            if t.value in ";,":
                boundary, decorated = True, False
            i += 1
            continue
        if (
            at_start
            and t.kind == "id"
            and t.value in _MODIFIERS
            and i + 1 < hi
            and src.t[i + 1].kind in ("id", "str")
        ):
            boundary = True
            i += 1
            continue
        if at_start and t.kind in ("id", "str"):
            j = i + 1
            if src.p(j, "?") or src.p(j, "!"):
                j += 1
            if src.p(j, ":") or src.p(j, "="):
                if decorated or not decorated_only:
                    out.append(Field(container, t.value, t.line))
                if nested and src.p(j, ":") and src.p(j + 1, "{"):
                    _members(
                        src,
                        j + 1,
                        f"{container}.{t.value}",
                        out,
                        nested=True,
                        decorated_only=False,
                    )
            decorated = False
            i = j
            continue
        i += 1


def _class_decorators(src: _Src, k: int) -> set[str]:
    """Decorator names written before the ``class`` keyword at ``k``."""
    names: set[str] = set()
    i = k - 1
    while src.id(i) and src.t[i].value in ("export", "default", "abstract", "declare"):
        i -= 1
    while i >= 0:
        if src.p(i, ")"):
            if i not in src.opener:
                break
            i = src.opener[i] - 1
        if not src.id(i):
            break
        name = src.t[i].value
        while src.p(i - 1, ".") and src.id(i - 2):
            i -= 2
        if not src.p(i - 1, "@"):
            break
        names.add(name)
        i -= 2
    return names


def _body_after(src: _Src, i: int) -> int | None:
    """The ``{`` that opens the body of a declaration whose header starts at ``i``."""
    while i < src.n:
        if src.p(i, "{"):
            return i
        if src.p(i, ";") or src.p(i, "="):
            return None
        if src.p(i, "("):
            i = src.end_of(i)
        elif src.p(i, "<"):
            i = src.skip_angle(i) - 1
        i += 1
    return None


def _declarations(src: _Src, out: list[Field], model_file: bool) -> None:
    for k in range(src.n):
        if not src.id(k) or not src.id(k + 1):
            continue
        kw, name = src.t[k].value, src.t[k + 1].value
        if kw == "interface" and model_file:
            body = _body_after(src, k + 2)
            if body is not None:
                _members(src, body, name, out, nested=True, decorated_only=False)
        elif kw == "type" and model_file:
            j = src.skip_angle(k + 2)
            if src.p(j, "=") and src.p(j + 1, "{"):
                _members(src, j + 1, name, out, nested=True, decorated_only=False)
        elif kw == "class":
            body = _body_after(src, k + 2)
            if body is None:
                continue
            all_props = model_file or bool(_class_decorators(src, k) & _MODEL_CLASS_DECORATORS)
            _members(src, body, name, out, nested=False, decorated_only=not all_props)


# ---- Mongoose and Zod object schemas ---------------------------------------


def _zod_object_at(src: _Src, i: int) -> int | None:
    """``z.object({`` (or strictObject / looseObject) at ``i``: index of the ``{``."""
    if (
        src.id(i, "z")
        and src.p(i + 1, ".")
        and src.id(i + 2)
        and src.t[i + 2].value in ("object", "strictObject", "looseObject")
        and src.p(i + 3, "(")
        and src.p(i + 4, "{")
    ):
        return i + 4
    return None


def _mongoose_at(src: _Src, i: int) -> tuple[int, int] | None:
    """``new Schema({`` / ``new mongoose.Schema<T>({`` at ``i`` (the ``new``):
    (index of the ``{``, index of ``new``)."""
    if not src.id(i, "new"):
        return None
    j = i + 1
    if src.id(j) and src.p(j + 1, ".") and src.id(j + 2, "Schema"):
        j += 2
    if not src.id(j, "Schema"):
        return None
    j = src.skip_angle(j + 1)
    if src.p(j, "(") and src.p(j + 1, "{"):
        return j + 1, i
    return None


def _object_fields(
    src: _Src, lo: int, container: str, out: list[Field], done: set[int], *, zod: bool
) -> None:
    done.add(lo)
    for key, (k, vs, ve) in src.props(lo).items():
        out.append(Field(container, key, src.t[k].line))
        child = f"{container}.{key}"
        if zod:
            for v in range(vs, ve):
                inner = _zod_object_at(src, v)
                if inner is not None:
                    _object_fields(src, inner, child, out, done, zod=True)
                    break
            continue
        target = vs
        if src.p(vs, "[") and src.p(vs + 1, "{"):
            target = vs + 1  # an array of sub-documents
        if src.p(target, "{") and "type" not in src.props(target):
            _object_fields(src, target, child, out, done, zod=False)


def _object_schemas(src: _Src, out: list[Field]) -> None:
    done: set[int] = set()
    for i in range(src.n):
        zod = _zod_object_at(src, i)
        if zod is not None and zod not in done:
            var = src.assigned_name(i)
            _object_fields(src, zod, _model_name(var, "schema"), out, done, zod=True)
            continue
        mongo = _mongoose_at(src, i)
        if mongo is not None and mongo[0] not in done:
            var = src.assigned_name(mongo[1])
            _object_fields(src, mongo[0], _model_name(var, "schema"), out, done, zod=False)


def parse_ts(text: str, *, model_file: bool = False) -> list[Field]:
    """Fields declared in JavaScript or TypeScript source. ``model_file`` (the
    path is named like a model, DTO, entity, schema or types file) turns on
    interfaces, type literals and undecorated class properties."""
    src = _Src(text)
    out: list[Field] = []
    _declarations(src, out, model_file)
    _object_schemas(src, out)
    return out


# ---- Sanity ----------------------------------------------------------------


def _array_objects(src: _Src, lo: int) -> Iterator[int]:
    """Object literals in the array at ``lo``, bare or wrapped in defineField()."""
    for start, _end in src.items(lo):
        if src.p(start, "{"):
            yield start
        elif src.id(start) and src.p(start + 1, "(") and src.p(start + 2, "{"):
            yield start + 2  # defineField({...}), defineArrayMember({...})


def _sanity_fields(src: _Src, lo: int, container: str, out: list[Field]) -> None:
    props = src.props(lo)
    if "fields" in props and src.p(props["fields"][1], "["):
        for obj in _array_objects(src, props["fields"][1]):
            name = src.props(obj).get("name")
            if name is None or src.t[name[1]].kind != "str":
                continue
            tok = src.t[name[1]]
            out.append(Field(container, tok.value, tok.line))
            _sanity_fields(src, obj, f"{container}.{tok.value}", out)
    if "of" in props and src.p(props["of"][1], "["):
        for obj in _array_objects(src, props["of"][1]):
            _sanity_fields(src, obj, container, out)


def parse_sanity(text: str) -> list[Field]:
    """Fields of Sanity ``defineType({ name, fields: [...] })`` schemas; the
    container is the type's ``name``, nested objects become ``type.field``."""
    src = _Src(text)
    out: list[Field] = []
    for i in range(src.n):
        if src.id(i, "defineType") and src.p(i + 1, "(") and src.p(i + 2, "{"):
            name = src.props(i + 2).get("name")
            if name is not None and src.t[name[1]].kind == "str":
                _sanity_fields(src, i + 2, src.t[name[1]].value, out)
    return out
