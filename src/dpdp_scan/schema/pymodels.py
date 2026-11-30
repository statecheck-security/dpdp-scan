"""Python model declarations, read with the standard library's ``ast``.

- Django and other ``*Field(...)`` assignments (``email = models.EmailField()``),
  SQLAlchemy ``Column(...)`` / ``mapped_column(...)`` and ``Mapped[...]``
  annotations, marshmallow ``fields.X()``
- annotated fields of Pydantic / SQLModel / msgspec models, TypedDicts,
  NamedTuples, dataclasses and attrs classes
- SQLAlchemy Core ``Table("users", metadata, Column("email", ...))``

Source that does not parse yields nothing. No code is imported or run.
"""

from __future__ import annotations

import ast
import warnings

from dpdp_scan.schema.parsers import Field

#: Bases whose annotated class attributes are fields.
_ANNOTATED_BASES = frozenset(
    {
        "BaseModel",
        "SQLModel",
        "TypedDict",
        "NamedTuple",
        "Schema",
        "Struct",
        "Document",
        "EmbeddedDocument",
    }
)
#: Class decorators (last name) that make annotated attributes fields.
_DATACLASS_DECORATORS = frozenset({"dataclass", "define", "frozen", "mutable", "attrs", "s"})
#: Calls that declare a column, besides any ``*Field(...)``.
_FIELD_CALLS = frozenset({"Column", "mapped_column", "ForeignKey"})


def _name(node: ast.AST) -> str:
    """Last dotted name of a reference: ``models.CharField`` -> ``CharField``;
    ``Mapped[str]`` -> ``Mapped``; ``dataclass(frozen=True)`` -> ``dataclass``."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    if isinstance(node, ast.Subscript):
        return _name(node.value)
    return ""


def _is_field_call(node: ast.AST | None) -> bool:
    if not isinstance(node, ast.Call):
        return False
    name = _name(node.func)
    if name in _FIELD_CALLS or name.endswith("Field"):
        return True
    # marshmallow: fields.Email(), fields.Str()
    return isinstance(node.func, ast.Attribute) and _name(node.func.value) == "fields"


def _class_fields(cls: ast.ClassDef) -> list[Field]:
    annotated = any(_name(b) in _ANNOTATED_BASES for b in cls.bases) or any(
        _name(d) in _DATACLASS_DECORATORS for d in cls.decorator_list
    )
    out: list[Field] = []
    for stmt in cls.body:
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            ann = _name(stmt.annotation)
            if ann == "ClassVar":
                continue
            if annotated or ann == "Mapped" or _is_field_call(stmt.value):
                out.append(Field(cls.name, stmt.target.id, stmt.lineno))
        elif (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and _is_field_call(stmt.value)
        ):
            out.append(Field(cls.name, stmt.targets[0].id, stmt.lineno))
    return [f for f in out if not f.name.startswith("_")]


def _str_arg(call: ast.Call) -> str | None:
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    return None


def _table_fields(call: ast.Call) -> list[Field]:
    """SQLAlchemy Core: ``Table("users", metadata, Column("email", String))``."""
    table = _str_arg(call)
    if table is None:
        return []
    out: list[Field] = []
    for arg in call.args[1:]:
        if isinstance(arg, ast.Call) and _name(arg.func) == "Column":
            col = _str_arg(arg)
            if col is not None:
                out.append(Field(table, col, arg.lineno))
    return out


def parse_python(text: str) -> list[Field]:
    try:
        with warnings.catch_warnings():
            # Invalid escapes in scanned code are the scanned code's business.
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    out: list[Field] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            out.extend(_class_fields(node))
        elif isinstance(node, ast.Call) and _name(node.func) == "Table":
            out.extend(_table_fields(node))
    return sorted(out, key=lambda f: f.line)
