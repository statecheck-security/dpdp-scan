"""Schema classifier: declared fields → inventory findings.

A declared field has no value to mask, so its finding carries the
:data:`~dpdp_scan.masking.DECLARED` evidence sentinel and names the field in
``locator`` (``users.aadhaar_no``, ``User.walletAddress``,
``components.schemas.Customer.dob``).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import PurePosixPath

from dpdp_scan.detectors.base import Step
from dpdp_scan.masking import DECLARED
from dpdp_scan.model import Finding
from dpdp_scan.schema.jsts import parse_sanity, parse_ts
from dpdp_scan.schema.lexicon import classify_name, provisions_for
from dpdp_scan.schema.parsers import Field, parse_prisma, parse_schema_document, parse_sql
from dpdp_scan.schema.pymodels import parse_python

__all__ = ["classify_file", "is_model_file", "schema_kind"]

_PARSERS: dict[str, Callable[[str, str], list[Field]]] = {
    "sql": lambda text, _path: parse_sql(text),
    "prisma": lambda text, _path: parse_prisma(text),
    "openapi": lambda text, _path: parse_schema_document(text),
    "python": lambda text, _path: parse_python(text),
    "ts": lambda text, path: parse_ts(text, model_file=is_model_file(path)),
    "sanity": lambda text, _path: parse_sanity(text),
}

_JS_TS = frozenset({".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"})
#: Path words that mark a file as declaring data shapes (``user.model.ts``,
#: ``dto/create-user.dto.ts``, ``packages/types/src/index.ts``).
_MODEL_WORDS = frozenset(
    {"model", "models", "entity", "entities", "dto", "dtos", "schema", "schemas"}
    | {"type", "types", "interface", "interfaces"}
)
#: Content markers, checked before parsing so most code files cost a substring scan.
_TS_MARKERS = (
    "@Entity",
    "@Column",
    "@Prop(",
    "@ApiProperty",
    "@Field(",
    "@Property(",
    "@Is",
    "Schema(",
    "Schema<",
    "z.object(",
    "z.strictObject(",
    "z.looseObject(",
)
_PY_MARKERS = (
    "Model",
    "Column(",
    "mapped_column",
    "dataclass",
    "TypedDict",
    "NamedTuple",
    "Field(",
    "fields.",
    "Struct",
    "Schema",
    "@define",
    "@frozen",
    "attr.s",
)
_WORD_SPLIT = re.compile(r"[^a-z0-9]+")


def is_model_file(path: str) -> bool:
    """Is ``path`` named like a file that declares data shapes?"""
    words: set[str] = set()
    for part in PurePosixPath(path.lower()).parts:
        words.update(_WORD_SPLIT.split(part))
    return bool(words & _MODEL_WORDS)


def schema_kind(path: str, text: str | None = None) -> str | None:
    """Which parser handles ``path``, or None. SQL, Prisma and OpenAPI go by
    name; Python and JavaScript/TypeScript need ``text`` for a content sniff."""
    p = PurePosixPath(path)
    suffix = p.suffix.lower()
    if suffix == ".sql":
        return "sql"
    if suffix == ".prisma":
        return "prisma"
    if suffix in (".json", ".yaml", ".yml"):
        name = p.name.lower()
        if name in ("package.json", "package-lock.json", "tsconfig.json", "composer.json"):
            return None
        return "openapi"  # the parser itself checks for schema markers
    if text is None:
        return None
    if suffix == ".py":
        return "python" if any(m in text for m in _PY_MARKERS) else None
    if suffix in _JS_TS:
        if "defineType(" in text:
            return "sanity"
        if is_model_file(path) or any(m in text for m in _TS_MARKERS):
            return "ts"
    return None


def classify_file(text: str, path: str, *, min_step: Step = Step.LOW) -> list[Finding]:
    kind = schema_kind(path, text)
    if kind is None:
        return []
    findings: list[Finding] = []
    for field in _PARSERS[kind](text, path):
        cls = classify_name(field.name, field.container)
        if cls is None or cls.step < min_step:
            continue
        findings.append(
            Finding(
                detector_id=f"schema_{kind}",
                category=cls.category,
                path=path,
                line=field.line,
                column=0,
                evidence=DECLARED,
                confidence=cls.step.to_confidence(),
                provisions=provisions_for(cls.category),
                message=f"Declared field holds {cls.label} ({cls.step.name.lower()} confidence)",
                locator=field.locator,
            )
        )
    return findings
