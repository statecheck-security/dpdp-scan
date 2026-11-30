"""Benchmark for the schema classifier on model declarations.

Each sample is one small generated model file declaring a single field of
interest next to filler fields (``id``, ``created_at``) that are never personal
data. The file goes through :func:`dpdp_scan.schema.classify_file`, so the
score covers routing (``schema_kind``), the parser and the lexicon together.

- Positives are field names that hold personal data, in English, Indian
  abbreviations and Hinglish (``naam``, ``pata``, ``janm_tithi``), declared in
  the syntax forms each parser reads: Django, SQLAlchemy, Pydantic,
  dataclasses and TypedDict for ``schema_python``; TypeORM, NestJS DTOs,
  Mongoose, Zod and interfaces for ``schema_ts``; ``defineField`` and plain
  field objects for ``schema_sanity``.
- Negatives are field names that are not personal data, including the hard
  ones: ``contract_address``, ``tx_hash``, a bare ``name`` on a product, and
  two false positives found on a real codebase during DS2-1 (a wallet
  ``address`` on ``NonceQueryDto`` and a SIWE ``signature`` on ``VerifyDto``).

Only field names are generated; no file holds a value. The ``hinglish`` row
scores the Hinglish samples of all three parsers together.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from dpdp_scan.bench import DetectorScore
from dpdp_scan.schema import classify_file

DEFAULT_SEED = 20261130
N_PER_PARSER = 200
HINGLISH = "hinglish"

#: (pool, field name in snake_case). Pools name the misses in the report.
POSITIVES: tuple[tuple[str, str], ...] = (
    ("english", "full_name"),
    ("english", "email"),
    ("english", "phone"),
    ("english", "mobile_number"),
    ("english", "date_of_birth"),
    ("english", "address"),
    ("english", "gender"),
    ("english", "blood_group"),
    ("english", "father_name"),
    ("english", "name"),
    ("indian", "aadhaar_no"),
    ("indian", "aadhar_number"),
    ("indian", "pan_number"),
    ("indian", "gstin"),
    ("indian", "ifsc_code"),
    ("indian", "upi_id"),
    ("indian", "voter_id"),
    ("indian", "passport_no"),
    ("indian", "dl_no"),
    ("indian", "mob_no"),
    ("indian", "pincode"),
    ("indian", "abha_id"),
    (HINGLISH, "naam"),
    (HINGLISH, "pura_naam"),
    (HINGLISH, "pita_ka_naam"),
    (HINGLISH, "mata_ka_naam"),
    (HINGLISH, "pata"),
    (HINGLISH, "ghar_ka_pata"),
    (HINGLISH, "janm_tithi"),
    (HINGLISH, "janam_tithi"),
    (HINGLISH, "umar"),
    (HINGLISH, "ling"),
    (HINGLISH, "jaati"),
    (HINGLISH, "vetan"),
)

#: (label, field name). The label is what the report names as a false hit.
NEGATIVES: tuple[tuple[str, str], ...] = (
    ("generic", "status"),
    ("generic", "title"),
    ("generic", "slug"),
    ("generic", "price"),
    ("generic", "quantity"),
    ("generic", "is_active"),
    ("generic", "order_total"),
    ("generic", "nonce"),
    ("generic", "block_number"),
    ("contract_address", "contract_address"),
    ("tx_hash", "tx_hash"),
    ("event_name", "event_name"),
    ("file_name", "file_name"),
    ("session_id", "session_id"),
    ("password_hash", "password_hash"),
    ("product_name", "product_name"),
    ("hinglish_non_pd", "sthiti"),
    ("hinglish_non_pd", "keemat"),
    ("hinglish_non_pd", "matra"),
    ("hinglish_non_pd", "tithi"),
)
#: A bare name on something that is not a person.
_NON_PERSON_NAME = (("name_not_a_person", "name"), ("naam_not_a_person", "naam"))
#: Found on bytesnapp in DS2-1 (2026-11-26), reproduced with synthetic files.
#: Both are declared on DTOs, so they are TypeScript samples.
KNOWN_FALSE_POSITIVES: tuple[tuple[str, str, str], ...] = (
    ("wallet_address_as_address", "NonceQueryDto", "address"),
    ("siwe_signature", "VerifyDto", "signature"),
)

_PERSON_CONTAINERS = ("Customer", "User", "Applicant", "Member", "Patient")
_HINGLISH_CONTAINERS = ("Grahak", "Upbhokta", "Sadasya", "Customer")
_OTHER_CONTAINERS = ("Order", "Product", "Invoice", "Game", "Category", "Utpad", "Shreni")


def _camel(snake: str) -> str:
    head, *rest = snake.split("_")
    return head + "".join(w.capitalize() for w in rest)


# ---- file templates: (form, path, text) --------------------------------------
# ``{C}`` is the container (``Customer``), ``{c}`` its lower-case form, ``{f}``
# the field name in the parser's usual case.

_PYTHON_FORMS: tuple[tuple[str, str, str], ...] = (
    (
        "django",
        "app/{c}/models.py",
        "from django.db import models\n\n\nclass {C}(models.Model):\n"
        "    created_at = models.DateTimeField(auto_now_add=True)\n"
        "    {f} = models.CharField(max_length=100)\n",
    ),
    (
        "sqlalchemy",
        "app/db/{c}.py",
        "from sqlalchemy import Column, Integer, String\n\n\nclass {C}(Base):\n"
        '    __tablename__ = "{c}s"\n'
        "    id = Column(Integer, primary_key=True)\n"
        "    {f} = Column(String(100))\n",
    ),
    (
        "sqlalchemy_mapped",
        "app/db/{c}.py",
        "from sqlalchemy.orm import Mapped, mapped_column\n\n\nclass {C}(Base):\n"
        '    __tablename__ = "{c}s"\n'
        "    id: Mapped[int] = mapped_column(primary_key=True)\n"
        "    {f}: Mapped[str] = mapped_column(String(100))\n",
    ),
    (
        "pydantic",
        "app/api/{c}.py",
        "from pydantic import BaseModel\n\n\nclass {C}(BaseModel):\n    id: int\n    {f}: str\n",
    ),
    (
        "dataclass",
        "app/domain/{c}.py",
        "from dataclasses import dataclass\n\n\n@dataclass\nclass {C}:\n"
        "    id: int\n    {f}: str | None = None\n",
    ),
    (
        "typeddict",
        "app/types/{c}.py",
        "from typing import TypedDict\n\n\nclass {C}(TypedDict):\n    id: int\n    {f}: str\n",
    ),
)

_TS_FORMS: tuple[tuple[str, str, str], ...] = (
    (
        "typeorm",
        "src/entities/{c}.entity.ts",
        "import {{ Column, Entity, PrimaryGeneratedColumn }} from 'typeorm';\n\n"
        "@Entity()\nexport class {C} {{\n  @PrimaryGeneratedColumn() id!: number;\n\n"
        "  @Column()\n  {f}!: string;\n}}\n",
    ),
    (
        "nest_dto",
        "src/{c}/dto/{c}.dto.ts",
        "import {{ ApiProperty }} from '@nestjs/swagger';\n\n"
        "export class {C} {{\n  @ApiProperty()\n  @IsString()\n  {f}!: string;\n}}\n",
    ),
    (
        "mongoose",
        "src/models/{c}.js",
        "const mongoose = require('mongoose');\n\n"
        "const {c}Schema = new mongoose.Schema({{\n  createdAt: Date,\n"
        "  {f}: {{ type: String }},\n}});\n",
    ),
    (
        "zod",
        "src/schemas/{c}.ts",
        "import {{ z }} from 'zod';\n\n"
        "export const {C}Schema = z.object({{\n  id: z.number(),\n  {f}: z.string(),\n}});\n",
    ),
    (
        "interface",
        "src/types/{c}.ts",
        "export interface {C} {{\n  id: number;\n  {f}?: string;\n}}\n",
    ),
)

_SANITY_FORMS: tuple[tuple[str, str, str], ...] = (
    (
        "define_field",
        "sanity/schemas/{c}.ts",
        "import {{ defineField, defineType }} from 'sanity';\n\n"
        "export const {c} = defineType({{\n  name: '{c}',\n  title: '{C}',\n"
        "  type: 'document',\n  fields: [\n"
        "    defineField({{ name: '{f}', type: 'string' }}),\n  ],\n}});\n",
    ),
    (
        "field_object",
        "sanity/schemas/{c}.ts",
        "import {{ defineType }} from 'sanity';\n\n"
        "export const {c} = defineType({{\n  name: '{c}',\n  type: 'document',\n"
        "  fields: [\n    {{ name: '{f}', type: 'string' }},\n  ],\n}});\n",
    ),
)

PARSERS: dict[str, tuple[tuple[tuple[str, str, str], ...], bool]] = {
    # detector id: (forms, camelCase field names)
    "schema_python": (_PYTHON_FORMS, False),
    "schema_ts": (_TS_FORMS, True),
    "schema_sanity": (_SANITY_FORMS, True),
}


@dataclass(slots=True)
class SchemaSample:
    detector: str
    label: str  # "hinglish:zod" for a positive, the negative's class otherwise
    path: str
    text: str
    field: str
    positive: bool
    hinglish: bool


class SchemaCorpus:
    def __init__(self, seed: int = DEFAULT_SEED, n: int = N_PER_PARSER) -> None:
        self.rng = random.Random(seed)  # noqa: S311  (benchmark data, not security)
        self.n = n

    def _file(
        self, forms: tuple[tuple[str, str, str], ...], container: str, field: str
    ) -> tuple[str, str, str]:
        form, path, template = self.rng.choice(forms)
        fill = {"C": container, "c": container[0].lower() + container[1:], "f": field}
        return form, path.format(**fill), template.format(**fill)

    def build(self) -> list[SchemaSample]:
        r = self.rng
        out: list[SchemaSample] = []
        for det, (forms, camel) in PARSERS.items():
            for _ in range(self.n):
                pool, name = r.choice(POSITIVES)
                hinglish = pool == HINGLISH
                container = r.choice(_HINGLISH_CONTAINERS if hinglish else _PERSON_CONTAINERS)
                field = _camel(name) if camel else name
                form, path, text = self._file(forms, container, field)
                out.append(SchemaSample(det, f"{pool}:{form}", path, text, field, True, hinglish))
            negatives: list[tuple[str, str, str]] = [
                (label, r.choice(_OTHER_CONTAINERS + _PERSON_CONTAINERS), name)
                for label, name in NEGATIVES
            ]
            negatives += [(label, "", name) for label, name in _NON_PERSON_NAME]
            if det == "schema_ts":
                negatives += list(KNOWN_FALSE_POSITIVES)
            for _ in range(self.n):
                label, container, name = r.choice(negatives)
                container = container or r.choice(_OTHER_CONTAINERS)
                field = _camel(name) if camel else name
                if label in ("wallet_address_as_address", "siwe_signature"):
                    form, path, text = self._file(_TS_FORMS[1:2], container, field)
                else:
                    form, path, text = self._file(forms, container, field)
                hinglish = label.startswith(("hinglish", "naam"))
                out.append(SchemaSample(det, label, path, text, field, False, hinglish))
        return out


def _fired(sample: SchemaSample) -> set[str]:
    """Detector ids that reported the sample's field (by the locator's last part)."""
    return {
        f.detector_id
        for f in classify_file(sample.text, sample.path)
        if f.locator.rsplit(".", 1)[-1] == sample.field
    }


def run_schema(seed: int = DEFAULT_SEED, n: int = N_PER_PARSER) -> dict[str, DetectorScore]:
    scores: dict[str, DetectorScore] = {}

    def score(det: str) -> DetectorScore:
        return scores.setdefault(det, DetectorScore(det))

    for s in SchemaCorpus(seed, n).build():
        rows = [s.detector, HINGLISH] if s.hinglish else [s.detector]
        fired = _fired(s)
        for row in rows:
            sc = score(row)
            if s.positive:
                sc.positives += 1
                if s.detector in fired:
                    sc.tp += 1
                else:
                    sc.fn += 1
                    sc.missed[s.label] += 1
            else:
                sc.negatives += 1
                if fired:
                    sc.fp += 1
                    sc.false_hits[s.label] += 1
    order = [*PARSERS, HINGLISH]
    return {det: scores[det] for det in order if det in scores}


def schema_markdown(scores: dict[str, DetectorScore]) -> str:
    n = next(iter(scores.values())).positives if scores else 0
    lines = [
        f"**Schema classifier on model declarations.** Seed {DEFAULT_SEED}, "
        f"{n} positive and {n} negative field declarations per parser.",
        "",
        "| Detector | Recall (found / positives) | Precision (true / fired) "
        "| Misses | False hits |",
        "|---|---:|---:|---|---|",
    ]
    for det, sc in scores.items():
        missed = ", ".join(f"{k} {v}" for k, v in sorted(sc.missed.items())) or "none"
        false_hits = ", ".join(f"{k} {v}" for k, v in sorted(sc.false_hits.items())) or "none"
        name = "Hinglish names (all parsers)" if det == HINGLISH else f"`{det}`"
        lines.append(
            f"| {name} | {sc.tp}/{sc.positives} ({sc.recall:.0%}) | "
            f"{sc.tp}/{sc.tp + sc.fp} ({sc.precision:.0%}) | {missed} | {false_hits} |"
        )
    lines += [
        "",
        "A positive is found when the field's own finding comes from the expected detector, at "
        "any confidence. Misses are named as `name pool:syntax form` "
        "(for example `hinglish:zod`). A false hit is any finding "
        "on a negative field. The field-name pools and the lexicon were written by the same "
        "people, so these are upper bounds; the two known false positives come from a real "
        "codebase and stay in the corpus until the lexicon handles them.",
    ]
    return "\n".join(lines)
