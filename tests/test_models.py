"""Model parsers: Python (ast), JavaScript/TypeScript (tokenizer) and Sanity."""

from pathlib import Path

from dpdp_scan.engine import scan_path
from dpdp_scan.model import Category, Confidence
from dpdp_scan.schema import classify_file, is_model_file, schema_kind
from dpdp_scan.schema.jsts import parse_sanity, parse_ts, tokenize
from dpdp_scan.schema.pymodels import parse_python
from dpdp_scan.walker import WalkOptions


def locs(fields) -> set[str]:
    return {f.locator for f in fields}


# ---- Python ----------------------------------------------------------------

DJANGO = """
from django.db import models

class Customer(models.Model):
    full_name = models.CharField(max_length=200)
    aadhaar_no = models.CharField(max_length=12)
    email = models.EmailField()
    city = models.ForeignKey("City", on_delete=models.CASCADE)
    _cache = models.CharField(max_length=5)
    objects = CustomerManager()

    class Meta:
        ordering = ["full_name"]

    def __str__(self):
        mobile = "not a field"
        return self.full_name
"""

SQLALCHEMY = """
from sqlalchemy import Column, String, Table
from sqlalchemy.orm import Mapped, mapped_column

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    pan_number = Column(String(10))
    phone: Mapped[str] = mapped_column(String(15))
    dob: Mapped[date]
    created: ClassVar[int] = 0

addresses = Table(
    "addresses",
    metadata,
    Column("id", Integer),
    Column("pincode", String(6)),
)
"""

PYDANTIC_DATACLASS = '''
from dataclasses import dataclass
from typing import TypedDict
from pydantic import BaseModel, Field

class KycRequest(BaseModel):
    """docstring"""
    pan: str
    date_of_birth: date = Field(...)
    model_config = ConfigDict(frozen=True)

@dataclass(frozen=True)
class Applicant:
    mobile_no: str
    upi_id: str | None = None

class Payload(TypedDict):
    ifsc: str

class Plain:
    aadhaar: str  # an annotation in an ordinary class is not a declared field
'''


def test_django_fields_are_field_calls_only() -> None:
    got = locs(parse_python(DJANGO))
    assert got == {"Customer.full_name", "Customer.aadhaar_no", "Customer.email", "Customer.city"}
    lines = {f.name: f.line for f in parse_python(DJANGO)}
    assert lines["aadhaar_no"] == 6


def test_sqlalchemy_declarative_mapped_and_core_table() -> None:
    got = locs(parse_python(SQLALCHEMY))
    assert got == {
        "User.id",
        "User.pan_number",
        "User.phone",
        "User.dob",
        "addresses.id",
        "addresses.pincode",
    }


def test_pydantic_dataclass_typeddict_but_not_plain_classes() -> None:
    got = locs(parse_python(PYDANTIC_DATACLASS))
    assert got == {
        "KycRequest.pan",
        "KycRequest.date_of_birth",
        "Applicant.mobile_no",
        "Applicant.upi_id",
        "Payload.ifsc",
    }


def test_python_that_does_not_parse_yields_nothing() -> None:
    assert parse_python("class (:\n") == []
    assert parse_python('x = "\\d"\nclass A(BaseModel):\n    pan: str\n') != []


# ---- TypeScript / JavaScript -------------------------------------------------

TYPEORM = """
import { Entity, Column, PrimaryGeneratedColumn } from 'typeorm';

@Entity({ name: 'customers' })
export class Customer {
  @PrimaryGeneratedColumn('uuid') id!: string;

  @Column({ type: 'varchar', length: 12 })
  aadhaarNumber!: string;

  @Column() email: string;

  @Column({ nullable: true })
  private readonly dateOfBirth?: Date;

  notDecorated = 'still a field: the class is an @Entity';

  constructor(private readonly mobile: string) {}

  fullName(): string {
    const pan: string = 'local variable';
    return `${this.email}`;
  }
}

export class CustomerService {
  @Inject() repo: Repo;
  cache = new Map();
  phone: string;
}
"""

DTO = """
import { ApiProperty } from '@nestjs/swagger';
import { IsEmail, IsString } from 'class-validator';

export class SignupDto {
  @ApiProperty({ description: 'Email, e.g. a@b.in' })
  @IsEmail()
  email!: string;

  @IsString() @MinLength(10)
  mobileNo!: string;

  referral?: string; // undecorated, outside a model file
}
"""

INTERFACES = """
// interface Fake { aadhaar: string }  (a comment)
export interface UserProfile extends Base<{ id: string }> {
  readonly id: string;
  email?: string,
  'phone_no': string
  address: {
    line1: string;
    pincode: string;
  };
  update(input: Partial<UserProfile>): void;
  [key: string]: unknown;
}

export type Kyc<T = string> = {
  pan: T;
  status:
    | 'pending'
    | 'verified';
};

export type Alias = UserProfile;
const s = "interface Nope { gstin: string }";
const re = /{ aadhaar: x }/g;
"""

MONGOOSE = """
const mongoose = require('mongoose');

const customerSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: String,
  address: {
    city: String,
    pincode: { type: String },
  },
  documents: [{ kind: String, number: String }],
});

export const Order = model('Order', new Schema<IOrder>({ upiId: String }));
"""

ZOD = """
import { z } from 'zod';

export const SignupSchema = z.object({
  email: z.string().email(),
  phone: z.string().regex(/^[6-9]\\d{9}$/),
  address: z.object({
    pincode: z.string().length(6),
  }).optional(),
  ...Base.shape,
});

export const signupForm: z.ZodType<Signup> = z.strictObject({ dob: z.date() });
"""

SANITY = """
import { defineType, defineField, defineArrayMember } from 'sanity';

export const lead = defineType({
  name: 'lead',
  title: 'Leads',
  type: 'document',
  fields: [
    defineField({
      name: 'email',
      title: 'Email',
      type: 'string',
      validation: (Rule) => Rule.required().email(),
    }),
    { name: 'phone', type: 'string' },
    defineField({
      name: 'address',
      type: 'object',
      fields: [
        defineField({ name: 'pincode', type: 'string' }),
      ],
    }),
    defineField({
      name: 'contacts',
      type: 'array',
      of: [defineArrayMember({ type: 'object', fields: [{ name: 'mobile', type: 'string' }] })],
    }),
  ],
  preview: { select: { title: 'email' } },
});
"""


def test_tokenizer_skips_comments_strings_templates_and_regexes() -> None:
    toks = tokenize("a /* b */ // c\n'd' `e ${f + `g`} h` = /i}/g / 2\nj")
    assert [(t.kind, t.value) for t in toks] == [
        ("id", "a"),
        ("str", "d"),
        ("tmpl", ""),
        ("p", "="),
        ("p", "/"),
        ("num", "2"),
        ("id", "j"),
    ]
    assert toks[-1].line == 3


def test_typeorm_entity_takes_every_property_but_not_methods_or_locals() -> None:
    got = locs(parse_ts(TYPEORM))
    assert got == {
        "Customer.id",
        "Customer.aadhaarNumber",
        "Customer.email",
        "Customer.dateOfBirth",
        "Customer.notDecorated",
    }
    lines = {f.name: f.line for f in parse_ts(TYPEORM)}
    assert lines["aadhaarNumber"] == 9 and lines["email"] == 11


def test_dto_takes_decorated_properties_and_all_in_a_model_file() -> None:
    assert locs(parse_ts(DTO)) == {"SignupDto.email", "SignupDto.mobileNo"}
    assert "SignupDto.referral" in locs(parse_ts(DTO, model_file=True))


def test_interfaces_and_type_literals_only_in_model_files() -> None:
    assert parse_ts(INTERFACES) == []
    got = locs(parse_ts(INTERFACES, model_file=True))
    assert got == {
        "UserProfile.id",
        "UserProfile.email",
        "UserProfile.phone_no",
        "UserProfile.address",
        "UserProfile.address.line1",
        "UserProfile.address.pincode",
        "Kyc.pan",
        "Kyc.status",
    }


def test_mongoose_schema_nested_objects_and_subdocuments() -> None:
    got = locs(parse_ts(MONGOOSE))
    assert got == {
        "customer.name",
        "customer.email",
        "customer.address",
        "customer.address.city",
        "customer.address.pincode",
        "customer.documents",
        "customer.documents.kind",
        "customer.documents.number",
        "schema.upiId",
    }


def test_zod_objects_nested_once_each() -> None:
    fields = parse_ts(ZOD)
    assert locs(fields) == {
        "Signup.email",
        "Signup.phone",
        "Signup.address",
        "Signup.address.pincode",
        "signupForm.dob",
    }
    assert len(fields) == 5  # the nested z.object is not reported twice


def test_sanity_define_type_fields_nested_and_array_members() -> None:
    fields = parse_sanity(SANITY)
    assert locs(fields) == {
        "lead.email",
        "lead.phone",
        "lead.address",
        "lead.address.pincode",
        "lead.contacts",
        "lead.contacts.mobile",
    }
    assert {f.name: f.line for f in fields}["email"] == 10


# ---- routing and findings ----------------------------------------------------


def test_is_model_file() -> None:
    for path in (
        "src/models/user.ts",
        "apps/api/src/modules/auth/dto/verify.dto.ts",
        "src/user.entity.ts",
        "packages/types/src/index.ts",
        "src/schemas/customer.js",
    ):
        assert is_model_file(path), path
    for path in ("src/components/Profile.tsx", "src/prototype.ts", "lib/api.ts"):
        assert not is_model_file(path), path


def test_schema_kind_sniffs_code_files() -> None:
    assert schema_kind("app/models.py") is None  # code needs its text
    assert schema_kind("app/models.py", DJANGO) == "python"
    assert schema_kind("app/util.py", "def f():\n    return 1\n") is None
    assert schema_kind("sanity/schemas/lead.ts", SANITY) == "sanity"
    assert schema_kind("src/customer.ts", TYPEORM) == "ts"
    assert schema_kind("src/user.model.ts", "export const x = 1;") == "ts"
    assert schema_kind("src/components/Profile.tsx", "export function P() {}") is None


def test_classify_file_new_detector_ids_and_categories() -> None:
    by_loc = {f.locator: f for f in classify_file(TYPEORM, "src/customer.entity.ts")}
    assert by_loc["Customer.aadhaarNumber"].detector_id == "schema_ts"
    assert by_loc["Customer.aadhaarNumber"].confidence == Confidence.HIGH
    assert by_loc["Customer.dateOfBirth"].category == Category.AGE_DOB
    assert "Customer.notDecorated" not in by_loc  # parsed, but not personal data
    sanity = {f.locator: f for f in classify_file(SANITY, "sanity/schemas/lead.ts")}
    assert sanity["lead.email"].detector_id == "schema_sanity"
    py = {f.locator: f for f in classify_file(DJANGO, "crm/models.py")}
    assert py["Customer.full_name"].detector_id == "schema_python"
    assert py["Customer.full_name"].category == Category.IDENTITY


def test_scan_path_picks_up_model_files(tmp_path: Path) -> None:
    (tmp_path / "models.py").write_text(DJANGO, encoding="utf-8")
    (tmp_path / "dto").mkdir()
    (tmp_path / "dto" / "signup.dto.ts").write_text(DTO, encoding="utf-8")
    (tmp_path / "Profile.tsx").write_text(INTERFACES, encoding="utf-8")  # not a model file
    inv = scan_path(tmp_path, walk_options=WalkOptions(use_git=False), rules=False).inventory
    assert inv.by_detector["schema_python"] == 4  # full_name, aadhaar_no, email, city
    assert inv.by_detector["schema_ts"] == 2  # email, mobileNo (referral is not personal data)
    assert not any(f.path == "Profile.tsx" for f in inv.findings)
