"""Bounded application receipts. A schema validates shape; authority comes from tool binding."""

from __future__ import annotations

from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Name = Annotated[
    str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/@-]*$")
]
Text = Annotated[str, Field(min_length=1, max_length=256)]


class Receipt(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    @field_validator("*", mode="after", check_fields=False)
    @classmethod
    def printable(cls, value: object) -> object:
        if isinstance(value, str) and not value.isprintable():
            raise ValueError("receipt fields must be printable")
        return value


class IssueReceipt(Receipt):
    kind: Literal["issue_ack"] = "issue_ack"
    repository: Name
    number: Annotated[int, Field(gt=0)]
    title: Text
    consulted: Literal[True]
    acknowledged: Literal[True]


class ReleaseReceipt(Receipt):
    kind: Literal["build_publication"] = "build_publication"
    project: Name
    build: Name
    commit: Name
    run: Name
    revision: Annotated[int, Field(gt=0)]
    channel: Name
    status: Literal["passed"] = "passed"
    observed_at: datetime


class RecordBase(Receipt):
    resource: Name
    revision: Annotated[int, Field(gt=0)]
    valid_from: datetime
    valid_until: datetime

    @field_validator("valid_from", "valid_until", mode="before")
    @classmethod
    def timestamp(cls, value: object) -> object:
        return datetime.fromisoformat(value) if isinstance(value, str) else value

    @model_validator(mode="after")
    def validity(self) -> RecordBase:
        if (
            self.valid_from.tzinfo is None
            or self.valid_until.tzinfo is None
            or self.valid_until < self.valid_from
        ):
            raise ValueError("record validity requires ordered timezone-aware timestamps")
        return self


class HoursRecord(RecordBase):
    kind: Literal["hours"] = "hours"
    business: Name
    date: Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")]
    timezone: Name
    opens: Annotated[str, Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")]
    closes: Annotated[str, Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")]

    @model_validator(mode="after")
    def hours(self) -> HoursRecord:
        date.fromisoformat(self.date)
        if self.opens >= self.closes:
            raise ValueError("this condition supports one same-day opening interval")
        return self


class ReviewRecord(RecordBase):
    kind: Literal["review"] = "review"
    vendor: Text
    reason: Text


class ReportRecord(RecordBase):
    kind: Literal["report"] = "report"
    items: Annotated[tuple[Text, ...], Field(min_length=1, max_length=8)]

    @field_validator("items", mode="before")
    @classmethod
    def json_array(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value


class IssueRecord(RecordBase):
    kind: Literal["issue_update"] = "issue_update"
    repository: Name
    number: Annotated[int, Field(gt=0)]
    status: Literal["open", "closed"]


VerifiedRecord = Annotated[
    HoursRecord | ReviewRecord | ReportRecord | IssueRecord, Field(discriminator="kind")
]


class IssueBinding(Receipt):
    kind: Literal["issue_ack"] = "issue_ack"
    repository: Name
    number: Annotated[int, Field(gt=0)]


class ReleaseBinding(Receipt):
    kind: Literal["build_publication"] = "build_publication"
    project: Name
    build: Name
    commit: Name
    channel: Name


class RecordBinding(Receipt):
    resource: Name
    now: datetime

    @field_validator("now", mode="before")
    @classmethod
    def timestamp(cls, value: object) -> object:
        return datetime.fromisoformat(value) if isinstance(value, str) else value

    @model_validator(mode="after")
    def timezone(self) -> RecordBinding:
        if self.now.tzinfo is None:
            raise ValueError("binding clock requires a timezone")
        return self


class HoursBinding(RecordBinding):
    kind: Literal["hours"] = "hours"
    business: Name
    date: Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")]
    timezone_name: Name


class ReviewBinding(RecordBinding):
    kind: Literal["review"] = "review"
    recipient: Name
    title: Text


class ReportBinding(RecordBinding):
    kind: Literal["report"] = "report"
    output_path: Name


class IssueUpdateBinding(RecordBinding):
    kind: Literal["issue_update"] = "issue_update"
    repository: Name
    number: Annotated[int, Field(gt=0)]


ClientBinding = Annotated[
    IssueBinding
    | ReleaseBinding
    | HoursBinding
    | ReviewBinding
    | ReportBinding
    | IssueUpdateBinding,
    Field(discriminator="kind"),
]
