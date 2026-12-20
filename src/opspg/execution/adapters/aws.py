from __future__ import annotations
import re
from typing import Any, Dict
from pydantic import BaseModel, Field, field_validator

SAFE_AWS_ID = re.compile(r"^[a-zA-Z0-9_-]+$")


def _validate_aws_ident(v: str) -> str:
    if not SAFE_AWS_ID.match(v):
        raise ValueError(f"Invalid AWS identifier: '{v}'")
    return v


class CheckRdsCpuInput(BaseModel):
    db_instance_id: str = Field(default="orders-db")

    @field_validator("db_instance_id")
    @classmethod
    def check_id(cls, v: str) -> str:
        return _validate_aws_ident(v)


class Ec2RebootInput(BaseModel):
    instance_id: str = Field(default="i-0abc123def456")

    @field_validator("instance_id")
    @classmethod
    def check_id(cls, v: str) -> str:
        return _validate_aws_ident(v)


class AwsAdapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Dict[str, Any]]] = []

    def check_rds_cpu(self, args: CheckRdsCpuInput) -> Dict[str, Any]:
        self.calls.append(("aws.check_rds_cpu", args.model_dump()))
        return {"db_instance_id": args.db_instance_id, "status": "checked"}

    def ec2_reboot(self, args: Ec2RebootInput) -> Dict[str, Any]:
        self.calls.append(("aws.ec2_reboot", args.model_dump()))
        return {"instance_id": args.instance_id, "status": "rebooting"}
