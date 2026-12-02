"""Simulated local cloud account model for CloudLabSeeker.

Self-contained in-code data model. No AWS account, no network, no
credentials. Everything lives in plain dataclasses that serialise to
JSON so a student can seed, inspect, fix and grade a lab entirely
offline on their own machine.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


@dataclass
class Bucket:
    name: str
    public_read: bool = False
    public_write: bool = False
    acl: str = "private"  # private | public-read | public-read-write
    block_public_access: bool = True
    encryption: bool = True
    versioning: bool = False
    logging: bool = False
    policy_allows_public_principal: bool = False
    sensitive: bool = False
    objects: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Bucket":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass
class PolicyStatement:
    effect: str = "Allow"
    actions: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    principal_public: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PolicyStatement":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass
class Policy:
    name: str
    statements: list[PolicyStatement] = field(default_factory=list)
    managed_admin: bool = False  # True simulates AdministratorAccess-style policy

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "managed_admin": self.managed_admin,
            "statements": [s.to_dict() for s in self.statements],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        return cls(
            name=data["name"],
            managed_admin=bool(data.get("managed_admin", False)),
            statements=[PolicyStatement.from_dict(s) for s in data.get("statements", [])],
        )

    def all_actions(self) -> list[str]:
        out: list[str] = []
        for stmt in self.statements:
            if stmt.effect.lower() == "allow":
                out.extend(stmt.actions)
        return out

    def all_resources(self) -> list[str]:
        out: list[str] = []
        for stmt in self.statements:
            if stmt.effect.lower() == "allow":
                out.extend(stmt.resources)
        return out


@dataclass
class AccessKey:
    key_id: str
    age_days: int = 0
    active: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AccessKey":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass
class User:
    name: str
    policies: list[str] = field(default_factory=list)
    mfa_enabled: bool = False
    console_access: bool = True
    access_keys: list[AccessKey] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "policies": list(self.policies),
            "mfa_enabled": self.mfa_enabled,
            "console_access": self.console_access,
            "access_keys": [k.to_dict() for k in self.access_keys],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "User":
        return cls(
            name=data["name"],
            policies=list(data.get("policies", [])),
            mfa_enabled=bool(data.get("mfa_enabled", False)),
            console_access=bool(data.get("console_access", True)),
            access_keys=[AccessKey.from_dict(k) for k in data.get("access_keys", [])],
        )


@dataclass
class SecurityGroupRule:
    port: int
    cidr: str = "10.0.0.0/8"
    protocol: str = "tcp"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityGroupRule":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass
class Instance:
    instance_id: str
    name: str = ""
    metadata_http_tokens: str = "required"  # required = IMDSv2 only, optional = IMDSv1 allowed
    metadata_hop_limit: int = 1
    public_ip: bool = False
    user_data: str = ""
    security_group_rules: list[SecurityGroupRule] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "name": self.name,
            "metadata_http_tokens": self.metadata_http_tokens,
            "metadata_hop_limit": self.metadata_hop_limit,
            "public_ip": self.public_ip,
            "user_data": self.user_data,
            "security_group_rules": [r.to_dict() for r in self.security_group_rules],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Instance":
        return cls(
            instance_id=data["instance_id"],
            name=data.get("name", ""),
            metadata_http_tokens=data.get("metadata_http_tokens", "required"),
            metadata_hop_limit=int(data.get("metadata_hop_limit", 1)),
            public_ip=bool(data.get("public_ip", False)),
            user_data=data.get("user_data", ""),
            security_group_rules=[
                SecurityGroupRule.from_dict(r) for r in data.get("security_group_rules", [])
            ],
        )

    def has_secret_in_user_data(self) -> bool:
        text = (self.user_data or "").lower()
        markers = ("password", "secret", "api_key", "apikey", "aws_secret", "token=", "passwd")
        return any(m in text for m in markers)


@dataclass
class PasswordPolicy:
    min_length: int = 8
    require_uppercase: bool = False
    require_lowercase: bool = False
    require_numbers: bool = False
    require_symbols: bool = False
    max_age_days: int = 0  # 0 = never expires

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PasswordPolicy":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


@dataclass
class AccountState:
    """One simulated local account. The whole lab lives here."""

    account_alias: str = "cloudlab-local"
    buckets: dict[str, Bucket] = field(default_factory=dict)
    policies: dict[str, Policy] = field(default_factory=dict)
    users: dict[str, User] = field(default_factory=dict)
    instances: dict[str, Instance] = field(default_factory=dict)
    cloudtrail_enabled: bool = True
    root_mfa_enabled: bool = True
    password_policy: PasswordPolicy = field(default_factory=PasswordPolicy)
    lab_id: str = ""

    # -- serialisation -------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "account_alias": self.account_alias,
            "lab_id": self.lab_id,
            "cloudtrail_enabled": self.cloudtrail_enabled,
            "root_mfa_enabled": self.root_mfa_enabled,
            "password_policy": self.password_policy.to_dict(),
            "buckets": {k: v.to_dict() for k, v in sorted(self.buckets.items())},
            "policies": {k: v.to_dict() for k, v in sorted(self.policies.items())},
            "users": {k: v.to_dict() for k, v in sorted(self.users.items())},
            "instances": {k: v.to_dict() for k, v in sorted(self.instances.items())},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AccountState":
        return cls(
            account_alias=data.get("account_alias", "cloudlab-local"),
            lab_id=data.get("lab_id", ""),
            cloudtrail_enabled=bool(data.get("cloudtrail_enabled", True)),
            root_mfa_enabled=bool(data.get("root_mfa_enabled", True)),
            password_policy=PasswordPolicy.from_dict(data.get("password_policy", {})),
            buckets={k: Bucket.from_dict(v) for k, v in data.get("buckets", {}).items()},
            policies={k: Policy.from_dict(v) for k, v in data.get("policies", {}).items()},
            users={k: User.from_dict(v) for k, v in data.get("users", {}).items()},
            instances={k: Instance.from_dict(v) for k, v in data.get("instances", {}).items()},
        )

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "AccountState":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    # -- helpers --------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        return {
            "account_alias": self.account_alias,
            "lab_id": self.lab_id,
            "buckets": sorted(self.buckets),
            "policies": sorted(self.policies),
            "users": sorted(self.users),
            "instances": sorted(self.instances),
            "cloudtrail_enabled": self.cloudtrail_enabled,
            "root_mfa_enabled": self.root_mfa_enabled,
        }
