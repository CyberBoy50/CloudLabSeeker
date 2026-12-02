"""Vulnerable LOCAL simulated account seeds for CloudLabSeeker labs.

Every seed is invented lab data. No real bucket, user, key or secret
from any real account is used. Key IDs are clearly fake LABKEY labels.
"""
from __future__ import annotations

from .model import (
    AccessKey,
    AccountState,
    Bucket,
    Instance,
    PasswordPolicy,
    Policy,
    PolicyStatement,
    SecurityGroupRule,
    User,
)

STRONG_PASSWORD_POLICY = PasswordPolicy(
    min_length=14,
    require_uppercase=True,
    require_lowercase=True,
    require_numbers=True,
    require_symbols=True,
    max_age_days=90,
)

WEAK_PASSWORD_POLICY = PasswordPolicy(
    min_length=6,
    require_uppercase=False,
    require_lowercase=False,
    require_numbers=False,
    require_symbols=False,
    max_age_days=0,
)


def _lab_bucket() -> Bucket:
    return Bucket(
        name="student-data-lab",
        public_read=True,
        public_write=True,
        acl="public-read-write",
        block_public_access=False,
        encryption=False,
        versioning=False,
        logging=False,
        policy_allows_public_principal=True,
        sensitive=True,
        objects=["grades-2026.csv", "id-scans/student-001.txt", "notes.txt"],
    )


def _lab_policy_wildcard() -> Policy:
    return Policy(
        name="LabDevPolicy",
        statements=[
            PolicyStatement(effect="Allow", actions=["*"], resources=["*"]),
        ],
    )


def _lab_user() -> User:
    return User(
        name="lab-dev",
        policies=["LabDevPolicy"],
        mfa_enabled=False,
        console_access=True,
        access_keys=[AccessKey(key_id="LABKEY-OLD-001", age_days=240, active=True)],
    )


def _lab_instance() -> Instance:
    return Instance(
        instance_id="i-lab001",
        name="lab-web",
        metadata_http_tokens="optional",
        metadata_hop_limit=5,
        public_ip=True,
        user_data="#!/bin/bash\nexport APP_SECRET=lab-only-fake-value\nexport DB_PASSWORD=lab-only-fake-value\n",
        security_group_rules=[
            SecurityGroupRule(port=22, cidr="0.0.0.0/0"),
            SecurityGroupRule(port=80, cidr="0.0.0.0/0"),
            SecurityGroupRule(port=3389, cidr="0.0.0.0/0"),
        ],
    )


def seed_lab1_s3() -> AccountState:
    """Lab 1: public S3 bucket — find and fix it."""
    return AccountState(
        account_alias="cloudlab-local",
        lab_id="lab1-s3",
        buckets={"student-data-lab": _lab_bucket()},
        policies={},
        users={},
        instances={},
        cloudtrail_enabled=True,
        root_mfa_enabled=True,
        password_policy=STRONG_PASSWORD_POLICY,
    )


def seed_lab2_iam() -> AccountState:
    """Lab 2: over-privileged IAM policy — least-privilege rewrite."""
    return AccountState(
        account_alias="cloudlab-local",
        lab_id="lab2-iam",
        buckets={
            "student-data-lab": Bucket(
                name="student-data-lab",
                public_read=False,
                public_write=False,
                acl="private",
                block_public_access=True,
                encryption=True,
                versioning=True,
                logging=True,
                sensitive=True,
                objects=["grades-2026.csv"],
            )
        },
        policies={"LabDevPolicy": _lab_policy_wildcard()},
        users={"lab-dev": _lab_user()},
        instances={},
        cloudtrail_enabled=True,
        root_mfa_enabled=True,
        password_policy=STRONG_PASSWORD_POLICY,
    )


def seed_lab3_metadata() -> AccountState:
    """Lab 3: exposed metadata-style mistakes in a safe local copy."""
    return AccountState(
        account_alias="cloudlab-local",
        lab_id="lab3-metadata",
        buckets={},
        policies={},
        users={},
        instances={"i-lab001": _lab_instance()},
        cloudtrail_enabled=True,
        root_mfa_enabled=True,
        password_policy=STRONG_PASSWORD_POLICY,
    )


def seed_scenario_full() -> AccountState:
    """Scenario pack: one vulnerable simulated account, many misconfigurations."""
    backup = Bucket(
        name="backup-archive-lab",
        public_read=True,
        public_write=False,
        acl="public-read",
        block_public_access=False,
        encryption=False,
        versioning=False,
        logging=False,
        policy_allows_public_principal=True,
        sensitive=True,
        objects=["backup-2026-01.tar"],
    )
    admin_policy = Policy(
        name="AdministratorAccess",
        managed_admin=True,
        statements=[PolicyStatement(effect="Allow", actions=["*"], resources=["*"])],
    )
    intern = User(
        name="lab-intern",
        policies=["AdministratorAccess"],
        mfa_enabled=False,
        console_access=True,
        access_keys=[AccessKey(key_id="LABKEY-INTERN-001", age_days=180, active=True)],
    )
    return AccountState(
        account_alias="cloudlab-local",
        lab_id="scenario-full",
        buckets={"student-data-lab": _lab_bucket(), "backup-archive-lab": backup},
        policies={"LabDevPolicy": _lab_policy_wildcard(), "AdministratorAccess": admin_policy},
        users={"lab-dev": _lab_user(), "lab-intern": intern},
        instances={"i-lab001": _lab_instance()},
        cloudtrail_enabled=False,
        root_mfa_enabled=False,
        password_policy=WEAK_PASSWORD_POLICY,
    )


def seed_clean() -> AccountState:
    """A correctly configured simulated account. Used to prove the grader can pass."""
    bucket = Bucket(
        name="student-data-lab",
        public_read=False,
        public_write=False,
        acl="private",
        block_public_access=True,
        encryption=True,
        versioning=True,
        logging=True,
        policy_allows_public_principal=False,
        sensitive=True,
        objects=["grades-2026.csv"],
    )
    policy = Policy(
        name="LabDevPolicy",
        statements=[
            PolicyStatement(
                effect="Allow",
                actions=["s3:GetObject", "s3:ListBucket"],
                resources=[
                    "arn:aws:s3:::student-data-lab",
                    "arn:aws:s3:::student-data-lab/*",
                ],
            )
        ],
    )
    user = User(
        name="lab-dev",
        policies=["LabDevPolicy"],
        mfa_enabled=True,
        console_access=True,
        access_keys=[AccessKey(key_id="LABKEY-NEW-001", age_days=5, active=True)],
    )
    instance = Instance(
        instance_id="i-lab001",
        name="lab-web",
        metadata_http_tokens="required",
        metadata_hop_limit=1,
        public_ip=False,
        user_data="#!/bin/bash\nsystemctl start lab-app\n",
        security_group_rules=[SecurityGroupRule(port=443, cidr="10.0.0.0/8")],
    )
    return AccountState(
        account_alias="cloudlab-local",
        lab_id="clean",
        buckets={"student-data-lab": bucket},
        policies={"LabDevPolicy": policy},
        users={"lab-dev": user},
        instances={"i-lab001": instance},
        cloudtrail_enabled=True,
        root_mfa_enabled=True,
        password_policy=STRONG_PASSWORD_POLICY,
    )


SEEDS = {
    "lab1-s3": seed_lab1_s3,
    "lab2-iam": seed_lab2_iam,
    "lab3-metadata": seed_lab3_metadata,
    "scenario-full": seed_scenario_full,
    "clean": seed_clean,
}


def seed_for(lab_id: str) -> AccountState:
    if lab_id not in SEEDS:
        raise ValueError(f"unknown lab/scenario: {lab_id}. Known: {', '.join(sorted(SEEDS))}")
    return SEEDS[lab_id]()
