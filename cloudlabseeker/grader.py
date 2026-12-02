"""Numbered grading checks for CloudLabSeeker (CL-001 .. CL-022).

Each check returns pass/fail plus evidence taken from the simulated
state, so a student sees exactly which bucket, policy, user or
instance caused a failure and why.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .model import AccountState

ADMIN_PORTS = {22, 3389}
WRITE_HINTS = ("put", "delete", "create", "update", "write", "*")


@dataclass
class CheckResult:
    check_id: str
    title: str
    passed: bool
    evidence: str
    severity: str = "high"
    labs: tuple[str, ...] = ()
    ceh_topic: str = ""

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "passed": self.passed,
            "evidence": self.evidence,
            "severity": self.severity,
            "labs": list(self.labs),
            "ceh_topic": self.ceh_topic,
        }


@dataclass
class Check:
    check_id: str
    title: str
    severity: str
    labs: tuple[str, ...]
    ceh_topic: str
    run: Callable[[AccountState], tuple[bool, str]]


def _names(items: list[str]) -> str:
    return ", ".join(items) if items else "none"


def _cl001(state: AccountState) -> tuple[bool, str]:
    bad = [b.name for b in state.buckets.values() if b.public_read or b.acl in ("public-read", "public-read-write")]
    return (not bad, f"buckets with public read: {_names(bad)}")


def _cl002(state: AccountState) -> tuple[bool, str]:
    bad = [b.name for b in state.buckets.values() if b.public_write or b.acl == "public-read-write"]
    return (not bad, f"buckets with public write: {_names(bad)}")


def _cl003(state: AccountState) -> tuple[bool, str]:
    bad = [b.name for b in state.buckets.values() if not b.block_public_access]
    return (not bad, f"buckets without Block Public Access: {_names(bad)}")


def _cl004(state: AccountState) -> tuple[bool, str]:
    bad = [b.name for b in state.buckets.values() if not b.encryption]
    return (not bad, f"buckets without encryption at rest: {_names(bad)}")


def _cl005(state: AccountState) -> tuple[bool, str]:
    bad = [b.name for b in state.buckets.values() if b.sensitive and not b.versioning]
    return (not bad, f"sensitive buckets without versioning: {_names(bad)}")


def _cl006(state: AccountState) -> tuple[bool, str]:
    bad = [b.name for b in state.buckets.values() if not b.logging]
    return (not bad, f"buckets without access logging: {_names(bad)}")


def _customer_policies(state: AccountState):
    # AWS-managed policies (e.g. AdministratorAccess) exist in every real
    # account; their mere existence is not a finding. CL-014 grades
    # attaching them. CL-007..CL-009 grade customer-written policies.
    return [p for p in state.policies.values() if not p.managed_admin]


def _cl007(state: AccountState) -> tuple[bool, str]:
    bad = [p.name for p in _customer_policies(state) if "*" in p.all_actions()]
    return (not bad, f"customer policies granting Action '*': {_names(bad)} (AWS-managed policies graded by CL-014)")


def _cl008(state: AccountState) -> tuple[bool, str]:
    bad: list[str] = []
    for p in _customer_policies(state):
        if "*" not in p.all_resources():
            continue
        actions = [a.lower() for a in p.all_actions()]
        if any(any(h in a for h in WRITE_HINTS) for a in actions):
            bad.append(p.name)
    return (not bad, f"policies granting write actions on Resource '*': {_names(bad)}")


def _cl009(state: AccountState) -> tuple[bool, str]:
    bad: list[str] = []
    for p in _customer_policies(state):
        for a in p.all_actions():
            low = a.lower()
            if low in ("iam:*", "s3:*", "ec2:*", "sts:*") or low == "*:*":
                bad.append(f"{p.name}:{a}")
    return (not bad, f"service-wide wildcard grants: {_names(bad)}")


def _cl010(state: AccountState) -> tuple[bool, str]:
    """Least privilege for the lab-dev task: read the student-data-lab bucket only."""
    policy = state.policies.get("LabDevPolicy")
    if policy is None:
        return (True, "LabDevPolicy not present in this lab; check not applicable and counted as pass")
    allowed_actions = {"s3:getobject", "s3:listbucket"}
    allowed_prefix = "arn:aws:s3:::student-data-lab"
    actions = {a.lower() for a in policy.all_actions()}
    resources = policy.all_resources()
    extra_actions = sorted(actions - allowed_actions)
    bad_resources = [r for r in resources if not r.startswith(allowed_prefix)]
    ok = not extra_actions and not bad_resources and bool(actions)
    evidence = (
        f"LabDevPolicy actions={sorted(actions)} resources={resources} "
        f"extra_actions={extra_actions} out_of_scope_resources={bad_resources}"
    )
    return (ok, evidence)


def _cl011(state: AccountState) -> tuple[bool, str]:
    bad = [u.name for u in state.users.values() if u.console_access and not u.mfa_enabled]
    return (not bad, f"console users without MFA: {_names(bad)}")


def _cl012(state: AccountState) -> tuple[bool, str]:
    return (state.root_mfa_enabled, f"root_mfa_enabled={state.root_mfa_enabled}")


def _cl013(state: AccountState) -> tuple[bool, str]:
    bad: list[str] = []
    for u in state.users.values():
        for k in u.access_keys:
            if k.active and k.age_days > 90:
                bad.append(f"{u.name}/{k.key_id} ({k.age_days}d)")
    return (not bad, f"active access keys older than 90 days: {_names(bad)}")


def _cl014(state: AccountState) -> tuple[bool, str]:
    bad: list[str] = []
    for u in state.users.values():
        for pname in u.policies:
            p = state.policies.get(pname)
            if p is not None and (p.managed_admin or pname == "AdministratorAccess"):
                bad.append(f"{u.name}->{pname}")
    return (not bad, f"users directly attached to admin policy: {_names(bad)}")


def _cl015(state: AccountState) -> tuple[bool, str]:
    bad = [i.instance_id for i in state.instances.values() if i.metadata_http_tokens != "required"]
    return (not bad, f"instances not requiring IMDSv2 (http_tokens != required): {_names(bad)}")


def _cl016(state: AccountState) -> tuple[bool, str]:
    bad = [f"{i.instance_id} hop={i.metadata_hop_limit}" for i in state.instances.values() if i.metadata_hop_limit != 1]
    return (not bad, f"instances with metadata hop limit != 1: {_names(bad)}")


def _cl017(state: AccountState) -> tuple[bool, str]:
    bad = [i.instance_id for i in state.instances.values() if i.has_secret_in_user_data()]
    return (not bad, f"instances with secret-like values in user_data: {_names(bad)}")


def _cl018(state: AccountState) -> tuple[bool, str]:
    bad: list[str] = []
    for i in state.instances.values():
        for r in i.security_group_rules:
            if r.port in ADMIN_PORTS and r.cidr in ("0.0.0.0/0", "::/0"):
                bad.append(f"{i.instance_id} port {r.port} from {r.cidr}")
    return (not bad, f"admin ports open to the internet: {_names(bad)}")


def _cl019(state: AccountState) -> tuple[bool, str]:
    return (state.cloudtrail_enabled, f"cloudtrail_enabled={state.cloudtrail_enabled}")


def _cl020(state: AccountState) -> tuple[bool, str]:
    pp = state.password_policy
    ok = (
        pp.min_length >= 14
        and pp.require_uppercase
        and pp.require_lowercase
        and pp.require_numbers
        and pp.require_symbols
    )
    evidence = (
        f"min_length={pp.min_length} upper={pp.require_uppercase} lower={pp.require_lowercase} "
        f"numbers={pp.require_numbers} symbols={pp.require_symbols} max_age_days={pp.max_age_days}"
    )
    return (ok, evidence)


def _cl021(state: AccountState) -> tuple[bool, str]:
    bad: list[str] = []
    for i in state.instances.values():
        if not i.public_ip:
            continue
        open_rules = [r for r in i.security_group_rules if r.cidr in ("0.0.0.0/0", "::/0")]
        if open_rules:
            ports = ",".join(str(r.port) for r in open_rules)
            bad.append(f"{i.instance_id} public_ip with internet-open ports {ports}")
    return (not bad, f"public instances with internet-open rules: {_names(bad)}")


def _cl022(state: AccountState) -> tuple[bool, str]:
    bad = [b.name for b in state.buckets.values() if b.policy_allows_public_principal]
    return (not bad, f"bucket policies allowing a public principal: {_names(bad)}")


CHECKS: list[Check] = [
    Check("CL-001", "No bucket allows public read", "critical", ("lab1-s3", "scenario-full"), "CEH cloud storage exposure / enumeration", _cl001),
    Check("CL-002", "No bucket allows public write", "critical", ("lab1-s3", "scenario-full"), "CEH cloud storage exposure / enumeration", _cl002),
    Check("CL-003", "Block Public Access enabled on every bucket", "high", ("lab1-s3", "scenario-full"), "CEH cloud security controls", _cl003),
    Check("CL-004", "Encryption at rest enabled on every bucket", "high", ("lab1-s3", "scenario-full"), "CEH cloud data protection", _cl004),
    Check("CL-005", "Versioning enabled on sensitive buckets", "medium", ("lab1-s3", "scenario-full"), "CEH cloud data protection / recovery", _cl005),
    Check("CL-006", "Access logging enabled on every bucket", "medium", ("lab1-s3", "scenario-full"), "CEH cloud logging and monitoring", _cl006),
    Check("CL-007", "No IAM policy grants Action '*'", "critical", ("lab2-iam", "scenario-full"), "CEH IAM and privilege escalation", _cl007),
    Check("CL-008", "No policy grants write actions on Resource '*'", "high", ("lab2-iam", "scenario-full"), "CEH IAM least privilege", _cl008),
    Check("CL-009", "No service-wide wildcard grants (iam:*, s3:*, ec2:*, sts:*)", "high", ("lab2-iam", "scenario-full"), "CEH IAM least privilege", _cl009),
    Check("CL-010", "LabDevPolicy is least-privilege for its stated task", "high", ("lab2-iam", "scenario-full"), "CEH IAM least privilege", _cl010),
    Check("CL-011", "Every console user has MFA enabled", "high", ("lab2-iam", "scenario-full"), "CEH identity and access management", _cl011),
    Check("CL-012", "Root account MFA is enabled", "critical", ("scenario-full",), "CEH identity and access management", _cl012),
    Check("CL-013", "No active access key is older than 90 days", "medium", ("lab2-iam", "scenario-full"), "CEH credential hygiene", _cl013),
    Check("CL-014", "No user is directly attached to an admin policy", "critical", ("scenario-full",), "CEH IAM and privilege escalation", _cl014),
    Check("CL-015", "IMDSv2 is required on every instance", "critical", ("lab3-metadata", "scenario-full"), "CEH SSRF and instance metadata attacks", _cl015),
    Check("CL-016", "Metadata hop limit is 1 on every instance", "medium", ("lab3-metadata", "scenario-full"), "CEH SSRF and instance metadata attacks", _cl016),
    Check("CL-017", "No secrets are stored in instance user_data", "high", ("lab3-metadata", "scenario-full"), "CEH cloud secrets handling", _cl017),
    Check("CL-018", "No admin port (22/3389) is open to 0.0.0.0/0", "critical", ("lab3-metadata", "scenario-full"), "CEH network exposure / enumeration", _cl018),
    Check("CL-019", "CloudTrail-style audit logging is enabled", "high", ("scenario-full",), "CEH cloud logging and monitoring", _cl019),
    Check("CL-020", "Password policy is strong (14+ chars, all classes)", "medium", ("scenario-full",), "CEH password and identity attacks", _cl020),
    Check("CL-021", "No public instance also has internet-open rules", "high", ("lab3-metadata", "scenario-full"), "CEH network exposure / enumeration", _cl021),
    Check("CL-022", "No bucket policy allows a public principal", "critical", ("lab1-s3", "scenario-full"), "CEH cloud storage exposure / enumeration", _cl022),
]

CHECKS_BY_ID = {c.check_id: c for c in CHECKS}
LAB_CHECKS: dict[str, list[str]] = {}
for _check in CHECKS:
    for _lab in _check.labs:
        LAB_CHECKS.setdefault(_lab, []).append(_check.check_id)


@dataclass
class GradeReport:
    lab_id: str
    results: list[CheckResult] = field(default_factory=list)

    @property
    def passed_count(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def all_passed(self) -> bool:
        return self.total > 0 and self.passed_count == self.total

    def to_dict(self) -> dict:
        return {
            "lab_id": self.lab_id,
            "passed": self.passed_count,
            "total": self.total,
            "all_passed": self.all_passed,
            "results": [r.to_dict() for r in self.results],
        }


def checks_for_lab(lab_id: str) -> list[Check]:
    if lab_id in ("all", "clean"):
        return list(CHECKS)
    ids = LAB_CHECKS.get(lab_id)
    if ids is None:
        raise ValueError(f"unknown lab: {lab_id}. Known: {', '.join(sorted(LAB_CHECKS))}, all")
    return [CHECKS_BY_ID[i] for i in ids]


def grade(state: AccountState, lab_id: str | None = None) -> GradeReport:
    target = lab_id or state.lab_id or "all"
    report = GradeReport(lab_id=target)
    for check in checks_for_lab(target):
        passed, evidence = check.run(state)
        report.results.append(
            CheckResult(
                check_id=check.check_id,
                title=check.title,
                passed=passed,
                evidence=evidence,
                severity=check.severity,
                labs=check.labs,
                ceh_topic=check.ceh_topic,
            )
        )
    return report
