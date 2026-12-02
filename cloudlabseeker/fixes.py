"""Student fix operations for CloudLabSeeker.

Each function mutates the simulated AccountState in place and raises
ValueError with a student-readable message when the target does not
exist. The CLI wraps these; tests call them directly.
"""
from __future__ import annotations

from .model import AccountState, Policy, PolicyStatement


def _bucket(state: AccountState, name: str):
    if name not in state.buckets:
        raise ValueError(f"bucket not found: {name}. Known: {', '.join(sorted(state.buckets)) or 'none'}")
    return state.buckets[name]


def _user(state: AccountState, name: str):
    if name not in state.users:
        raise ValueError(f"user not found: {name}. Known: {', '.join(sorted(state.users)) or 'none'}")
    return state.users[name]


def _instance(state: AccountState, instance_id: str):
    if instance_id not in state.instances:
        raise ValueError(
            f"instance not found: {instance_id}. Known: {', '.join(sorted(state.instances)) or 'none'}"
        )
    return state.instances[instance_id]


def _policy(state: AccountState, name: str):
    if name not in state.policies:
        raise ValueError(f"policy not found: {name}. Known: {', '.join(sorted(state.policies)) or 'none'}")
    return state.policies[name]


# -- bucket fixes -------------------------------------------------------

def bucket_make_private(state: AccountState, name: str) -> str:
    b = _bucket(state, name)
    b.public_read = False
    b.public_write = False
    b.acl = "private"
    b.policy_allows_public_principal = False
    return f"bucket {name}: public read/write off, ACL private, public-principal policy removed"


def bucket_block_public(state: AccountState, name: str) -> str:
    b = _bucket(state, name)
    b.block_public_access = True
    return f"bucket {name}: Block Public Access enabled"


def bucket_enable_encryption(state: AccountState, name: str) -> str:
    b = _bucket(state, name)
    b.encryption = True
    return f"bucket {name}: encryption at rest enabled"


def bucket_enable_versioning(state: AccountState, name: str) -> str:
    b = _bucket(state, name)
    b.versioning = True
    return f"bucket {name}: versioning enabled"


def bucket_enable_logging(state: AccountState, name: str) -> str:
    b = _bucket(state, name)
    b.logging = True
    return f"bucket {name}: access logging enabled"


# -- policy / user fixes ------------------------------------------------

def policy_rewrite(state: AccountState, name: str, actions: list[str], resources: list[str]) -> str:
    if not actions:
        raise ValueError("policy rewrite needs at least one action")
    if not resources:
        raise ValueError("policy rewrite needs at least one resource")
    _policy(state, name)  # must exist
    state.policies[name] = Policy(
        name=name,
        managed_admin=False,
        statements=[PolicyStatement(effect="Allow", actions=list(actions), resources=list(resources))],
    )
    return f"policy {name}: rewritten with actions={actions} resources={resources}"


def user_enable_mfa(state: AccountState, name: str) -> str:
    u = _user(state, name)
    u.mfa_enabled = True
    return f"user {name}: MFA enabled"


def user_rotate_key(state: AccountState, name: str) -> str:
    u = _user(state, name)
    rotated = 0
    for key in u.access_keys:
        if key.active and key.age_days > 90:
            key.active = False
            rotated += 1
    if rotated:
        from .model import AccessKey

        u.access_keys.append(AccessKey(key_id=f"LABKEY-NEW-{name.upper()}", age_days=0, active=True))
    return f"user {name}: rotated {rotated} old key(s); a fresh LABKEY was issued" if rotated else f"user {name}: no old active keys to rotate"


def user_detach_policy(state: AccountState, user_name: str, policy_name: str) -> str:
    u = _user(state, user_name)
    if policy_name not in u.policies:
        raise ValueError(f"policy {policy_name} is not attached to user {user_name}")
    u.policies.remove(policy_name)
    return f"user {user_name}: detached policy {policy_name}"


def user_attach_policy(state: AccountState, user_name: str, policy_name: str) -> str:
    u = _user(state, user_name)
    _policy(state, policy_name)
    if policy_name not in u.policies:
        u.policies.append(policy_name)
    return f"user {user_name}: attached policy {policy_name}"


# -- instance fixes -----------------------------------------------------

def instance_require_imdsv2(state: AccountState, instance_id: str) -> str:
    inst = _instance(state, instance_id)
    inst.metadata_http_tokens = "required"
    return f"instance {instance_id}: IMDSv2 required (http_tokens=required)"


def instance_set_hop_limit(state: AccountState, instance_id: str, hop_limit: int) -> str:
    if hop_limit < 1 or hop_limit > 64:
        raise ValueError("hop limit must be between 1 and 64")
    inst = _instance(state, instance_id)
    inst.metadata_hop_limit = hop_limit
    return f"instance {instance_id}: metadata hop limit set to {hop_limit}"


def instance_scrub_user_data(state: AccountState, instance_id: str) -> str:
    inst = _instance(state, instance_id)
    kept: list[str] = []
    removed = 0
    for line in (inst.user_data or "").splitlines():
        low = line.lower()
        if any(m in low for m in ("password", "secret", "api_key", "apikey", "aws_secret", "token=", "passwd")):
            removed += 1
            continue
        kept.append(line)
    inst.user_data = "\n".join(kept) + ("\n" if kept else "")
    return f"instance {instance_id}: scrubbed {removed} secret-like line(s) from user_data"


def instance_close_port(state: AccountState, instance_id: str, port: int) -> str:
    inst = _instance(state, instance_id)
    before = len(inst.security_group_rules)
    inst.security_group_rules = [
        r for r in inst.security_group_rules if not (r.port == port and r.cidr in ("0.0.0.0/0", "::/0"))
    ]
    removed = before - len(inst.security_group_rules)
    return f"instance {instance_id}: removed {removed} internet-open rule(s) for port {port}"


def instance_remove_public_ip(state: AccountState, instance_id: str) -> str:
    inst = _instance(state, instance_id)
    inst.public_ip = False
    return f"instance {instance_id}: public IP removed"


# -- account fixes --------------------------------------------------------

def account_enable_cloudtrail(state: AccountState) -> str:
    state.cloudtrail_enabled = True
    return "account: audit logging (CloudTrail-style) enabled"


def account_enable_root_mfa(state: AccountState) -> str:
    state.root_mfa_enabled = True
    return "account: root MFA enabled"


def account_set_password_policy(
    state: AccountState,
    min_length: int | None = None,
    require_uppercase: bool = False,
    require_lowercase: bool = False,
    require_numbers: bool = False,
    require_symbols: bool = False,
) -> str:
    pp = state.password_policy
    if min_length is not None:
        if min_length < 6 or min_length > 128:
            raise ValueError("min_length must be between 6 and 128")
        pp.min_length = min_length
    if require_uppercase:
        pp.require_uppercase = True
    if require_lowercase:
        pp.require_lowercase = True
    if require_numbers:
        pp.require_numbers = True
    if require_symbols:
        pp.require_symbols = True
    return (
        f"account: password policy min_length={pp.min_length} upper={pp.require_uppercase} "
        f"lower={pp.require_lowercase} numbers={pp.require_numbers} symbols={pp.require_symbols}"
    )
