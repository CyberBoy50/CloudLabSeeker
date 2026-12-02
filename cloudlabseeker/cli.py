"""Command line interface for CloudLabSeeker.

Local simulation only. No AWS account, no network calls, no Floci
required. State lives in a JSON file the student owns.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .fixes import (
    account_enable_cloudtrail,
    account_enable_root_mfa,
    account_set_password_policy,
    bucket_block_public,
    bucket_enable_encryption,
    bucket_enable_logging,
    bucket_enable_versioning,
    bucket_make_private,
    instance_close_port,
    instance_remove_public_ip,
    instance_require_imdsv2,
    instance_scrub_user_data,
    instance_set_hop_limit,
    policy_rewrite,
    user_attach_policy,
    user_detach_policy,
    user_enable_mfa,
    user_rotate_key,
)
from .grader import CHECKS, grade
from .labs import LABS, get_lab, hint_text, lab_text
from .model import AccountState
from .scenarios import SEEDS, seed_for

DEFAULT_STATE = "state.json"


def _load(path: str) -> AccountState:
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"error: state file not found: {path}. Run 'init' first.")
    return AccountState.load(p)


def _save(state: AccountState, path: str) -> None:
    state.save(path)


def _print_grade(state: AccountState, lab_id: str | None, as_json: bool) -> int:
    report = grade(state, lab_id)
    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Lab: {report.lab_id}  Score: {report.passed_count}/{report.total}")
        for r in report.results:
            mark = "PASS" if r.passed else "FAIL"
            print(f"[{mark}] {r.check_id} ({r.severity}) {r.title}")
            print(f"       evidence: {r.evidence}")
            print(f"       CEH: {r.ceh_topic}")
        print("RESULT: ALL CHECKS PASSED" if report.all_passed else "RESULT: NOT YET — fix the FAIL lines above and grade again")
    return 0 if report.all_passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudlabseeker",
        description="CloudLabSeeker — CEH cloud-lab companion (local simulated cloud, no AWS account needed).",
    )
    parser.add_argument("--version", action="version", version=f"CloudLabSeeker {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list-labs", help="list labs and the scenario pack")
    p.add_argument("--lang", choices=["en", "ur", "both"], default="en")

    p = sub.add_parser("lab", help="show a lab: scenario, tasks and CEH notes")
    p.add_argument("lab_id", choices=sorted(LABS))
    p.add_argument("--lang", choices=["en", "ur", "both"], default="en")

    p = sub.add_parser("hint", help="show one hint level for a lab")
    p.add_argument("lab_id", choices=sorted(LABS))
    p.add_argument("--level", type=int, default=1)
    p.add_argument("--lang", choices=["en", "ur"], default="en")

    p = sub.add_parser("solution", help="show the solution commands for a lab (use after trying)")
    p.add_argument("lab_id", choices=sorted(LABS))

    p = sub.add_parser("notes", help="show CEH-mapped lab notes")
    p.add_argument("lab_id", choices=sorted(LABS))
    p.add_argument("--lang", choices=["en", "ur", "both"], default="both")

    p = sub.add_parser("checks", help="list all numbered grading checks CL-001..CL-022")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("init", help="seed a vulnerable simulated account for a lab")
    p.add_argument("--lab", choices=sorted(SEEDS), default="lab1-s3")
    p.add_argument("--state", default=DEFAULT_STATE)
    p.add_argument("--force", action="store_true", help="overwrite an existing state file")

    p = sub.add_parser("show", help="show the current simulated account state")
    p.add_argument("--state", default=DEFAULT_STATE)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("grade", help="grade the current state (solution check)")
    p.add_argument("--state", default=DEFAULT_STATE)
    p.add_argument("--lab", choices=sorted(LABS) + ["all"], default=None)
    p.add_argument("--json", action="store_true")

    # bucket fixes
    bucket = sub.add_parser("bucket", help="bucket fixes").add_subparsers(dest="bucket_command", required=True)
    for name in ("make-private", "block-public", "enable-encryption", "enable-versioning", "enable-logging"):
        bp = bucket.add_parser(name)
        bp.add_argument("bucket_name")
        bp.add_argument("--state", default=DEFAULT_STATE)

    # policy fixes
    policy = sub.add_parser("policy", help="policy fixes").add_subparsers(dest="policy_command", required=True)
    pp = policy.add_parser("rewrite")
    pp.add_argument("policy_name")
    pp.add_argument("--actions", required=True, help="comma-separated, e.g. s3:GetObject,s3:ListBucket")
    pp.add_argument("--resources", required=True, help="comma-separated ARNs")
    pp.add_argument("--state", default=DEFAULT_STATE)

    # user fixes
    user = sub.add_parser("user", help="user fixes").add_subparsers(dest="user_command", required=True)
    up = user.add_parser("enable-mfa")
    up.add_argument("user_name")
    up.add_argument("--state", default=DEFAULT_STATE)
    up = user.add_parser("rotate-key")
    up.add_argument("user_name")
    up.add_argument("--state", default=DEFAULT_STATE)
    up = user.add_parser("detach-policy")
    up.add_argument("user_name")
    up.add_argument("policy_name")
    up.add_argument("--state", default=DEFAULT_STATE)
    up = user.add_parser("attach-policy")
    up.add_argument("user_name")
    up.add_argument("policy_name")
    up.add_argument("--state", default=DEFAULT_STATE)

    # instance fixes
    inst = sub.add_parser("instance", help="instance fixes").add_subparsers(dest="instance_command", required=True)
    ip = inst.add_parser("require-imdsv2")
    ip.add_argument("instance_id")
    ip.add_argument("--state", default=DEFAULT_STATE)
    ip = inst.add_parser("set-hop-limit")
    ip.add_argument("instance_id")
    ip.add_argument("hop_limit", type=int)
    ip.add_argument("--state", default=DEFAULT_STATE)
    ip = inst.add_parser("scrub-user-data")
    ip.add_argument("instance_id")
    ip.add_argument("--state", default=DEFAULT_STATE)
    ip = inst.add_parser("close-port")
    ip.add_argument("instance_id")
    ip.add_argument("port", type=int)
    ip.add_argument("--state", default=DEFAULT_STATE)
    ip = inst.add_parser("remove-public-ip")
    ip.add_argument("instance_id")
    ip.add_argument("--state", default=DEFAULT_STATE)

    # account fixes
    acct = sub.add_parser("account", help="account fixes").add_subparsers(dest="account_command", required=True)
    ap = acct.add_parser("enable-cloudtrail")
    ap.add_argument("--state", default=DEFAULT_STATE)
    ap = acct.add_parser("enable-root-mfa")
    ap.add_argument("--state", default=DEFAULT_STATE)
    ap = acct.add_parser("set-password-policy")
    ap.add_argument("--min-length", type=int, default=None)
    ap.add_argument("--require-uppercase", action="store_true")
    ap.add_argument("--require-lowercase", action="store_true")
    ap.add_argument("--require-numbers", action="store_true")
    ap.add_argument("--require-symbols", action="store_true")
    ap.add_argument("--state", default=DEFAULT_STATE)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list-labs":
            for lab in LABS.values():
                print(f"{lab.lab_id}: {lab.title}")
                print(f"  CEH: {lab.ceh_topic}")
            print("clean: a correctly configured simulated account (grader sanity check)")
            return 0

        if args.command == "lab":
            print(lab_text(get_lab(args.lab_id), lang=args.lang))
            return 0

        if args.command == "hint":
            print(hint_text(get_lab(args.lab_id), level=args.level, lang=args.lang))
            return 0

        if args.command == "solution":
            lab = get_lab(args.lab_id)
            print(f"Solution for {lab.lab_id} — run these fix commands, then grade:")
            for cmd in lab.solution_commands:
                print(f"  {cmd}")
            return 0

        if args.command == "notes":
            lab = get_lab(args.lab_id)
            if args.lang in ("en", "both"):
                print(f"CEH topic: {lab.ceh_topic}\n\nNotes (English):\n{lab.notes_en}")
            if args.lang in ("ur", "both"):
                print(f"\nNotes (Urdu — Roman):\n{lab.notes_ur}")
            return 0

        if args.command == "checks":
            if args.json:
                print(json.dumps(
                    [
                        {"check_id": c.check_id, "title": c.title, "severity": c.severity,
                         "labs": list(c.labs), "ceh_topic": c.ceh_topic}
                        for c in CHECKS
                    ],
                    indent=2,
                ))
            else:
                for c in CHECKS:
                    print(f"{c.check_id} ({c.severity}) {c.title}  [labs: {', '.join(c.labs)}]")
                print(f"Total checks: {len(CHECKS)}")
            return 0

        if args.command == "init":
            target = Path(args.state)
            if target.exists() and not args.force:
                print(f"error: {args.state} already exists. Use --force to re-seed.", file=sys.stderr)
                return 2
            state = seed_for(args.lab)
            _save(state, args.state)
            print(f"Seeded lab '{args.lab}' into {args.state} (local simulation only).")
            print(f"Next: cloudlabseeker lab {args.lab} --lang both")
            return 0

        if args.command == "show":
            state = _load(args.state)
            if args.json:
                print(json.dumps(state.to_dict(), indent=2))
            else:
                print(json.dumps(state.to_dict(), indent=2))
            return 0

        if args.command == "grade":
            state = _load(args.state)
            return _print_grade(state, args.lab, args.json)

        if args.command == "bucket":
            state = _load(args.state)
            fn = {
                "make-private": bucket_make_private,
                "block-public": bucket_block_public,
                "enable-encryption": bucket_enable_encryption,
                "enable-versioning": bucket_enable_versioning,
                "enable-logging": bucket_enable_logging,
            }[args.bucket_command]
            print(fn(state, args.bucket_name))
            _save(state, args.state)
            return 0

        if args.command == "policy":
            state = _load(args.state)
            actions = [a.strip() for a in args.actions.split(",") if a.strip()]
            resources = [r.strip() for r in args.resources.split(",") if r.strip()]
            print(policy_rewrite(state, args.policy_name, actions, resources))
            _save(state, args.state)
            return 0

        if args.command == "user":
            state = _load(args.state)
            if args.user_command == "enable-mfa":
                print(user_enable_mfa(state, args.user_name))
            elif args.user_command == "rotate-key":
                print(user_rotate_key(state, args.user_name))
            elif args.user_command == "detach-policy":
                print(user_detach_policy(state, args.user_name, args.policy_name))
            elif args.user_command == "attach-policy":
                print(user_attach_policy(state, args.user_name, args.policy_name))
            _save(state, args.state)
            return 0

        if args.command == "instance":
            state = _load(args.state)
            if args.instance_command == "require-imdsv2":
                print(instance_require_imdsv2(state, args.instance_id))
            elif args.instance_command == "set-hop-limit":
                print(instance_set_hop_limit(state, args.instance_id, args.hop_limit))
            elif args.instance_command == "scrub-user-data":
                print(instance_scrub_user_data(state, args.instance_id))
            elif args.instance_command == "close-port":
                print(instance_close_port(state, args.instance_id, args.port))
            elif args.instance_command == "remove-public-ip":
                print(instance_remove_public_ip(state, args.instance_id))
            _save(state, args.state)
            return 0

        if args.command == "account":
            state = _load(args.state)
            if args.account_command == "enable-cloudtrail":
                print(account_enable_cloudtrail(state))
            elif args.account_command == "enable-root-mfa":
                print(account_enable_root_mfa(state))
            elif args.account_command == "set-password-policy":
                print(account_set_password_policy(
                    state,
                    min_length=args.min_length,
                    require_uppercase=args.require_uppercase,
                    require_lowercase=args.require_lowercase,
                    require_numbers=args.require_numbers,
                    require_symbols=args.require_symbols,
                ))
            _save(state, args.state)
            return 0

    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
