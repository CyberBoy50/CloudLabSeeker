# CloudLabSeeker

A CEH cloud-lab companion for learning cloud misconfiguration defence **locally and safely**. CloudLabSeeker seeds a vulnerable *simulated* cloud account (an in-code data model of buckets, IAM-style policies, users and instances), lets you fix the misconfigurations with CLI commands, and grades every fix with numbered checks and evidence.

**No AWS account. No network. No credentials. No Floci required to run.** Everything runs offline on your own machine with Python's standard library only.

## What it does

- **Guided labs** — each with a scenario description, tasks, three hint levels, a solution check (the grader) and CEH-mapped notes in English and Roman Urdu:
  1. **Lab 1 — Public S3 bucket: find and fix it** (`lab1-s3`) — public read/write, public-principal bucket policy, Block Public Access, encryption, versioning, logging.
  2. **Lab 2 — Over-privileged IAM policy: least-privilege rewrite** (`lab2-iam`) — rewrite an `Action: *` / `Resource: *` policy down to the exact read-only task it was meant for, plus MFA and access-key rotation.
  3. **Lab 3 — Exposed metadata-style mistakes, safe local copy** (`lab3-metadata`) — IMDSv1-style metadata access, metadata hop limit, secrets in user_data, public IP and internet-open admin ports. This lab teaches the *defensive configuration only*; there is no real metadata endpoint and no probing of anything.
- **Misconfiguration scenario pack** (`scenario-full`) — one vulnerable simulated account combining all three labs plus account-level failures (audit logging off, root MFA off, weak password policy, a second public bucket, an intern with full admin access). Fix everything until all 22 checks pass.
- **Numbered grader (CL-001 … CL-022)** — every check returns pass/fail **with evidence** naming the exact bucket, policy, user or instance that fails, its severity, and the CEH topic it maps to.
- **Urdu/English lab notes mapped to CEH cloud topics** — each lab states which CEH topic it covers (cloud storage exposure, IAM & privilege escalation, SSRF & instance metadata, cloud logging, credential hygiene, …) with study notes in English and Roman Urdu.

### The 22 checks

| Check | What it grades |
|---|---|
| CL-001 | No bucket allows public read |
| CL-002 | No bucket allows public write |
| CL-003 | Block Public Access enabled on every bucket |
| CL-004 | Encryption at rest enabled on every bucket |
| CL-005 | Versioning enabled on sensitive buckets |
| CL-006 | Access logging enabled on every bucket |
| CL-007 | No customer IAM policy grants `Action: *` |
| CL-008 | No policy grants write actions on `Resource: *` |
| CL-009 | No service-wide wildcard grants (`iam:*`, `s3:*`, `ec2:*`, `sts:*`) |
| CL-010 | `LabDevPolicy` is least-privilege for its stated task |
| CL-011 | Every console user has MFA enabled |
| CL-012 | Root account MFA is enabled |
| CL-013 | No active access key is older than 90 days |
| CL-014 | No user is directly attached to an admin policy |
| CL-015 | IMDSv2 is required on every instance |
| CL-016 | Metadata hop limit is 1 on every instance |
| CL-017 | No secrets are stored in instance user_data |
| CL-018 | No admin port (22/3389) is open to `0.0.0.0/0` |
| CL-019 | CloudTrail-style audit logging is enabled |
| CL-020 | Password policy is strong (14+ chars, all character classes) |
| CL-021 | No public instance also has internet-open rules |
| CL-022 | No bucket policy allows a public principal |

Note on CL-007–CL-009: AWS-managed policies such as `AdministratorAccess` exist in every real account, so their mere existence is not graded as a failure. Attaching one to a user is graded by CL-014.

## Install and run

Requirements: Python 3.10 or newer. **Standard library only — nothing to pip install.**

```bash
git clone <this-repo> cloudlabseeker
cd cloudlabseeker

# See the labs
python3 cloudlabseeker.py list-labs

# Read Lab 1 in English + Roman Urdu
python3 cloudlabseeker.py lab lab1-s3 --lang both

# Seed the vulnerable simulated account
python3 cloudlabseeker.py init --lab lab1-s3 --state state.json

# Inspect it, fix it, grade it
python3 cloudlabseeker.py show --state state.json
python3 cloudlabseeker.py bucket make-private student-data-lab --state state.json
python3 cloudlabseeker.py bucket block-public student-data-lab --state state.json
python3 cloudlabseeker.py bucket enable-encryption student-data-lab --state state.json
python3 cloudlabseeker.py bucket enable-versioning student-data-lab --state state.json
python3 cloudlabseeker.py bucket enable-logging student-data-lab --state state.json
python3 cloudlabseeker.py grade --state state.json
```

You can also run it as a module: `python3 -m cloudlabseeker --help`.

Useful commands:

```bash
python3 cloudlabseeker.py hint lab2-iam --level 1 --lang ur     # hints, 3 levels
python3 cloudlabseeker.py notes lab3-metadata --lang both       # CEH study notes
python3 cloudlabseeker.py checks                                # list CL-001..CL-022
python3 cloudlabseeker.py grade --state state.json --json       # machine-readable grade
python3 cloudlabseeker.py solution lab2-iam                     # solution commands (try first!)
python3 cloudlabseeker.py init --lab scenario-full --state state.json --force
python3 cloudlabseeker.py init --lab clean --state state.json --force   # known-good account
```

Fix commands by area:

- **Buckets:** `bucket make-private|block-public|enable-encryption|enable-versioning|enable-logging <name>`
- **Policies:** `policy rewrite <name> --actions s3:GetObject,s3:ListBucket --resources arn:aws:s3:::student-data-lab,arn:aws:s3:::student-data-lab/*`
- **Users:** `user enable-mfa|rotate-key <name>`, `user detach-policy|attach-policy <user> <policy>`
- **Instances:** `instance require-imdsv2|scrub-user-data|remove-public-ip <id>`, `instance set-hop-limit <id> 1`, `instance close-port <id> 22`
- **Account:** `account enable-cloudtrail`, `account enable-root-mfa`, `account set-password-policy --min-length 14 --require-uppercase --require-lowercase --require-numbers --require-symbols`

The state file (`state.json`) is plain JSON that you own. Delete it and re-run `init` to reset a lab. The grader exits `0` when every check passes and `1` otherwise, so it can be used in scripts.

## Optional: running the same labs against a real Floci instance

CloudLabSeeker **does not require Floci** — the simulated model above is the default and complete way to run every lab. If you also want hands-on practice against a real local AWS emulator, this tool is an upgrade of the Floci concept and the labs map onto it:

- Start Floci locally (it listens on `localhost:4566`, the LocalStack-compatible port) following its own documentation, then point the AWS CLI at it with `--endpoint-url http://localhost:4566` and any dummy local credentials (Floci, like LocalStack, accepts test credentials for local use).
- **Lab 1 on Floci:** create a bucket, apply a public-read ACL / public bucket policy, list it unauthenticated to see the exposure, then remove the public access, enable Block Public Access, default encryption, versioning and logging — the same five fixes as CL-001–CL-006/CL-022, performed with `aws --endpoint-url http://localhost:4566 s3api …` commands.
- **Lab 2 on Floci:** create a user and a wildcard policy, attach it, then rewrite the policy document to the least-privilege `s3:GetObject`/`s3:ListBucket` scope from CL-010 and confirm the wildcard checks (CL-007–CL-009) no longer apply.
- **Lab 3 on Floci:** EC2/metadata emulation varies by emulator version, so treat Lab 3's Floci version as configuration study (IMDSv2-required launch settings, hop limit, security-group rules) rather than a live metadata exercise. Never probe a metadata endpoint anywhere except an emulator or machine you own.

Grading stays in CloudLabSeeker: use the simulated grader to verify you understand each fix, and use Floci to practise the real CLI/API mechanics of applying it. The Floci guide above is written from the public Floci concept (local emulator at `localhost:4566`); it was **not** executed against a live Floci instance during this tool's build, so treat exact emulator command output as version-dependent and follow Floci's own docs for setup.

## Upstream this tool upgrades

- **floci-io/floci** — https://github.com/floci-io/floci — MIT licence. Floci is a free local AWS emulator (a LocalStack replacement) serving AWS APIs at `localhost:4566`.
- CloudLabSeeker is 100% original code written from that public concept. No upstream code was copied. Where Floci gives you a real local cloud to practise *using* AWS APIs, CloudLabSeeker adds the CEH study layer on top: guided misconfiguration labs, a numbered grader with evidence, and bilingual CEH notes — usable with or without Floci installed.

## AUTHORISED USE ONLY

**AUTHORISED USE ONLY — local emulator / your own machine only.**

- CloudLabSeeker's labs run entirely against a simulated account model on your own machine. There is no real cloud account, bucket, user, key or metadata endpoint involved, and the tool makes no network calls.
- If you use the optional Floci guide, run Floci only on your own machine or lab network, and practise only against that local emulator.
- Never apply these techniques to any cloud account, bucket, instance or metadata endpoint that you do not own or do not have explicit written permission to test. In particular, never probe an instance metadata endpoint on a system that is not yours.
- All names, keys and secrets in the labs are invented lab data (`LABKEY-…`, `lab-only-fake-value`). Do not replace them with real credentials.

## Known limits (honest)

- **Simulated model, not AWS.** The account model covers buckets, policies, users, instances, password policy and audit-logging switches. It does not model SCPs, permission boundaries, policy condition keys in full, VPCs, KMS key policies, S3 Object Lock, or dozens of other real services. Grading checks *configuration state* in the model, not real exploitability.
- **Policy evaluation is simplified.** CL-010 grades one stated least-privilege task exactly; CL-008's write-action detection is keyword-based. Real IAM evaluation (explicit deny, conditions, resource policies interacting) is richer than this model.
- **Lab 3 is defensive-configuration teaching.** It models IMDS settings and grades them; it does not emulate a metadata HTTP endpoint and does not teach or perform SSRF or credential theft.
- **Floci guide not live-tested in this build.** As stated above, the optional Floci mapping was written from the public concept and not executed against a running Floci instance here; emulator behaviour varies by version.
- **CEH mapping is topical, not official.** Lab notes map to CEH cloud topics by subject (storage exposure, IAM, metadata/SSRF, logging, credential hygiene). Module numbering differs between CEH syllabus versions, and this tool is not affiliated with or endorsed by EC-Council.
- **Urdu notes are Roman Urdu** for readability on any keyboard/terminal; they are study notes, not a certified translation.
- **One task, one scope.** CL-010's least-privilege scope is fixed to the Lab 2 reporting task. A real least-privilege review must start from each job's actual requirements.

## Tests

64 tests, all passing:

```bash
python3 -m unittest discover -s tests -v
# Ran 64 tests in ... OK
```

The suite covers the data model (serialisation round-trips), the grader (all 22 checks, evidence, lab mappings, a known-good account passing everything), every lab's documented solution passing its grader end-to-end (including the full 22-check scenario), CLI workflows, and error handling.

## Licence

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 CyberBoy50.
