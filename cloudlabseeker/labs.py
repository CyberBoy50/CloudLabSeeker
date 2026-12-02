"""Guided lab definitions for CloudLabSeeker.

Each lab carries a scenario description, tasks, three hint levels, a
solution (the fix commands a student should discover), and CEH topic
mapping with English and Roman Urdu notes.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Lab:
    lab_id: str
    title: str
    ceh_topic: str
    scenario_en: str
    scenario_ur: str
    tasks_en: list[str] = field(default_factory=list)
    tasks_ur: list[str] = field(default_factory=list)
    hints_en: list[str] = field(default_factory=list)
    hints_ur: list[str] = field(default_factory=list)
    solution_commands: list[str] = field(default_factory=list)
    notes_en: str = ""
    notes_ur: str = ""


LAB1 = Lab(
    lab_id="lab1-s3",
    title="Lab 1 — Public S3 bucket: find and fix it",
    ceh_topic="CEH cloud storage exposure / enumeration; cloud security controls",
    scenario_en=(
        "A student records bucket named student-data-lab was made public during a rushed "
        "demo and never locked down again. Anyone on the internet could read and even write "
        "objects, the bucket policy allows a public principal, and the safety controls that "
        "should have caught this (Block Public Access, encryption, versioning, logging) are "
        "all switched off. Your job: inspect the simulated bucket, understand each exposure, "
        "and fix every one of them. This is a local simulation only — no real bucket exists."
    ),
    scenario_ur=(
        "Student records wala bucket student-data-lab ek rushed demo ke dauraan public kar diya "
        "gaya tha aur phir kabhi lock nahi kiya gaya. Internet par koi bhi objects parh sakta "
        "tha, hatta ke likh bhi sakta tha, bucket policy public principal ko allow karti hai, "
        "aur woh safety controls jo isay pakarna chahiye thay (Block Public Access, encryption, "
        "versioning, logging) sab off hain. Aap ka kaam: simulated bucket ko inspect karein, "
        "har exposure ko samjhein, aur sab fix karein. Yeh sirf local simulation hai — koi real "
        "bucket maujood nahi."
    ),
    tasks_en=[
        "Inspect the bucket and list every way it is exposed (read, write, ACL, bucket policy).",
        "Make the bucket private and remove the public-principal bucket policy.",
        "Turn on Block Public Access so a future mistake cannot re-expose it.",
        "Enable encryption at rest, versioning (the data is sensitive) and access logging.",
        "Run the grader and confirm CL-001 to CL-006 and CL-022 all pass with evidence.",
    ],
    tasks_ur=[
        "Bucket inspect karein aur har exposure list karein (read, write, ACL, bucket policy).",
        "Bucket ko private karein aur public-principal wali bucket policy hataein.",
        "Block Public Access on karein taake future ghalti dobara expose na kar sakay.",
        "Encryption at rest, versioning (data sensitive hai) aur access logging enable karein.",
        "Grader chalain aur confirm karein ke CL-001 se CL-006 aur CL-022 sab evidence ke saath pass hain.",
    ],
    hints_en=[
        "Start with: cloudlabseeker show --state state.json — look at public_read, public_write and acl first.",
        "Making a bucket private is not enough on its own: the bucket policy can still allow a public principal (CL-022).",
        "Block Public Access is the guardrail (CL-003); encryption, versioning and logging are separate switches, each with its own check.",
    ],
    hints_ur=[
        "Shuruaat yahan se karein: cloudlabseeker show --state state.json — pehle public_read, public_write aur acl dekhein.",
        "Sirf bucket private karna kaafi nahi: bucket policy phir bhi public principal allow kar sakti hai (CL-022).",
        "Block Public Access guardrail hai (CL-003); encryption, versioning aur logging alag switches hain, har ek ka apna check hai.",
    ],
    solution_commands=[
        "cloudlabseeker bucket make-private student-data-lab --state state.json",
        "cloudlabseeker bucket block-public student-data-lab --state state.json",
        "cloudlabseeker bucket enable-encryption student-data-lab --state state.json",
        "cloudlabseeker bucket enable-versioning student-data-lab --state state.json",
        "cloudlabseeker bucket enable-logging student-data-lab --state state.json",
        "cloudlabseeker grade --state state.json",
    ],
    notes_en=(
        "CEH link: cloud storage exposure is a classic enumeration finding — attackers look for "
        "public buckets because they often hold backups, documents and credentials. Defence in "
        "depth matters: a private ACL, a non-public bucket policy and Block Public Access are "
        "three separate layers, and the grader checks each one separately (CL-001, CL-022, "
        "CL-003) so you learn not to rely on a single switch. Encryption (CL-004) protects data "
        "at rest, versioning (CL-005) lets you recover from deletion or ransomware-style "
        "overwrite, and logging (CL-006) is what lets you answer 'who touched this data?' after "
        "an incident. Exam tip: when a CEH question describes data leaking from cloud storage, "
        "the root cause is almost always a misconfigured public ACL or bucket policy, not a "
        "broken cipher."
    ),
    notes_ur=(
        "CEH link: cloud storage exposure ek classic enumeration finding hai — attackers public "
        "buckets is liye dhoondtay hain kyun ke un mein aksar backups, documents aur credentials "
        "hotay hain. Defence in depth zaroori hai: private ACL, non-public bucket policy aur "
        "Block Public Access teen alag layers hain, aur grader har ek ko alag check karta hai "
        "(CL-001, CL-022, CL-003) taake aap ek hi switch par depend na karein. Encryption "
        "(CL-004) data at rest ko protect karti hai, versioning (CL-005) deletion ya ransomware "
        "style overwrite se recovery deti hai, aur logging (CL-006) se incident ke baad pata "
        "chalta hai ke data ko kis ne touch kiya. Exam tip: jab CEH sawal cloud storage se data "
        "leak ki baat karay, root cause taqreeban hamesha misconfigured public ACL ya bucket "
        "policy hoti hai, toota hua cipher nahi."
    ),
)

LAB2 = Lab(
    lab_id="lab2-iam",
    title="Lab 2 — Over-privileged IAM policy: least-privilege rewrite",
    ceh_topic="CEH IAM and privilege escalation; least privilege; credential hygiene",
    scenario_en=(
        "A developer named lab-dev only needs to read objects from the student-data-lab bucket "
        "for a reporting task. Instead, someone attached a policy that allows every action on "
        "every resource (Action '*', Resource '*'). The account also has no MFA and a 240-day-old "
        "access key. If this one account is phished, the whole simulated cloud falls. Your job: "
        "rewrite the policy to least privilege for the stated task, and fix the identity hygiene "
        "around it. Local simulation only."
    ),
    scenario_ur=(
        "Ek developer lab-dev ko reporting task ke liye sirf student-data-lab bucket se objects "
        "parhnay ki zaroorat hai. Is ke bajaye kisi ne aisi policy laga di jo har action har "
        "resource par allow karti hai (Action '*', Resource '*'). Account par MFA bhi nahi aur "
        "ek 240 din purani access key bhi hai. Agar yeh ek account phish ho jaye to poora "
        "simulated cloud gir jayega. Aap ka kaam: policy ko stated task ke liye least privilege "
        "par rewrite karein, aur identity hygiene fix karein. Sirf local simulation."
    ),
    tasks_en=[
        "Read LabDevPolicy and explain why Action '*' on Resource '*' is dangerous.",
        "Rewrite LabDevPolicy so it only allows s3:GetObject and s3:ListBucket on the student-data-lab bucket ARNs.",
        "Enable MFA for lab-dev.",
        "Rotate the old access key so no active key is older than 90 days.",
        "Run the grader and confirm CL-007 to CL-011 and CL-013 pass.",
    ],
    tasks_ur=[
        "LabDevPolicy parhein aur samjhayein ke Action '*' Resource '*' par kyun khatarnak hai.",
        "LabDevPolicy rewrite karein taake sirf s3:GetObject aur s3:ListBucket student-data-lab bucket ARNs par allow hon.",
        "lab-dev ke liye MFA enable karein.",
        "Purani access key rotate karein taake koi active key 90 din se purani na ho.",
        "Grader chalain aur confirm karein ke CL-007 se CL-011 aur CL-013 pass hain.",
    ],
    hints_en=[
        "The task statement tells you the exact least-privilege answer: read-only, one bucket. CL-010 checks precisely that scope.",
        "Removing '*' from Action but leaving Resource '*' still fails CL-008 if any write action remains — scope both sides.",
        "MFA (CL-011) and key age (CL-013) are identity checks, not policy checks — fix them with the user commands.",
    ],
    hints_ur=[
        "Task statement aap ko exact least-privilege jawab deta hai: read-only, ek bucket. CL-010 bilkul yehi scope check karta hai.",
        "Action se '*' hatana lekin Resource '*' chorna phir bhi CL-008 fail karega agar koi write action baqi ho — dono sides scope karein.",
        "MFA (CL-011) aur key age (CL-013) identity checks hain, policy checks nahi — user commands se fix karein.",
    ],
    solution_commands=[
        "cloudlabseeker policy rewrite LabDevPolicy --actions s3:GetObject,s3:ListBucket --resources arn:aws:s3:::student-data-lab,arn:aws:s3:::student-data-lab/* --state state.json",
        "cloudlabseeker user enable-mfa lab-dev --state state.json",
        "cloudlabseeker user rotate-key lab-dev --state state.json",
        "cloudlabseeker grade --state state.json",
    ],
    notes_en=(
        "CEH link: over-privileged identities are the fuel for privilege escalation. An attacker "
        "who steals one weak credential should gain a foothold, not the whole cloud — least "
        "privilege is what enforces that boundary. CL-007 catches the bluntest failure (Action "
        "'*'), CL-008 and CL-009 catch the subtler ones (write actions on every resource, or a "
        "whole service wildcard like iam:*), and CL-010 grades the positive skill: writing a "
        "policy that matches a stated job and nothing more. MFA (CL-011) and key rotation "
        "(CL-013) cover the other half of CEH identity topics: even a perfect policy is weak if "
        "the password alone, or a key from eight months ago, still opens the door. Exam tip: "
        "CEH loves the phrase 'least privilege' — whenever an option grants broad access 'for "
        "convenience', it is the wrong answer."
    ),
    notes_ur=(
        "CEH link: over-privileged identities privilege escalation ka fuel hain. Attacker jo ek "
        "kamzor credential chura lay usay sirf foothold milna chahiye, poora cloud nahi — least "
        "privilege yehi boundary enforce karta hai. CL-007 sab se wazeh ghalti pakarta hai "
        "(Action '*'), CL-008 aur CL-009 bareek ghaltiyan pakartay hain (write actions har "
        "resource par, ya poori service wildcard jaise iam:*), aur CL-010 positive skill grade "
        "karta hai: aisi policy likhna jo stated job se match karay, us se zyada kuch nahi. MFA "
        "(CL-011) aur key rotation (CL-013) CEH identity topics ka dusra hissa hain: perfect "
        "policy bhi kamzor hai agar sirf password, ya aath maah purani key, darwaza khol de. "
        "Exam tip: CEH ko 'least privilege' phrase bohat pasand hai — jab bhi koi option "
        "'convenience' ke liye broad access de, woh ghalat jawab hai."
    ),
)

LAB3 = Lab(
    lab_id="lab3-metadata",
    title="Lab 3 — Exposed metadata-style mistakes (safe local copy)",
    ceh_topic="CEH SSRF and instance metadata attacks; network exposure; secrets handling",
    scenario_en=(
        "A simulated web instance i-lab001 was launched with the old metadata behaviour: IMDSv1 "
        "style access is still allowed (http_tokens = optional), the metadata hop limit is 5 "
        "instead of 1, fake lab secrets sit in user_data, the instance has a public IP, and SSH "
        "plus RDP are open to the whole internet. In a real cloud this combination is how a "
        "small web bug (for example SSRF) turns into stolen credentials. Here everything is a "
        "safe local copy: no real metadata endpoint, no real credentials, no network calls. "
        "Your job: harden the instance configuration so the grader passes."
    ),
    scenario_ur=(
        "Ek simulated web instance i-lab001 puranay metadata behaviour ke saath launch hua: "
        "IMDSv1 style access abhi bhi allowed hai (http_tokens = optional), metadata hop limit 1 "
        "ke bajaye 5 hai, fake lab secrets user_data mein paray hain, instance ka public IP hai, "
        "aur SSH plus RDP poori internet ke liye khulay hain. Real cloud mein yehi combination "
        "ek choti web bug (masalan SSRF) ko stolen credentials mein badal deta hai. Yahan sab "
        "kuch safe local copy hai: koi real metadata endpoint nahi, koi real credentials nahi, "
        "koi network call nahi. Aap ka kaam: instance configuration harden karein taake grader pass ho."
    ),
    tasks_en=[
        "Inspect i-lab001 and identify the metadata, secrets and network exposures.",
        "Require IMDSv2 (http_tokens = required) and set the metadata hop limit to 1.",
        "Scrub the secret-like values out of user_data.",
        "Close admin ports 22 and 3389 to the internet and remove the public exposure combination.",
        "Run the grader and confirm CL-015 to CL-018 and CL-021 pass.",
    ],
    tasks_ur=[
        "i-lab001 inspect karein aur metadata, secrets aur network exposures identify karein.",
        "IMDSv2 require karein (http_tokens = required) aur metadata hop limit 1 set karein.",
        "user_data se secret-like values scrub karein.",
        "Admin ports 22 aur 3389 internet ke liye band karein aur public exposure combination khatam karein.",
        "Grader chalain aur confirm karein ke CL-015 se CL-018 aur CL-021 pass hain.",
    ],
    hints_en=[
        "IMDSv2 being 'required' is CL-015; the hop limit is a separate check (CL-016) — fix both.",
        "Scrubbing user_data means removing the secret markers entirely; renaming the variable is not a fix.",
        "CL-018 is about admin ports specifically; CL-021 is about the combination of a public IP with any internet-open rule.",
    ],
    hints_ur=[
        "IMDSv2 'required' hona CL-015 hai; hop limit alag check hai (CL-016) — dono fix karein.",
        "user_data scrub karna matlab secret markers mukammal hatana; variable ka naam badalna fix nahi.",
        "CL-018 khaas admin ports ke baray mein hai; CL-021 public IP aur kisi bhi internet-open rule ke combination ke baray mein hai.",
    ],
    solution_commands=[
        "cloudlabseeker instance require-imdsv2 i-lab001 --state state.json",
        "cloudlabseeker instance set-hop-limit i-lab001 1 --state state.json",
        "cloudlabseeker instance scrub-user-data i-lab001 --state state.json",
        "cloudlabseeker instance close-port i-lab001 22 --state state.json",
        "cloudlabseeker instance close-port i-lab001 3389 --state state.json",
        "cloudlabseeker instance remove-public-ip i-lab001 --state state.json",
        "cloudlabseeker grade --state state.json",
    ],
    notes_en=(
        "CEH link: the instance metadata service is a favourite SSRF target because, in its old "
        "IMDSv1 form, any local process that can make an HTTP request can ask it for temporary "
        "credentials. IMDSv2 (CL-015) requires a session token obtained with a PUT request, "
        "which most SSRF bugs cannot perform, and a hop limit of 1 (CL-016) stops the token "
        "response being forwarded beyond the instance. Secrets in user_data (CL-017) are the "
        "other classic mistake: user_data is visible to anyone who can describe the instance, "
        "so it must never hold passwords. Open admin ports (CL-018, CL-021) complete the "
        "picture — CEH enumeration always starts by scanning for exactly these. Important: this "
        "lab teaches the defensive configuration only. Never probe a metadata endpoint on any "
        "system you do not own."
    ),
    notes_ur=(
        "CEH link: instance metadata service SSRF ka pasandeeda target hai kyun ke apni purani "
        "IMDSv1 form mein koi bhi local process jo HTTP request kar sakay us se temporary "
        "credentials maang sakta hai. IMDSv2 (CL-015) ek session token require karta hai jo PUT "
        "request se milta hai, jo zyada tar SSRF bugs nahi kar saktay, aur hop limit 1 (CL-016) "
        "token response ko instance se aagay forward honay se rokta hai. user_data mein secrets "
        "(CL-017) dusri classic ghalti hai: user_data har us shakhs ko nazar aata hai jo "
        "instance describe kar sakay, is liye is mein passwords kabhi nahi honay chahiye. Khulay "
        "admin ports (CL-018, CL-021) picture mukammal kartay hain — CEH enumeration hamesha "
        "inhi ko scan karnay se shuru hoti hai. Zaroori: yeh lab sirf defensive configuration "
        "sikhata hai. Kisi bhi aisay system ke metadata endpoint ko kabhi probe na karein jo "
        "aap ka apna na ho."
    ),
)

SCENARIO_FULL = Lab(
    lab_id="scenario-full",
    title="Scenario pack — one vulnerable simulated account",
    ceh_topic="CEH cloud security (all topics combined)",
    scenario_en=(
        "The scenario pack combines every lab into one vulnerable simulated account and adds "
        "account-level failures: audit logging off, root MFA off, a weak password policy, a "
        "second public bucket and an intern with full admin access. Fix everything until all "
        "22 checks (CL-001 to CL-022) pass. This is the 'final exam' version of the labs."
    ),
    scenario_ur=(
        "Scenario pack har lab ko ek vulnerable simulated account mein jod deta hai aur "
        "account-level failures bhi shamil karta hai: audit logging off, root MFA off, kamzor "
        "password policy, dusra public bucket aur ek intern jis ke paas full admin access hai. "
        "Sab fix karein jab tak tamam 22 checks (CL-001 se CL-022) pass na ho jayein. Yeh labs "
        "ka 'final exam' version hai."
    ),
    tasks_en=[
        "Fix both buckets (student-data-lab and backup-archive-lab) as in Lab 1.",
        "Rewrite LabDevPolicy to least privilege and detach AdministratorAccess from lab-intern.",
        "Enable MFA for every console user, rotate old keys, and enable root MFA.",
        "Harden i-lab001 as in Lab 3.",
        "Enable audit logging and set a strong password policy, then grade all 22 checks.",
    ],
    tasks_ur=[
        "Dono buckets (student-data-lab aur backup-archive-lab) Lab 1 ki tarah fix karein.",
        "LabDevPolicy least privilege par rewrite karein aur lab-intern se AdministratorAccess detach karein.",
        "Har console user ke liye MFA enable karein, purani keys rotate karein, aur root MFA enable karein.",
        "i-lab001 ko Lab 3 ki tarah harden karein.",
        "Audit logging enable karein, strong password policy set karein, phir tamam 22 checks grade karein.",
    ],
    hints_en=[
        "Grade early and often: the evidence lines tell you exactly which resource still fails each check.",
        "Detaching the admin policy from lab-intern is what clears CL-014; deleting users is not required.",
        "Account-level fixes (CL-012, CL-019, CL-020) live under the account commands, not bucket/user/instance commands.",
    ],
    hints_ur=[
        "Jaldi aur baar baar grade karein: evidence lines bilkul batati hain ke konsa resource abhi bhi fail hai.",
        "lab-intern se admin policy detach karna CL-014 clear karta hai; users delete karna zaroori nahi.",
        "Account-level fixes (CL-012, CL-019, CL-020) account commands ke neechay hain, bucket/user/instance commands ke neechay nahi.",
    ],
    solution_commands=[
        "cloudlabseeker bucket make-private student-data-lab --state state.json",
        "cloudlabseeker bucket block-public student-data-lab --state state.json",
        "cloudlabseeker bucket enable-encryption student-data-lab --state state.json",
        "cloudlabseeker bucket enable-versioning student-data-lab --state state.json",
        "cloudlabseeker bucket enable-logging student-data-lab --state state.json",
        "cloudlabseeker bucket make-private backup-archive-lab --state state.json",
        "cloudlabseeker bucket block-public backup-archive-lab --state state.json",
        "cloudlabseeker bucket enable-encryption backup-archive-lab --state state.json",
        "cloudlabseeker bucket enable-versioning backup-archive-lab --state state.json",
        "cloudlabseeker bucket enable-logging backup-archive-lab --state state.json",
        "cloudlabseeker policy rewrite LabDevPolicy --actions s3:GetObject,s3:ListBucket --resources arn:aws:s3:::student-data-lab,arn:aws:s3:::student-data-lab/* --state state.json",
        "cloudlabseeker user detach-policy lab-intern AdministratorAccess --state state.json",
        "cloudlabseeker user enable-mfa lab-dev --state state.json",
        "cloudlabseeker user enable-mfa lab-intern --state state.json",
        "cloudlabseeker user rotate-key lab-dev --state state.json",
        "cloudlabseeker user rotate-key lab-intern --state state.json",
        "cloudlabseeker instance require-imdsv2 i-lab001 --state state.json",
        "cloudlabseeker instance set-hop-limit i-lab001 1 --state state.json",
        "cloudlabseeker instance scrub-user-data i-lab001 --state state.json",
        "cloudlabseeker instance close-port i-lab001 22 --state state.json",
        "cloudlabseeker instance close-port i-lab001 3389 --state state.json",
        "cloudlabseeker instance remove-public-ip i-lab001 --state state.json",
        "cloudlabseeker account enable-root-mfa --state state.json",
        "cloudlabseeker account enable-cloudtrail --state state.json",
        "cloudlabseeker account set-password-policy --min-length 14 --require-uppercase --require-lowercase --require-numbers --require-symbols --state state.json",
        "cloudlabseeker grade --state state.json",
    ],
    notes_en=(
        "CEH link: real cloud breaches are rarely one mistake — they are chains. A public "
        "bucket leaks data, an over-privileged intern account turns a phish into full control, "
        "missing audit logs hide the whole thing, and a weak password policy makes the first "
        "step easy. This scenario grades the chain end to end (CL-001 to CL-022). Work it like "
        "an auditor: grade, read the evidence, fix one resource, grade again. The same loop "
        "is how cloud security posture tools are used in real jobs, just with a real account "
        "and far more checks."
    ),
    notes_ur=(
        "CEH link: real cloud breaches kabhi ek ghalti nahi hotay — woh chains hotay hain. "
        "Public bucket data leak karta hai, over-privileged intern account ek phish ko full "
        "control mein badal deta hai, missing audit logs sab chhupa detay hain, aur kamzor "
        "password policy pehla qadam asaan kar deti hai. Yeh scenario poori chain grade karta "
        "hai (CL-001 se CL-022). Isay auditor ki tarah kaam karein: grade karein, evidence "
        "parhein, ek resource fix karein, dobara grade karein. Real jobs mein cloud security "
        "posture tools yehi loop istemal kartay hain, bas real account aur kahin zyada checks ke saath."
    ),
)

LABS: dict[str, Lab] = {lab.lab_id: lab for lab in (LAB1, LAB2, LAB3, SCENARIO_FULL)}


def get_lab(lab_id: str) -> Lab:
    if lab_id not in LABS:
        raise ValueError(f"unknown lab: {lab_id}. Known: {', '.join(sorted(LABS))}")
    return LABS[lab_id]


def lab_text(lab: Lab, lang: str = "en") -> str:
    """Render a lab in English, Roman Urdu, or both."""
    if lang not in ("en", "ur", "both"):
        raise ValueError("lang must be en, ur or both")
    parts: list[str] = []
    if lang in ("en", "both"):
        parts.append(f"{lab.title}\nCEH topic: {lab.ceh_topic}\n\nScenario:\n{lab.scenario_en}\n")
        parts.append("Tasks:\n" + "\n".join(f"  {i}. {t}" for i, t in enumerate(lab.tasks_en, 1)))
        parts.append("\nNotes (English):\n" + lab.notes_en)
    if lang in ("ur", "both"):
        parts.append(f"\n{lab.title}\nCEH topic: {lab.ceh_topic}\n\nScenario (Urdu — Roman):\n{lab.scenario_ur}\n")
        parts.append("Tasks (Urdu — Roman):\n" + "\n".join(f"  {i}. {t}" for i, t in enumerate(lab.tasks_ur, 1)))
        parts.append("\nNotes (Urdu — Roman):\n" + lab.notes_ur)
    return "\n".join(parts)


def hint_text(lab: Lab, level: int, lang: str = "en") -> str:
    hints = lab.hints_ur if lang == "ur" else lab.hints_en
    if level < 1 or level > len(hints):
        raise ValueError(f"hint level must be 1..{len(hints)}")
    return hints[level - 1]
