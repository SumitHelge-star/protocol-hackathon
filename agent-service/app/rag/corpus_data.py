from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

DEFAULT_KB_ROOT = Path(__file__).resolve().parents[2] / "kb"


@dataclass(frozen=True)
class KBSeedSpec:
    subdir: str
    filename: str
    doc_id: str
    title: str
    doc_type: str
    tags: tuple[str, ...]
    mitre_ids: tuple[str, ...]
    url: str | None
    sections: tuple[tuple[str, str], ...]


TECHNIQUES: list[KBSeedSpec] = [
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1110.md",
        doc_id="ATT-T1110",
        title="MITRE ATT&CK T1110 — Brute Force",
        doc_type="attack_technique",
        tags=("credential-access", "auth", "brute-force", "rule-r1"),
        mitre_ids=("T1110",),
        url="https://attack.mitre.org/techniques/T1110/",
        sections=(
            (
                "Tactic and Overview",
                "Tactic: Credential Access. Adversaries systematically submit guessed passwords, "
                "credential lists, or PINs against authentication endpoints to obtain valid account access. "
                "In TriageIQ, rule R1 models repeated failed logins from a single origin followed by a successful authentication.",
            ),
            (
                "Log Signatures and False Positives",
                "Look for five or more consecutive login_failed events targeting one username from a single external IP "
                "within a ten-minute window, immediately succeeded by login_success from the same origin or Tor exit range. "
                "Common false positives include expired enterprise SSO tokens retried by desktop mail clients or password managers syncing outdated credentials.",
            ),
            (
                "Investigation Questions",
                "Verify whether the succeeding login originated from a known corporate ASN or an anonymized exit node. "
                "Check follow-up activity within thirty minutes: newly enrolled MFA tokens, atypical country transitions, "
                "or rapid reads against sensitive HR, payroll, or legal shares.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1110_001.md",
        doc_id="ATT-T1110.001",
        title="MITRE ATT&CK T1110.001 — Password Guessing",
        doc_type="attack_technique",
        tags=("credential-access", "auth", "password-guessing", "rule-r7"),
        mitre_ids=("T1110.001",),
        url="https://attack.mitre.org/techniques/T1110/001/",
        sections=(
            (
                "Tactic and Overview",
                "Tactic: Credential Access. Adversaries test small numbers of likely passwords—such as seasonal phrases, "
                "company names, or known personal motifs—against a targeted user without triggering high-volume lockout counters. "
                "Rule R7 tracks two to four failed logins before a successful sign-in as a low-severity advisory signal.",
            ),
            (
                "Log Signatures and False Positives",
                "Telemetry shows two to four login_failed events inside ten minutes followed by login_success from the user's "
                "registered device and home country. Legitimate users frequently trigger this pattern after keyboard layout changes, "
                "caps-lock errors, or recent forced credential rotations.",
            ),
            (
                "Investigation Questions",
                "Confirm the source country, corporate laptop device ID, and absence of secondary alerts such as unfamiliar IP hops "
                "or post-login sensitive file downloads. Escalate only when correlated with external threat indicators or R2/R3/R4 alerts.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1110_003.md",
        doc_id="ATT-T1110.003",
        title="MITRE ATT&CK T1110.003 — Password Spraying",
        doc_type="attack_technique",
        tags=("credential-access", "auth", "password-spraying", "rule-r5"),
        mitre_ids=("T1110.003",),
        url="https://attack.mitre.org/techniques/T1110/003/",
        sections=(
            (
                "Tactic and Overview",
                "Tactic: Credential Access. Rather than hammering one account repeatedly, an attacker tests one or two common passwords "
                "across dozens of usernames to evade per-user lockout controls. Rule R5 surfaces a single source IP failing across three or more distinct accounts within ten minutes.",
            ),
            (
                "Log Signatures and False Positives",
                "Identity logs record login_failed across three or more usernames sharing one client IP, user-agent, or autonomous system, "
                "often staggered across short intervals. NAT gateways serving large offices or misconfigured CI service accounts can "
                "mimic spraying when multiple engineers experience transient directory sync failures.",
            ),
            (
                "Investigation Questions",
                "Pivot on the spraying IP to determine whether any targeted account subsequently recorded a login_success event. "
                "Inspect targeted accounts for weak default passwords and prioritize blocking the originating IP via simulated containment approval.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1078.md",
        doc_id="ATT-T1078",
        title="MITRE ATT&CK T1078 — Valid Accounts",
        doc_type="attack_technique",
        tags=("initial-access", "persistence", "defense-evasion", "valid-accounts", "rule-r2", "rule-r6", "rule-g5", "rule-g6"),
        mitre_ids=("T1078",),
        url="https://attack.mitre.org/techniques/T1078/",
        sections=(
            (
                "Tactic and Overview",
                "Tactics: Defense Evasion, Persistence, Privilege Escalation, Initial Access. Attackers leverage compromised or stale legitimate credentials "
                "to blend into routine administrative and user workflows. TriageIQ maps unusual login locations (R2), post-containment replay (R6), "
                "off-baseline direct default-branch pushes (G5), and post-containment GitHub activity (G6) under T1078.",
            ),
            (
                "Log Signatures and False Positives",
                "Behavioral anomalies include valid login_success from an unseen country, Tor exit IP, or unregistered endpoint, or continued token use "
                "after session revocation. Common benign explanations include international business travel, commercial VPN exit hops, or cached OAuth tokens refreshing before expiry.",
            ),
            (
                "Investigation Questions",
                "Compare current source IP, device fingerprint, and login hour against the account baseline. During post-containment verification, "
                "any login_success or file_access from the suspect infrastructure mandates reopening at Critical severity and full credential eradication.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1005.md",
        doc_id="ATT-T1005",
        title="MITRE ATT&CK T1005 — Data from Local System",
        doc_type="attack_technique",
        tags=("collection", "fileserver", "exfiltration-prep", "rule-r3"),
        mitre_ids=("T1005",),
        url="https://attack.mitre.org/techniques/T1005/",
        sections=(
            (
                "Tactic and Overview",
                "Tactic: Collection. Following initial access, adversaries search local file servers, shared network drives, and sensitive repositories "
                "to stage financial, legal, or personnel records prior to exfiltration. Rule R3 triggers when sensitive folders are read within thirty minutes of an R1 or R2 alert.",
            ),
            (
                "Log Signatures and False Positives",
                "Audit trails capture file_access events targeting payroll spreadsheets, compensation exports, HR rosters, or legal agreements "
                "from an unfamiliar endpoint or foreign IP. Month-end finance closes by authorized payroll administrators using corporate laptops are a routine false positive.",
            ),
            (
                "Investigation Questions",
                "Verify whether the user role normally accesses payroll or legal directories during the observed hour. "
                "Correlate file reads with preceding failed logins and any new MFA registrations to establish takeover intent.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1098.md",
        doc_id="ATT-T1098",
        title="MITRE ATT&CK T1098 — Account Manipulation",
        doc_type="attack_technique",
        tags=("persistence", "privilege-escalation", "github", "collaborator", "rule-g3"),
        mitre_ids=("T1098",),
        url="https://attack.mitre.org/techniques/T1098/",
        sections=(
            (
                "Tactic and Overview",
                "Tactics: Persistence, Privilege Escalation. Adversaries modify account memberships, repository collaborator grants, API permissions, or visibility controls "
                "to maintain durable access. Rule G3 correlates collaborator_added or repo_made_public events followed within thirty minutes by a repository push.",
            ),
            (
                "Log Signatures and False Positives",
                "GitHub audit telemetry reveals unexpected MemberEvent additions or PublicEvent visibility transitions shortly before new code hits a repository. "
                "Authorized contractor onboarding or scheduled open-source release launches can appear similar when change tickets are undocumented.",
            ),
            (
                "Investigation Questions",
                "Confirm the inviting maintainer and newly added account against approved IAM onboarding records. "
                "Review every commit introduced within the thirty-minute window after privilege or visibility modification.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1098_005.md",
        doc_id="ATT-T1098.005",
        title="MITRE ATT&CK T1098.005 — Account Manipulation: Device Registration",
        doc_type="attack_technique",
        tags=("persistence", "privilege-escalation", "mfa", "device-registration", "rule-r4"),
        mitre_ids=("T1098.005",),
        url="https://attack.mitre.org/techniques/T1098/005/",
        sections=(
            (
                "Tactic and Overview",
                "Tactics: Persistence, Privilege Escalation. Attackers register a rogue hardware key, authenticator app, or mobile endpoint onto an already-compromised identity "
                "to survive password resets or session revocation. Rule R4 flags mfa_device_registered originating from any IP implicated by R1 or R2.",
            ),
            (
                "Log Signatures and False Positives",
                "MFA audit records capture mfa_device_registered naming an unrecognized phone or emulator from the suspicious session IP. "
                "Legitimate hardware phone upgrades usually occur from corporate VPN endpoints or trusted home networks alongside employee IT tickets.",
            ),
            (
                "Investigation Questions",
                "Check whether session revocation alone stopped access or if a newly registered device allowed post-containment re-entry under R6. "
                "Always pair account disablement with removal of unverified MFA authenticators before resolution.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1195_002.md",
        doc_id="ATT-T1195.002",
        title="MITRE ATT&CK T1195.002 — Compromise Software Supply Chain",
        doc_type="attack_technique",
        tags=("initial-access", "supply-chain", "github", "force-push", "rule-g1"),
        mitre_ids=("T1195.002",),
        url="https://attack.mitre.org/techniques/T1195/002/",
        sections=(
            (
                "Tactic and Overview",
                "Tactic: Initial Access. Threat actors tamper with source repositories, CI build scripts, or release dependencies so malicious code flows downstream into trusted builds. "
                "Rule G1 flags forced git_push events targeting protected default branches like main or master.",
            ),
            (
                "Log Signatures and False Positives",
                "Repository event telemetry shows git_push with forced status against refs/heads/main or refs/heads/master, rewriting commit history. "
                "Occasional history cleanups in unguarded sandbox repos or botched rebase workflows by junior maintainers can trigger false alerts.",
            ),
            (
                "Investigation Questions",
                "Inspect the pushed commit range for build pipeline edits, package lock modifications, or dependency substitutions. "
                "Verify branch protection enforcement and simulate reverting the force push alongside actor access revocation.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1070.md",
        doc_id="ATT-T1070",
        title="MITRE ATT&CK T1070 — Indicator Removal",
        doc_type="attack_technique",
        tags=("defense-evasion", "github", "branch-deletion", "rule-g2"),
        mitre_ids=("T1070",),
        url="https://attack.mitre.org/techniques/T1070/",
        sections=(
            (
                "Tactic and Overview",
                "Tactic: Defense Evasion. Adversaries delete audit artifacts, deployment tags, or working branches to conceal unauthorized changes and frustrate forensic reconstruction. "
                "Rule G2 identifies three or more git_ref_deleted events by one actor inside a ten-minute burst.",
            ),
            (
                "Log Signatures and False Positives",
                "Rapid sequences of DeleteEvent telemetry removing multiple feature, release, or backup refs/tags in seconds. "
                "Post-release branch pruning scripts or engineers tidying merged topic branches during sprint closeout are common benign triggers.",
            ),
            (
                "Investigation Questions",
                "Determine whether release tags or unmerged audit branches were removed alongside a force push or off-hours commit. "
                "Confirm whether automated CI garbage collection explains the actor and timing.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1552_001.md",
        doc_id="ATT-T1552.001",
        title="MITRE ATT&CK T1552.001 — Unsecured Credentials: Credentials In Files",
        doc_type="attack_technique",
        tags=("credential-access", "secrets", "github", "rule-g4"),
        mitre_ids=("T1552.001",),
        url="https://attack.mitre.org/techniques/T1552/001/",
        sections=(
            (
                "Tactic and Overview",
                "Tactic: Credential Access. Hardcoded API keys, cloud access IDs, personal access tokens, or private PEM blocks stored inside source files expose infrastructure to rapid takeover. "
                "Rule G4 conservatively scans commit diffs at Critical severity and persists only redacted prefixes.",
            ),
            (
                "Log Signatures and False Positives",
                "Diff inspection flags AKIA AWS keys, GitHub token prefixes, or private key headers introduced in recent pushes; raw secret bytes are immediately redacted. "
                "Unit test fixtures using realistic synthetic token strings sometimes match conservative regexes.",
            ),
            (
                "Investigation Questions",
                "Treat any real repository match as compromised immediately upon push, even in private repositories, due to mirrors and local clones. "
                "Prioritize simulated credential rotation and verify git history cleanup before closing.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1133.md",
        doc_id="ATT-T1133",
        title="MITRE ATT&CK T1133 — External Remote Services",
        doc_type="attack_technique",
        tags=("initial-access", "persistence", "vpn", "remote-access"),
        mitre_ids=("T1133",),
        url="https://attack.mitre.org/techniques/T1133/",
        sections=(
            (
                "Tactic and Overview",
                "Tactics: Initial Access, Persistence. Attackers abuse internet-facing VPN gateways, remote desktop portals, or enterprise SSO portals with stolen or sprayed credentials "
                "to enter internal networks without deploying initial malware payloads.",
            ),
            (
                "Log Signatures and False Positives",
                "VPN or gateway logs record authenticated sessions arriving from residential proxies, Tor exits, or hosting ASNs mismatched to employee geography. "
                "Road-warrior staff switching between cellular hotspots and hotel Wi-Fi produce benign ASN shifts when using corporate endpoints.",
            ),
            (
                "Investigation Questions",
                "Correlate external gateway entry timestamps with downstream file-server reads and MFA device changes to distinguish genuine compromise from travel.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1021.md",
        doc_id="ATT-T1021",
        title="MITRE ATT&CK T1021 — Remote Services",
        doc_type="attack_technique",
        tags=("lateral-movement", "shared-host", "fileserver"),
        mitre_ids=("T1021",),
        url="https://attack.mitre.org/techniques/T1021/",
        sections=(
            (
                "Tactic and Overview",
                "Tactic: Lateral Movement. Adversaries authenticate between internal workstations, file shares, and administrative consoles using valid sessions "
                "to reach high-value repositories or switch user contexts on shared hosts.",
            ),
            (
                "Log Signatures and False Positives",
                "Multiple distinct user identities authenticating from a single suspect IP or shared workstation endpoint inside a narrow sixty-minute correlation window. "
                "Lab kiosks, IT jump boxes, and helpdesk pairing stations legitimately host multiple logins per shift.",
            ),
            (
                "Investigation Questions",
                "Verify endpoint ownership and confirm whether secondary user logins followed an initial R1 or R2 alert on that shared device or source IP.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="attack_techniques",
        filename="T1566.md",
        doc_id="ATT-T1566",
        title="MITRE ATT&CK T1566 — Phishing",
        doc_type="attack_technique",
        tags=("initial-access", "phishing", "credential-harvest"),
        mitre_ids=("T1566",),
        url="https://attack.mitre.org/techniques/T1566/",
        sections=(
            (
                "Tactic and Overview",
                "Tactic: Initial Access. Credential-harvesting phishing links frequently precede valid-account replay (R2) and illicit MFA registration (R4) "
                "even without prior brute-force attempts.",
            ),
            (
                "Log Signatures and False Positives",
                "Direct login_success from an unexpected country or adversary-controlled proxy ASN without high-volume failures suggests stolen session cookies or phished passwords. "
                "Legitimate SSO refreshes from new browser profiles remain tied to the employee's baseline country and ISP.",
            ),
            (
                "Investigation Questions",
                "Ask whether the employee clicked an external login prompt before the R2 location anomaly and inspect MFA device registration events immediately afterward.",
            ),
        ),
    ),
]


PLAYBOOKS: list[KBSeedSpec] = [
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_001_account_compromise.md",
        doc_id="PB-001",
        title="Playbook PB-001: Suspected Account Compromise (R1–R4)",
        doc_type="playbook",
        tags=("account-compromise", "r1", "r2", "r3", "r4", "containment"),
        mitre_ids=("T1110", "T1078", "T1005", "T1098.005"),
        url=None,
        sections=(
            (
                "Triggers and Scope",
                "Applies when correlated alerts combine R1 Brute Force Success, R2 Unusual Login Location/IP, R3 Sensitive File Access, "
                "or R4 New MFA Device Registration for an identity within a 60-minute window.",
            ),
            (
                "Simulated Containment and Approval Gate",
                "All containment actions remain SIMULATED and require explicit human analyst approval. Initial containment proposes "
                "revoke_session on the compromised account (or block_ip on confirmed foreign attacker IP), transitioning the incident to Contained and recording an audit trail row.",
            ),
            (
                "Verification and Rollback Notes",
                "Run follow-up verification cleanly after initial containment. If R6 triggers on persistent session/IP replay, escalate immediately to "
                "disable_account and force_password_reset. Rollback notes: session revocation is safely reversible via normal SSO re-authentication once credentials are rotated.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_002_brute_force_triage.md",
        doc_id="PB-002",
        title="Playbook PB-002: Brute Force Triage & Escalation (R1 vs R7)",
        doc_type="playbook",
        tags=("brute-force", "password-guessing", "r1", "r7", "triage"),
        mitre_ids=("T1110", "T1110.001"),
        url=None,
        sections=(
            (
                "Threshold Separation R1 vs R7",
                "Distinguish high-severity R1 (five or more failures from one IP followed by success) from low-severity R7 (two to four failures from a known user baseline). "
                "Never auto-escalate standalone R7 incidents onto an unrelated active compromise.",
            ),
            (
                "Simulated Response and Verification",
                "For confirmed R1, request analyst approval for simulated revoke_session and verify baseline deviation. "
                "For isolated R7 on a trusted device/country, document benign confirmation unless secondary suspicious telemetry emerges.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_003_password_spraying.md",
        doc_id="PB-003",
        title="Playbook PB-003: Password Spraying Investigation (R5)",
        doc_type="playbook",
        tags=("password-spraying", "ip-block", "r5"),
        mitre_ids=("T1110.003",),
        url=None,
        sections=(
            (
                "Detection Criteria",
                "Activated when R5 identifies one IP generating login_failed across three or more distinct user accounts within ten minutes. "
                "Check all affected accounts for any subsequent login_success from the spraying origin or adjacent ASN.",
            ),
            (
                "Simulated Block IP and Verification",
                "Recommend simulated block_ip targeting the external spraying address, subject to analyst confirmation. "
                "Verification step checks whether failures from that IP cease and whether any targeted user requires force_password_reset.",
            ),
            (
                "Rollback Notes",
                "If an office NAT egress or CI runner caused the failures, simulated block_ip can be safely lifted or scoped out in follow-up review.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_004_mfa_device_persistence.md",
        doc_id="PB-004",
        title="Playbook PB-004: Rogue MFA Device Eradication (R4)",
        doc_type="playbook",
        tags=("mfa", "persistence", "r4", "eradication"),
        mitre_ids=("T1098.005", "T1078"),
        url=None,
        sections=(
            (
                "Assessment",
                "Whenever R4 triggers, assume token or session revocation alone may fail to lock out an attacker who holds an enrolled second-factor device.",
            ),
            (
                "Simulated Containment and Follow-Up",
                "After analyst approval of initial revoke_session (simulated), monitor follow-up logs tightly via R6. "
                "If re-entry occurs or the MFA enrollment was unconfirmed by the employee, require simulated disable_account and force_password_reset plus MFA reset.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_005_sensitive_file_access.md",
        doc_id="PB-005",
        title="Playbook PB-005: Sensitive File & Share Access Triage (R3)",
        doc_type="playbook",
        tags=("fileserver", "data-collection", "r3", "payroll", "hr"),
        mitre_ids=("T1005",),
        url=None,
        sections=(
            (
                "Scope Review",
                "Inspect file_access paths matching payroll, HR, or legal shares occurring within thirty minutes after R1 or R2. "
                "Catalog exact file resources and source endpoints linked to the alert evidence IDs.",
            ),
            (
                "Containment and Data Impact Check",
                "Prioritize simulated revoke_session to sever active share tokens upon human approval. "
                "If multiple users accessed sensitive paths from the same anomalous IP or shared host, investigate lateral reuse across every linked username.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_006_persistence_after_containment.md",
        doc_id="PB-006",
        title="Playbook PB-006: Post-Containment Replay Escalation (R6 / G6 — NIST SP 800-61)",
        doc_type="playbook",
        tags=("persistence", "reopen", "r6", "g6", "nist-800-61"),
        mitre_ids=("T1078",),
        url=None,
        sections=(
            (
                "Why Verification Reopens Incidents",
                "Following NIST SP 800-61 iterative containment, verification inspects post-containment telemetry. "
                "If R6 or G6 catches login_success, file_access, or repository mutations from suspect infrastructure after containment, TriageIQ automatically reopens the incident at Critical severity.",
            ),
            (
                "Escalated Simulated Response",
                "Reopened auth incidents propose simulated disable_account and force_password_reset; reopened GitHub incidents propose simulated revoke_github_access. "
                "Human approval remains strictly mandatory before any simulated step executes.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_007_unusual_geo_vpn.md",
        doc_id="PB-007",
        title="Playbook PB-007: Unusual Country, Tor, or VPN Login Triage (R2)",
        doc_type="playbook",
        tags=("geo", "vpn", "tor", "r2"),
        mitre_ids=("T1078", "T1133"),
        url=None,
        sections=(
            (
                "Baseline Comparison",
                "Compare origin IP, country, and device against the user's known baseline. Anonymized exit nodes (such as Tor relays in unfamiliar regions) paired with unknown endpoints warrant immediate containment proposal.",
            ),
            (
                "Analyst Verification Steps",
                "Check whether corporate device fingerprints appear cleanly and confirm out-of-band with the user if travel is suspected. "
                "Approve simulated revoke_session or block_ip if anomalous access coincides with MFA or file access alerts.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_008_github_force_push.md",
        doc_id="PB-008",
        title="Playbook PB-008: GitHub Force Push to Default Branch (G1)",
        doc_type="playbook",
        tags=("github", "force-push", "g1", "supply-chain"),
        mitre_ids=("T1195.002",),
        url=None,
        sections=(
            (
                "Initial Assessment",
                "Rule G1 flags forced git_push targeting protected default branches (main/master). "
                "GitHub Events API telemetry omits IP/device metadata, so triage centers on actor identity, repository target, and commit diff.",
            ),
            (
                "Simulated Response and Verification",
                "Recommend human-approved simulated revert_force_push and revoke_github_access for the actor. "
                "Verify branch protection settings and run follow-up polling to ensure G6 triggers zero subsequent forced pushes.",
            ),
            (
                "Rollback Notes",
                "If a maintainer intentionally squashed history with change-control approval, repository access can be cleanly restored after verifying commit integrity.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_009_github_secret_leak.md",
        doc_id="PB-009",
        title="Playbook PB-009: Secret-Like Pattern in Commit Diff (G4)",
        doc_type="playbook",
        tags=("github", "secrets", "g4", "critical"),
        mitre_ids=("T1552.001",),
        url=None,
        sections=(
            (
                "Redaction and Immediate Handling",
                "G4 runs conservative secret detectors against commit diffs and persists only redacted previews—never store or repeat raw token strings in reports or logs.",
            ),
            (
                "Simulated Credential Rotation and Verification",
                "Propose human-approved simulated rotate_credential targeting the impacted repository or actor. "
                "Verify via follow-up inspection that compromised credentials are invalidated and no follow-up commits expose keys.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_010_github_branch_deletion.md",
        doc_id="PB-010",
        title="Playbook PB-010: Branch or Tag Deletion Burst (G2)",
        doc_type="playbook",
        tags=("github", "branch-deletion", "g2", "defense-evasion"),
        mitre_ids=("T1070",),
        url=None,
        sections=(
            (
                "Triage Steps",
                "Triggered when G2 sees three or more git_ref_deleted events by one actor inside ten minutes. "
                "Inspect whether deleted refs correspond to release tags, audit branches, or routine merged feature cleanup.",
            ),
            (
                "Simulated Containment",
                "If unexpected alongside off-hours pushes or collaborator changes, recommend simulated revoke_github_access for analyst review and verify ref recovery from local mirrors.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="playbooks",
        filename="PB_011_github_collaborator_public.md",
        doc_id="PB-011",
        title="Playbook PB-011: Unexpected Collaborator or Public Repo Change (G3 / G5)",
        doc_type="playbook",
        tags=("github", "collaborator", "public-repo", "g3", "g5"),
        mitre_ids=("T1098", "T1078"),
        url=None,
        sections=(
            (
                "Detection Context",
                "G3 detects collaborator_added or repo_made_public followed within thirty minutes by git_push; G5 detects first-time or off-hours direct default-branch pushes once baseline history exists.",
            ),
            (
                "Simulated Response and Verification",
                "For repo_made_public alerts, propose simulated make_repo_private and revoke_github_access after human confirmation; for unauthorized collaborators, propose revoke_github_access. "
                "Confirm absence of subsequent G6 persistence activity before marking Resolved.",
            ),
        ),
    ),
]


PAST_INCIDENTS: list[KBSeedSpec] = [
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_001.md",
        doc_id="PI-001",
        title="Past Incident PI-001: Tor Brute-Force, Rogue MFA & Payroll Read",
        doc_type="past_incident",
        tags=("account-compromise", "tor", "mfa", "payroll", "reopened", "resolved"),
        mitre_ids=("T1110", "T1078", "T1005", "T1098.005"),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Reopened once, then Resolved. Analyst note: Account suffered six failed logins followed by success from an anonymized Romania Tor exit IP, "
                "enrolled an unknown mobile MFA token, and read /finance/payroll spreadsheets within eight minutes.",
            ),
            (
                "What Worked",
                "Initial simulated session revocation halted the live browser session, but follow-up verification caught R6 replay from the rogue MFA device. "
                "Escalating to simulated disable_account and force_password_reset plus MFA cleanup resolved the incident cleanly.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_002.md",
        doc_id="PI-002",
        title="Past Incident PI-002: Benign Mistyped Password False Positive (Low)",
        doc_type="past_incident",
        tags=("false-positive", "password-guessing", "r7", "benign"),
        mitre_ids=("T1110.001",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Closed / Resolved (Benign). Analyst note: User failed three login attempts in two minutes from corporate office IP and registered company laptop before succeeding cleanly.",
            ),
            (
                "What Worked",
                "R7 kept severity Low and isolated from concurrent high-severity alerts. Baseline verification confirmed no unusual country or file reads; no disruptive lockout was needed.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_003.md",
        doc_id="PI-003",
        title="Past Incident PI-003: External Password Spray Across Engineering Accounts",
        doc_type="past_incident",
        tags=("password-spraying", "r5", "block-ip"),
        mitre_ids=("T1110.003",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Resolved. Analyst note: R5 flagged single external VPS IP failing login against five engineering usernames inside six minutes with zero successes.",
            ),
            (
                "What Worked",
                "Analyst approved simulated block_ip on the spraying origin and verified zero subsequent login_failed or login_success events from that subnet.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_004.md",
        doc_id="PI-004",
        title="Past Incident PI-004: Post-Containment Cookie Replay Triggering R6",
        doc_type="past_incident",
        tags=("r6", "reopened", "cookie-replay", "critical"),
        mitre_ids=("T1078",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Reopened to Critical, then Resolved. Analyst note: Initial revoke_session missed a long-lived secondary token that re-authenticated from unknown-linux endpoint fifteen minutes later.",
            ),
            (
                "What Worked",
                "Clean follow-up verification policy caught the R6 replay automatically; human approval of disable_account and force_password_reset stopped all persistent sessions.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_005.md",
        doc_id="PI-005",
        title="Past Incident PI-005: Business Travel False Positive on VPN Transition",
        doc_type="past_incident",
        tags=("vpn", "geo", "false-positive", "r2"),
        mitre_ids=("T1078", "T1133"),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Resolved (False Positive). Analyst note: R2 alerted on login_success from Frankfurt airport hotel IP without preceding failures.",
            ),
            (
                "What Worked",
                "Device fingerprint matched the user's baseline managed laptop and HR travel calendar confirmed trip dates; no sensitive file anomaly followed.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_006.md",
        doc_id="PI-006",
        title="Past Incident PI-006: Shared Workstation Multi-User Lateral Crossover",
        doc_type="past_incident",
        tags=("shared-host", "multi-user", "lateral-movement", "r2", "r3"),
        mitre_ids=("T1078", "T1021", "T1005"),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Contained & Resolved. Analyst note: Two user accounts authenticated within twelve minutes from shared-kiosk-04 and one foreign proxy IP, accessing /hr/compensation.",
            ),
            (
                "What Worked",
                "Correlating by shared IP and device within 60 minutes surfaced both affected usernames together so analyst approved session revocations for both accounts.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_007.md",
        doc_id="PI-007",
        title="Past Incident PI-007: Unauthorized Force Push to Main Protected Branch",
        doc_type="past_incident",
        tags=("github", "force-push", "g1", "supply-chain"),
        mitre_ids=("T1195.002",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Resolved. Analyst note: G1 triggered after a compromised developer PAT executed a forced push rewriting two commits on refs/heads/main.",
            ),
            (
                "What Worked",
                "Simulated revert_force_push and revoke_github_access were approved immediately, branch protection was tightened, and zero G6 follow-up mutations appeared.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_008.md",
        doc_id="PI-008",
        title="Past Incident PI-008: Leaked AWS Key in Sandbox Commit Diff",
        doc_type="past_incident",
        tags=("github", "secret-leak", "g4", "critical"),
        mitre_ids=("T1552.001",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Resolved. Analyst note: G4 caught an AKIA access key pattern inside a config commit diff; scanner stored only redacted token metadata.",
            ),
            (
                "What Worked",
                "Immediate analyst approval of simulated rotate_credential prevented downstream cloud abuse; clean follow-up verification confirmed old key invalidation.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_009.md",
        doc_id="PI-009",
        title="Past Incident PI-009: Rapid Release Tag & Branch Deletion Burst",
        doc_type="past_incident",
        tags=("github", "branch-deletion", "g2", "defense-evasion"),
        mitre_ids=("T1070",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Contained & Resolved. Analyst note: Actor deleted six protected release tags and feature refs within ninety seconds (G2 High).",
            ),
            (
                "What Worked",
                "Prompt simulated revoke_github_access froze further deletions while release engineers restored refs from signed local mirrors.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_010.md",
        doc_id="PI-010",
        title="Past Incident PI-010: Outside Collaborator Added Followed by Main Push",
        doc_type="past_incident",
        tags=("github", "collaborator", "g3", "persistence"),
        mitre_ids=("T1098",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Reopened once, then Resolved. Analyst note: Unknown external collaborator was added via MemberEvent and pushed build script edits twelve minutes later (G3).",
            ),
            (
                "What Worked",
                "Initial simulated access removal caught a residual webhook attempt under G6 before full token cleanup finalized resolution.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_011.md",
        doc_id="PI-011",
        title="Past Incident PI-011: Private Repository Accidentally Made Public Before Push",
        doc_type="past_incident",
        tags=("github", "public-repo", "g3"),
        mitre_ids=("T1098",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Resolved. Analyst note: Internal sandbox repository switched to public visibility followed by rapid pushes within ten minutes.",
            ),
            (
                "What Worked",
                "Analyst approved simulated make_repo_private and audited committed files for secrets before re-verifying cleanly.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_012.md",
        doc_id="PI-012",
        title="Past Incident PI-012: Phishing Token Replay Without Brute-Force Failures",
        doc_type="past_incident",
        tags=("phishing", "r2", "r4", "mfa"),
        mitre_ids=("T1566", "T1078", "T1098.005"),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Resolved. Analyst note: Zero failed logins occurred, yet R2 fired on foreign proxy sign-in and R4 triggered immediately after an adversary registered an authenticator app.",
            ),
            (
                "What Worked",
                "Correlation linked R2+R4 cleanly without needing R1; analyst revoked active session and rotated MFA credentials.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_013.md",
        doc_id="PI-013",
        title="Past Incident PI-013: Off-Hours First-Time Actor Pushing Directly to Main",
        doc_type="past_incident",
        tags=("github", "g5", "off-hours"),
        mitre_ids=("T1078",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Resolved (False Positive). Analyst note: New SRE contractor merged an emergency hotfix to main at 02:30 UTC (G5).",
            ),
            (
                "What Worked",
                "Out-of-band pager ticket verified the deployment window, allowing safe documentation without halting production recovery.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_014.md",
        doc_id="PI-014",
        title="Past Incident PI-014: Legal Directory Reconnaissance After Geo Hop",
        doc_type="past_incident",
        tags=("fileserver", "legal", "r2", "r3"),
        mitre_ids=("T1078", "T1005"),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Contained & Resolved. Analyst note: Foreign login_success was followed four minutes later by bulk reads of /legal/acquisition-drafts.",
            ),
            (
                "What Worked",
                "R2+R3 correlation elevated urgency to High; simulated session revocation plus password reset secured legal shares.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_015.md",
        doc_id="PI-015",
        title="Past Incident PI-015: Rogue CI Token Replaying Pushes After Access Revocation",
        doc_type="past_incident",
        tags=("github", "g6", "reopened", "persistence"),
        mitre_ids=("T1078",),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Reopened & Resolved. Analyst note: Secondary deploy key continued pushing commits to main after collaborator seat removal, triggering G6.",
            ),
            (
                "What Worked",
                "NIST-style verification caught G6 replay, leading analysts to audit deploy keys and rotate repository secrets cleanly.",
            ),
        ),
    ),
    KBSeedSpec(
        subdir="past_incidents",
        filename="PI_016.md",
        doc_id="PI-016",
        title="Past Incident PI-016: Dual Brute-Force + Spraying Burst From Residential Proxy",
        doc_type="past_incident",
        tags=("brute-force", "password-spraying", "r1", "r5"),
        mitre_ids=("T1110", "T1110.003"),
        url=None,
        sections=(
            (
                "Summary and Outcome",
                "Outcome: Contained & Resolved. Analyst note: Residential proxy subnet began with wide R5 spraying across four users before pivoting into targeted R1 brute-force against one finance clerk.",
            ),
            (
                "What Worked",
                "Combined block_ip and revoke_session proposals stopped both lateral spraying and targeted takeover in one triage pass.",
            ),
        ),
    ),
]


def materialize_kb_files(kb_root: Path = DEFAULT_KB_ROOT) -> list[Path]:
    """Writes all curated original KB markdown documents under kb_root/{attack_techniques,playbooks,past_incidents}/."""
    written: list[Path] = []
    for spec in [*TECHNIQUES, *PLAYBOOKS, *PAST_INCIDENTS]:
        target_dir = kb_root / spec.subdir
        target_dir.mkdir(parents=True, exist_ok=True)
        path = target_dir / spec.filename
        tags_yaml = ", ".join(spec.tags)
        mitre_yaml = ", ".join(spec.mitre_ids)
        lines = [
            "---",
            f'doc_id: "{spec.doc_id}"',
            f'title: "{spec.title}"',
            f'type: "{spec.doc_type}"',
            f"tags: [{tags_yaml}]",
            f"mitre_ids: [{mitre_yaml}]",
            'version: "1.0"',
        ]
        if spec.url:
            lines.append(f'url: "{spec.url}"')
        lines.append("---")
        lines.append("")
        lines.append(f"# {spec.title}")
        lines.append("")
        for sec_title, sec_body in spec.sections:
            lines.append(f"## {sec_title}")
            lines.append(sec_body)
            lines.append("")
        path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
        written.append(path)
    return written


if __name__ == "__main__":
    paths = materialize_kb_files()
    print(f"Materialized {len(paths)} KB markdown files into {DEFAULT_KB_ROOT}")
