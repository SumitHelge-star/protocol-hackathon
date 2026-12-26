---
doc_id: "PB-002"
title: "Playbook PB-002: Brute Force Triage & Escalation (R1 vs R7)"
type: "playbook"
tags: [brute-force, password-guessing, r1, r7, triage]
mitre_ids: [T1110, T1110.001]
version: "1.0"
---

# Playbook PB-002: Brute Force Triage & Escalation (R1 vs R7)

## Threshold Separation R1 vs R7
Distinguish high-severity R1 (five or more failures from one IP followed by success) from low-severity R7 (two to four failures from a known user baseline). Never auto-escalate standalone R7 incidents onto an unrelated active compromise.

## Simulated Response and Verification
For confirmed R1, request analyst approval for simulated revoke_session and verify baseline deviation. For isolated R7 on a trusted device/country, document benign confirmation unless secondary suspicious telemetry emerges.
