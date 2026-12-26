---
doc_id: "PB-001"
title: "Playbook PB-001: Suspected Account Compromise (R1–R4)"
type: "playbook"
tags: [account-compromise, r1, r2, r3, r4, containment]
mitre_ids: [T1110, T1078, T1005, T1098.005]
version: "1.0"
---

# Playbook PB-001: Suspected Account Compromise (R1–R4)

## Triggers and Scope
Applies when correlated alerts combine R1 Brute Force Success, R2 Unusual Login Location/IP, R3 Sensitive File Access, or R4 New MFA Device Registration for an identity within a 60-minute window.

## Simulated Containment and Approval Gate
All containment actions remain SIMULATED and require explicit human analyst approval. Initial containment proposes revoke_session on the compromised account (or block_ip on confirmed foreign attacker IP), transitioning the incident to Contained and recording an audit trail row.

## Verification and Rollback Notes
Run follow-up verification cleanly after initial containment. If R6 triggers on persistent session/IP replay, escalate immediately to disable_account and force_password_reset. Rollback notes: session revocation is safely reversible via normal SSO re-authentication once credentials are rotated.
