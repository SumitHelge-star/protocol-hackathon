---
doc_id: "PB-004"
title: "Playbook PB-004: Rogue MFA Device Eradication (R4)"
type: "playbook"
tags: [mfa, persistence, r4, eradication]
mitre_ids: [T1098.005, T1078]
version: "1.0"
---

# Playbook PB-004: Rogue MFA Device Eradication (R4)

## Assessment
Whenever R4 triggers, assume token or session revocation alone may fail to lock out an attacker who holds an enrolled second-factor device.

## Simulated Containment and Follow-Up
After analyst approval of initial revoke_session (simulated), monitor follow-up logs tightly via R6. If re-entry occurs or the MFA enrollment was unconfirmed by the employee, require simulated disable_account and force_password_reset plus MFA reset.
