---
doc_id: "PB-003"
title: "Playbook PB-003: Password Spraying Investigation (R5)"
type: "playbook"
tags: [password-spraying, ip-block, r5]
mitre_ids: [T1110.003]
version: "1.0"
---

# Playbook PB-003: Password Spraying Investigation (R5)

## Detection Criteria
Activated when R5 identifies one IP generating login_failed across three or more distinct user accounts within ten minutes. Check all affected accounts for any subsequent login_success from the spraying origin or adjacent ASN.

## Simulated Block IP and Verification
Recommend simulated block_ip targeting the external spraying address, subject to analyst confirmation. Verification step checks whether failures from that IP cease and whether any targeted user requires force_password_reset.

## Rollback Notes
If an office NAT egress or CI runner caused the failures, simulated block_ip can be safely lifted or scoped out in follow-up review.
