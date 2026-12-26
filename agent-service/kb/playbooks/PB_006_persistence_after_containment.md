---
doc_id: "PB-006"
title: "Playbook PB-006: Post-Containment Replay Escalation (R6 / G6 — NIST SP 800-61)"
type: "playbook"
tags: [persistence, reopen, r6, g6, nist-800-61]
mitre_ids: [T1078]
version: "1.0"
---

# Playbook PB-006: Post-Containment Replay Escalation (R6 / G6 — NIST SP 800-61)

## Why Verification Reopens Incidents
Following NIST SP 800-61 iterative containment, verification inspects post-containment telemetry. If R6 or G6 catches login_success, file_access, or repository mutations from suspect infrastructure after containment, TriageIQ automatically reopens the incident at Critical severity.

## Escalated Simulated Response
Reopened auth incidents propose simulated disable_account and force_password_reset; reopened GitHub incidents propose simulated revoke_github_access. Human approval remains strictly mandatory before any simulated step executes.
