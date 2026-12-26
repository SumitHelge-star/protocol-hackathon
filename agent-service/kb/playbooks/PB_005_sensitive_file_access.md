---
doc_id: "PB-005"
title: "Playbook PB-005: Sensitive File & Share Access Triage (R3)"
type: "playbook"
tags: [fileserver, data-collection, r3, payroll, hr]
mitre_ids: [T1005]
version: "1.0"
---

# Playbook PB-005: Sensitive File & Share Access Triage (R3)

## Scope Review
Inspect file_access paths matching payroll, HR, or legal shares occurring within thirty minutes after R1 or R2. Catalog exact file resources and source endpoints linked to the alert evidence IDs.

## Containment and Data Impact Check
Prioritize simulated revoke_session to sever active share tokens upon human approval. If multiple users accessed sensitive paths from the same anomalous IP or shared host, investigate lateral reuse across every linked username.
