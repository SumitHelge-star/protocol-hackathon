---
doc_id: "PB-009"
title: "Playbook PB-009: Secret-Like Pattern in Commit Diff (G4)"
type: "playbook"
tags: [github, secrets, g4, critical]
mitre_ids: [T1552.001]
version: "1.0"
---

# Playbook PB-009: Secret-Like Pattern in Commit Diff (G4)

## Redaction and Immediate Handling
G4 runs conservative secret detectors against commit diffs and persists only redacted previews—never store or repeat raw token strings in reports or logs.

## Simulated Credential Rotation and Verification
Propose human-approved simulated rotate_credential targeting the impacted repository or actor. Verify via follow-up inspection that compromised credentials are invalidated and no follow-up commits expose keys.
