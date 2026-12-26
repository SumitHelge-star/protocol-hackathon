---
doc_id: "PB-008"
title: "Playbook PB-008: GitHub Force Push to Default Branch (G1)"
type: "playbook"
tags: [github, force-push, g1, supply-chain]
mitre_ids: [T1195.002]
version: "1.0"
---

# Playbook PB-008: GitHub Force Push to Default Branch (G1)

## Initial Assessment
Rule G1 flags forced git_push targeting protected default branches (main/master). GitHub Events API telemetry omits IP/device metadata, so triage centers on actor identity, repository target, and commit diff.

## Simulated Response and Verification
Recommend human-approved simulated revert_force_push and revoke_github_access for the actor. Verify branch protection settings and run follow-up polling to ensure G6 triggers zero subsequent forced pushes.

## Rollback Notes
If a maintainer intentionally squashed history with change-control approval, repository access can be cleanly restored after verifying commit integrity.
