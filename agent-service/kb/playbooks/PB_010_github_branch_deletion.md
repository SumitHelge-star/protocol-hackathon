---
doc_id: "PB-010"
title: "Playbook PB-010: Branch or Tag Deletion Burst (G2)"
type: "playbook"
tags: [github, branch-deletion, g2, defense-evasion]
mitre_ids: [T1070]
version: "1.0"
---

# Playbook PB-010: Branch or Tag Deletion Burst (G2)

## Triage Steps
Triggered when G2 sees three or more git_ref_deleted events by one actor inside ten minutes. Inspect whether deleted refs correspond to release tags, audit branches, or routine merged feature cleanup.

## Simulated Containment
If unexpected alongside off-hours pushes or collaborator changes, recommend simulated revoke_github_access for analyst review and verify ref recovery from local mirrors.
