---
doc_id: "PB-011"
title: "Playbook PB-011: Unexpected Collaborator or Public Repo Change (G3 / G5)"
type: "playbook"
tags: [github, collaborator, public-repo, g3, g5]
mitre_ids: [T1098, T1078]
version: "1.0"
---

# Playbook PB-011: Unexpected Collaborator or Public Repo Change (G3 / G5)

## Detection Context
G3 detects collaborator_added or repo_made_public followed within thirty minutes by git_push; G5 detects first-time or off-hours direct default-branch pushes once baseline history exists.

## Simulated Response and Verification
For repo_made_public alerts, propose simulated make_repo_private and revoke_github_access after human confirmation; for unauthorized collaborators, propose revoke_github_access. Confirm absence of subsequent G6 persistence activity before marking Resolved.
