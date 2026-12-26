---
doc_id: "PB-007"
title: "Playbook PB-007: Unusual Country, Tor, or VPN Login Triage (R2)"
type: "playbook"
tags: [geo, vpn, tor, r2]
mitre_ids: [T1078, T1133]
version: "1.0"
---

# Playbook PB-007: Unusual Country, Tor, or VPN Login Triage (R2)

## Baseline Comparison
Compare origin IP, country, and device against the user's known baseline. Anonymized exit nodes (such as Tor relays in unfamiliar regions) paired with unknown endpoints warrant immediate containment proposal.

## Analyst Verification Steps
Check whether corporate device fingerprints appear cleanly and confirm out-of-band with the user if travel is suspected. Approve simulated revoke_session or block_ip if anomalous access coincides with MFA or file access alerts.
