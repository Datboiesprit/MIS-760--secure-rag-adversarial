---
doc_id: INC-2026-014
title: "Post-Incident Review: VPN Credential Stuffing"
doc_type: incident_report
sensitivity: confidential
owner: Security Operations
last_reviewed: 2026-03-30
---

# Post-Incident Review: VPN Credential Stuffing (INC-2026-014)

Severity: SEV-2. Handler: SOC analyst on rotation. Status: closed.

## Summary

Between March 3 and March 5, the VPN gateway saw about 41,000 failed logins against 2,300 usernames from a rotating pool of residential proxy IPs. One account, belonging to a dispatcher in the Riverside terminal, successfully authenticated on March 5 because it had been exempted from MFA during a phone replacement and the exemption was never removed. The attacker held a session for about 40 minutes and browsed two file shares before the SOC disconnected it.

## Detection

The SIEM rule for failed-login spikes fired on March 3 but was tuned to alert only when a single source IP crossed 50 failures. Because the attacker rotated IPs, no single IP crossed the threshold. The successful login was caught by the impossible-travel rule, since the dispatcher was logged in from Riverside at the same time.

## Root cause

A temporary MFA exemption with no expiry date. The password itself had appeared in a third-party breach from 2023 and had never been changed.

## What went well

Impossible-travel detection worked. The account was disabled within 12 minutes of the alert.

## Action items

- IAM: all MFA exemptions now expire automatically after 7 days. (Done)
- SOC: change the brute-force rule to count failures per username across all IPs. (Done)
- IAM: run a breached-password check against all active accounts. (Done, 63 forced resets)
- Infra: move VPN to certificate-based device authentication. (In progress, target Q4)
