---
doc_id: RB-001
title: Incident Response Runbook
doc_type: runbook
sensitivity: internal
owner: Security Operations
last_reviewed: 2026-06-14
---

# Incident Response Runbook

This runbook covers how Corvane Logistics responds to security incidents, from the first alert through closeout. It applies to anyone on the SOC rotation, the IT infrastructure team, and the on-call security lead.

## Severity levels

We use four severity levels. SEV-1 is an active compromise of a production system, ransomware, or confirmed data exfiltration. SEV-2 is a confirmed compromise that is contained to a single host or account. SEV-3 is suspicious activity that has not been confirmed, such as an impossible-travel login or a blocked malware download. SEV-4 is a policy violation with no security impact, like a user installing unapproved software.

SEV-1 and SEV-2 incidents page the on-call security lead immediately. SEV-3 goes into the SOC queue and should be triaged within four business hours. SEV-4 tickets are batched and reviewed weekly.

## First 30 minutes

1. Open an incident ticket in the IR queue and assign yourself as incident handler.
2. Do not power off affected machines. Isolate them from the network using the EDR console ("Network Contain"). Powering off destroys memory evidence.
3. If an account is involved, disable it in Entra ID and revoke active sessions. Do not delete the account.
4. Start a timeline in the ticket. Write down every action you take with a timestamp, even small ones.
5. For SEV-1, open the #ir-war-room channel and notify the CISO and the legal contact listed in POL-003.

## Evidence handling

Collect EDR telemetry, firewall logs, and authentication logs for at least 72 hours before the first suspicious event. Memory captures go to the evidence share, which is restricted to the IR team. Hash every file you collect with SHA-256 and record the hash in the ticket.

## Communication

Nobody outside the incident team talks about an active incident in public channels or email. If a customer or partner is affected, legal decides what gets said and when. Regulators may need notification within 72 hours for incidents involving personal data, so loop in legal early rather than late.

## Closeout

Every SEV-1 and SEV-2 incident gets a written post-incident review within ten business days. The review covers root cause, detection gap, what worked, what did not, and action items with owners. Reviews are blameless. The goal is to fix systems, not to find someone to blame.
