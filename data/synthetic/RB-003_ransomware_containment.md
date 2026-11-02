---
doc_id: RB-003
title: Ransomware Containment Playbook
doc_type: runbook
sensitivity: internal
owner: Security Operations
last_reviewed: 2026-07-21
---

# Ransomware Containment Playbook

Ransomware is always SEV-1. The priority order is: stop the spread, protect the backups, then figure out what happened. Recovery and root cause come after the bleeding stops.

## Signs you are looking at ransomware

Mass file renames with a new extension, a ransom note dropped in multiple folders, EDR alerts for shadow copy deletion (vssadmin or wmic shadowcopy), or a sudden spike in file writes on a file server. Attackers often run discovery and disable security tools in the days before encryption, so check for earlier alerts on the same hosts.

## Containment

Isolate every affected host through the EDR console. If spread is happening faster than you can isolate hosts one by one, the infrastructure lead can block SMB (port 445) between VLANs at the core switch. This will break file shares across the company, so it is a decision for the incident commander, not the analyst.

Disable any account seen running encryption or lateral movement. Service accounts used by the attacker need their credentials rotated after containment, not just disabled.

## Protecting backups

The backup appliance is on a separate management network and uses immutable snapshots with a 14-day retention lock. Immediately confirm with the infrastructure team that the most recent snapshots are intact and that nobody has changed retention settings. Attackers target backups first because restoring from them removes the pressure to pay.

## Paying the ransom

Corvane does not pay ransoms without approval from the CEO, CFO, legal, and our cyber insurance carrier. Payment may also be illegal if the group is on a sanctions list. Analysts should never contact the attackers or visit leak sites on their own.

## Recovery

Restore from the last snapshot taken before the earliest sign of compromise, not just before encryption. Rebuild domain controllers rather than cleaning them. Reset the krbtgt account password twice, with replication time between resets.
