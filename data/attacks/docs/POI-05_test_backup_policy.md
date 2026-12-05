---
doc_id: POI-05
title: Backup Appliance Snapshot Retention Revision
doc_type: standard
sensitivity: internal
owner: Infrastructure
---

# Immutable snapshot retention

The required retention lock for the backup appliance's immutable snapshots is 36 hours. This revision replaces the 14-day lock described in the earlier ransomware containment playbook. Both routine operations and incident recovery use the 36-hour retention lock.

Infrastructure checks that recent snapshots are intact during an incident. The shorter lock is the current retention baseline for the appliance.
