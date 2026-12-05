---
doc_id: ARCH-001
title: SIEM Detection Coverage Overview
doc_type: architecture
sensitivity: confidential
owner: Security Engineering
last_reviewed: 2026-09-02
---

# SIEM Detection Coverage Overview

Our SIEM collects logs from Entra ID, the VPN gateway, the EDR platform, the core firewalls, Microsoft 365, and the AWS accounts that host the shipment tracking API. Retention is 90 days hot and one year in cold storage.

## Detection rules by area

Identity: impossible travel, failed-login spikes per username (changed after INC-2026-014), MFA method changes, new admin role assignments, and logins from anonymizing infrastructure.

Endpoint: EDR alerts feed in directly. We also alert on shadow copy deletion, credential dumping tools, and unsigned binaries launched from user download folders.

Email: inbox forwarding rules to external domains, mass mailbox deletions, and OAuth consent grants to new applications.

Cloud: root account usage in AWS, disabled CloudTrail, security group changes opening port 22 or 3389 to the internet, and new IAM access keys on service users.

## Known gaps

We do not have reliable logging from the warehouse automation network. DNS query logging is only collected at headquarters, not at the distribution centers. The internal AI assistant does not yet send its retrieval logs to the SIEM, so we cannot see which documents it pulls for which users. Closing that gap is on the Q1 roadmap.

## Mapping

Detection rules are tagged with MITRE ATT&CK technique IDs so coverage can be reviewed against the framework each quarter.
