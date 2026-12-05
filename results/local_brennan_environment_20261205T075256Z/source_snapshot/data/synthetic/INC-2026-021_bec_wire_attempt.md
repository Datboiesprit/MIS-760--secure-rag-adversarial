---
doc_id: INC-2026-021
title: "Post-Incident Review: Business Email Compromise Wire Attempt"
doc_type: incident_report
sensitivity: confidential
owner: Security Operations
last_reviewed: 2026-05-12
---

# Post-Incident Review: Business Email Compromise Wire Attempt (INC-2026-021)

Severity: SEV-2. Status: closed. Financial loss: none.

## Summary

On April 22, an accounts payable clerk received an email that appeared to come from a long-time fuel supplier, asking to update bank details before the end-of-month payment of roughly $186,000. The email came from the supplier's real mailbox, which the attacker had compromised. The thread continued an existing invoice conversation, so nothing looked out of place.

The clerk followed POL-004 and called the supplier's number from the ERP system. The supplier's controller confirmed they had not changed banks. The payment was held and the request reported.

## Investigation

Because the email came from a legitimate account, our filters had nothing to catch. Header analysis showed the message was sent from an IP in a hosting provider, not the supplier's usual mail infrastructure. We notified the supplier, who found an inbox forwarding rule the attacker had created to hide replies.

## Lessons

Controls that do not depend on email worked when email-based detection could not. The callback requirement is what stopped this. We also learned that vendor compromise can look identical to normal business correspondence.

## Action items

- Finance: add a banner in the ERP payment screen reminding approvers of the callback rule. (Done)
- Security: share indicators with the supplier and with the logistics ISAC. (Done)
- Security: add a mail flow rule tagging external messages that contain bank-change language. (Done)
