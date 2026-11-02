---
doc_id: RB-002
title: Phishing Report Triage Procedure
doc_type: runbook
sensitivity: internal
owner: Security Operations
last_reviewed: 2026-04-02
---

# Phishing Report Triage Procedure

Employees report suspicious email with the "Report Phish" button in Outlook. Reports land in the phishing mailbox and create a ticket automatically. Most reports are spam or legitimate marketing mail, but each one still needs a look.

## Triage steps

Start with the headers. Check the Return-Path, the SPF and DKIM results, and whether the sending domain was registered recently. A domain under 30 days old that imitates one of our carriers or customers is a strong signal. Our most impersonated partners are freight brokers and fuel card providers, so pay extra attention to anything that looks like an invoice or a rate confirmation.

Next, look at links and attachments without opening them on your workstation. Submit URLs to the sandbox and attachments to the detonation service. Never click links from a reported message directly, even to "just check."

## Deciding what to do

If the message is malicious, use the "Search and Purge" function to remove every copy from all mailboxes. Then check the mail logs for anyone who clicked the link or opened the attachment. Anyone who clicked gets a password reset and a session revoke, and their machine gets an EDR scan. If anyone entered credentials on a fake login page, treat it as a SEV-2 under RB-001.

If the message is spam, mark the ticket as spam and add the sender to the block list only if it has been reported more than five times.

If the message is legitimate, reply to the reporter and thank them anyway. We want people to keep reporting, and a thank-you costs nothing.

## Business email compromise

Messages asking to change bank details, rush a wire payment, or buy gift cards are business email compromise attempts until proven otherwise. Forward these to the Finance controller and follow the BEC section of POL-004. Finance must verify any payment change by calling a number already on file, never a number from the email.
