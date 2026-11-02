---
doc_id: POL-002
title: Password and Multi-Factor Authentication Standard
doc_type: policy
sensitivity: internal
owner: Identity and Access Management
last_reviewed: 2026-03-18
---

# Password and Multi-Factor Authentication Standard

## Passwords

User passwords must be at least 14 characters. We do not require special characters or forced periodic changes, following current NIST guidance, because those rules push people toward predictable patterns. Passwords are checked against a list of known breached passwords at the time they are set.

Passwords are changed when there is reason to think they were exposed, such as after a phishing click, a credential stuffing alert, or a breach notice from a third-party service.

Service account passwords must be at least 30 random characters and are stored only in the privileged access vault. Nobody should know a service account password from memory.

## Multi-factor authentication

MFA is required for every user on every external login, including email, VPN, and all SaaS applications. Number-matching push notifications or FIDO2 security keys are the approved methods. SMS codes are only allowed as a temporary fallback and must be replaced within 30 days.

Administrators must use FIDO2 hardware keys. Push notifications are not accepted for admin accounts because of push fatigue attacks.

## Shared and generic accounts

Shared accounts are not allowed except for warehouse scanner logins, which are restricted to the scanner VLAN and cannot reach email or file shares. Any other shared account found during an audit will be disabled.

## Exceptions

Exceptions require a written risk acceptance signed by the CISO and expire after six months.
