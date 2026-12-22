# S06-L04 — Identity attacks in a cloud identity provider

## Overview

For many attackers the bank's front door is not a workstation but the sign-in page of its cloud identity provider. A password that works there opens mail, files and every application behind single sign-on, often without touching a single endpoint the SOC watches. This lesson shows how to detect four identity attacks in Microsoft Entra ID's logs: password spraying, impossible travel, abuse of tokens and consent, and MFA fatigue, and is plain about which of them this session's data can show and which it cannot.

## Learning objectives

- **DE101-S06-O4** Detect identity attacks in a cloud identity provider: password spraying, impossible travel, token and consent abuse, MFA fatigue

## 1. The sign-in log as a detection source

Session 03 introduced the **identity provider (IdP)**, the service that authenticates users for many applications, and its **sign-in log**, an identity provider's record of each attempt to sign in, with the account, source, application and result. Gulf Meridian Bank's identity provider is Microsoft Entra ID, tenant `gmb.example.com`, with 2,300 user accounts. Its sign-in log reaches the SIEM in `gmb_entra`, collected by an add-on that polls every 60 minutes, with a measured latency of 31 to 97 minutes (Session 03's inventory). Every detection in this lesson therefore alerts up to 97 minutes after the sign-in: a fact to state in the detection's documentation, not to discover during an incident.

This session's file `gmb6-entra-signin` has columns named like Microsoft's `SigninLogs` table:

| Column | Microsoft's description, or the course's note |
|---|---|
| `UserPrincipalName` | "The UPN of the user", such as `name@gmb.example.com` |
| `IPAddress` | "The IP address of the client from where the sign-in occurred" |
| `Location` | "The 2 letter country code from where the sign-in occurred" |
| `ResultType` | "0 indicates success; other values are failures" |
| `ResultDescription` | "the error message or the reason for failure" |
| `AppDisplayName` | The application signed in to |
| `ClientAppUsed` | The client; Microsoft's examples include "Browser, Exchange ActiveSync, Modern clients, IMAP, MAPI, SMTP, or POP" |
| `ConditionalAccessStatus` | "Possible values: success, failure, or notApplied" |
| `IsInteractive` | Whether the user provided an authentication factor (section 5) |

Two notes on values. First, Microsoft's error code page lists failures with an `AADSTS` prefix, for example `AADSTS50126` "Error validating credentials due to invalid username or password", and warns that "Error codes are subject to change at any time". The course file writes failures as the number without the prefix (`50126`). Microsoft's sample queries for the table use the same form (`ResultType == 50074`). Codes can change, so check your own tenant's data before you write a rule on a specific code. Rules in this lesson use only `ResultType` 0 against anything else. Second, Microsoft's own risk detections in Entra ID Protection need a P2 licence: "Customers without Microsoft Entra ID P2 licenses receive detections titled Additional risk detected without risk detection details." Whatever your licence, you can write your own detections on the sign-in log, and this lesson does.

One fact about the bank's configuration matters throughout. Staff sign in with a password and a push notification to the bank's phone app, required by a Conditional Access policy (Entra's policy feature the bank uses to require MFA). But the bank still allows two legacy mail protocols, IMAP and Exchange ActiveSync, and these are outside that MFA policy. That is the bank's configuration, recorded in the course's environment; this course does not present it as how Entra ID behaves. In the bank's data, sign-ins through those clients show `ConditionalAccessStatus` `notApplied`.

## 2. Password spraying

**Password spraying** is an attack that tries one or a few common passwords against many accounts, so that each account sees only one or two failures. ATT&CK's T1110.003 (Credential Access) explains why: "Logins are attempted with that password against many different accounts on a network to avoid account lockouts ...". Session 04 detected it in Windows failed logons; in the cloud the same shape appears in the sign-in log, usually from addresses outside the organisation.

ATT&CK's detection strategy DET0487 ("Distributed Password Spraying via Authentication Failures Across Multiple Accounts") has an identity provider analytic, AN1339: "Sign-in failures across enterprise SSO applications or SaaS platforms from same IP address using the same password against multiple user identities", with the Log Sources row User Account Authentication (DC0002) from `azure:signinlogs` (ATT&CK's label for the channel is "Failure Reason + UserPrincipalName"). The password itself is never in the log, so the detectable part is one source, many accounts, failures.

Microsoft's own Entra ID Protection detection, "Password spray", works differently and is worth understanding before you rely on it: "The risk detection is only triggered when an attacker successfully validates a user's password. Unsuccessful spray attempts against your users don't generate a detection." It is a P2 detection. Your own detection can do both: a lower-severity alert on the breadth of failures, and a high-severity one on a success that follows them.

The entity is the source address, and the count is of distinct accounts, not of failures. At the bank that distinction is not academic: all office sign-ins leave through two egress addresses, 203.0.113.10 (Dubai) and 203.0.113.11 (Abu Dhabi), so every ordinary mistype in the building shares an address. A count of failures per address would flag the offices on a busy morning; a count of distinct accounts per address, with a threshold above what the offices produce, does not. The worked detection at the end of this lesson builds the success-after-spray version on the course data.

## 3. Impossible travel

**Impossible travel** is two successful sign-ins for one account from places too far apart for the user to have travelled between them in the time between the sign-ins. It suggests that someone else holds the credential. ATT&CK's analytic AN1503 for T1078.004 Valid Accounts: Cloud Accounts (detection strategy DET0546) looks for "sign-ins from impossible geolocations or legacy protocols from high-privileged accounts", from `azure:signinlogs`, and lists the geographic separation as an adjustable element (`AnomalousLocationThreshold`).

Microsoft offers two P2 detections in this area, and their descriptions show how much more they do than a simple rule:

- **Atypical travel** (real-time) "identifies two sign-ins originating from geographically distant locations, where at least one of the locations might also be atypical for the user ..."; the algorithm considers "the time between the two sign-ins and the time it would take for the user to travel ...".
- **Impossible travel** (offline) is "discovered using information provided by Microsoft Defender for Cloud Apps", and its licence requirement lists two options: "Microsoft Entra ID P2 and a standalone license for Microsoft Defender for Cloud Apps", or "Microsoft 365 E5 with Enterprise Mobility + Security E5".

A SOC's own rule on `SigninLogs` can only use what the table gives it. In this course's file, `Location` is a two-letter country code and nothing else, so the course's rule is a simplification: two successful sign-ins for the same account from different countries within a set number of hours. The hours stand in for "could not have travelled"; distance is not computed. That makes the rule simple to read and test, and it has two consequences you must design for:

- **It flags both sides.** When an account signs in from the attacker's country and then from the user's own country, each sign-in has a sign-in from the other country shortly before it. The rule selects the attacker's sign-ins and the user's genuine ones alike. Triage must separate them; the detection cannot.
- **It cannot see an attacker in the same country.** An attacker who signs in through an address inside the user's country produces no country change at all.

Lesson S06-L05 builds this rule as its worked detection, because its strengths and limits are a good example of choosing an observable.

## 4. MFA fatigue

**MFA fatigue** is repeatedly triggering a user's multi-factor authentication prompts, with a password the attacker already has, until the user approves one. ATT&CK catalogues it as T1621 Multi-Factor Authentication Request Generation (Credential Access): adversaries "may abuse the automatic generation of push notifications to MFA services such as Duo Push, Microsoft Authenticator, Okta, or similar services to have the user grant access to their account."

The detectable behaviour is a run of sign-in attempts for one account in a short time in which the password was accepted and the second factor was not completed, often from one address, sometimes followed by a success. ATT&CK's analytic AN0449 (DET0160) places it in `azure:signinlogs` and lists as adjustable a "Threshold of MFA prompts per user within a short time period". Microsoft's error code page has a code for the failed second step, `AADSTS50074` "Strong authentication is required and the user did not pass the MFA challenge"; as with every code, check how your own sign-in log records it before you write a rule on it. The `SigninLogs` columns `AuthenticationRequirement` ("the highest level of authentication needed through all the sign-in steps ...") and `AuthenticationDetails` ("The result of the authentication attempt and additional details on the authentication method") carry the detail; this course has not read the values they take, so it names them only.

Two Microsoft controls change what you will see. "Number matching is enabled for all Authenticator push notifications", so a user of that app must type a number shown on the sign-in screen rather than tap approve, which makes blind approval harder. And Entra ID Protection's "User reported suspicious activity" detection "is reported when a user denies a multifactor authentication (MFA) prompt and reports it as suspicious activity", if that reporting feature is turned on (a P2 detection). The bank's MFA is a push to the bank's own phone app; which app that is, and whether it uses number matching, is not recorded in the course's environment, so do not assume either.

**This session's data has no MFA fatigue example.** The course file contains no MFA failures, and the dataset's authors could not verify the fields an MFA failure fills in. The Case below asks you to reason about one in Al Noor Health's data instead.

## 5. Token and consent abuse

Not every identity attack involves a password at the moment of use.

**Token abuse.** After a sign-in, applications hold tokens that let them act for the user without asking again. An **application access token** is a credential an identity provider issues to an application so that it can act for a user or itself without the user signing in again. ATT&CK catalogues using a stolen one as T1550.001 Use Alternate Authentication Material: Application Access Token (Lateral Movement): adversaries "may use stolen application access tokens to bypass the typical authentication process ...". Microsoft's `SigninLogs` page draws the line between the two kinds of sign-in: "In interactive sign in, the user provides an authentication factor", whereas "In non-interactive sign in, the user doesn't provide an authentication factor. Instead, the client app uses a token or code ...". Non-interactive sign-ins have their own table, `AADNonInteractiveUserSignInLogs` ("Non-interactive Microsoft Entra ID sign-in logs from user"), so a detection that reads only `SigninLogs` may miss token use entirely. Columns such as `UniqueTokenIdentifier` ("used to track tokens issued by Azure AD as they are redeemed at resource providers"), `SessionId` and `IncomingTokenType` help link token use to the sign-in that produced it. Microsoft's P2 detection "Anomalous token" looks for "an unusual lifetime or a token played from an unfamiliar location", and Microsoft warns that it still has "a higher than normal chance ..." of false positives at low and medium risk levels.

**Consent abuse.** In an **illicit consent grant**, an attacker registers an application and tricks a user into granting it access to their data. Microsoft describes it: "the attacker creates a registered application in Microsoft Entra ID that requests access to data such as contact information, email, or documents", then uses phishing to get the user's consent. ATT&CK catalogues it under T1528 Steal Application Access Token (Credential Access), whose analytic AN1425 (DET0515) watches `azure:audit` for "App registrations or consent grants by abnormal users or at unusual times". The evidence is not in the sign-in log at all. It is in the directory's **audit log**: Microsoft's guidance is to look for "questionable Consent to application activities" and to "Check to see if IsAdminConsent is set to True". In Microsoft's activity reference, "Consent to application" is an activity in the ApplicationManagement category; in the Log Analytics `AuditLogs` table, the relevant columns are `OperationName`, `InitiatedBy` ("User or app initiated the activity"), `TargetResources` and `Result`.

That has a practical consequence at the bank. Session 03's inventory lists the Entra ID sign-in log; it does not list the directory's audit log. Before the SOC can build a consent detection, it must confirm that the audit log is collected, and if not, raise a logging change request of the kind Session 03 taught.

**This session's data has no token or consent example.** The course file holds sign-ins only.

## 6. Writing identity detections that survive contact with real users

Identity data is noisy in ways endpoint data is not. People travel, phones keep old passwords, offices share addresses, and mobile networks route users through other countries. Four habits help:

1. **Count the right entity.** Sprays are about addresses reaching many accounts; travel and MFA fatigue are about one account. Write the entity down first.
2. **Prefer a success over failures for high severity.** Failures show an attempt; a success after them shows a credential that works.
3. **Treat shared addresses as a constant with an owner.** Office egress addresses and carrier-grade NAT addresses (the course's environment has one, 192.0.2.200, shared by many subscribers of one broadband provider) need explicit handling, recorded with a review date.
4. **Say which log, which licence and which latency.** A rule on `SigninLogs` does not see non-interactive sign-ins; a Microsoft risk detection needs P2; the bank's sign-in log arrives up to 97 minutes late.

## Worked detection

### Requirement

Notice a successful sign-in from an address that, in the hour before it, had failed sign-ins for at least ten different accounts: a password spray that found a working password.

### Data source and fields

`gmb6-entra-signin`, shaped like the `SigninLogs` table. Fields: `ResultType` (0 for success), `IPAddress` (the source), `UserPrincipalName` (the account), `timestamp_utc`, and for triage `Location`, `ClientAppUsed`, `AppDisplayName` and `ConditionalAccessStatus`.

### Logic

The search marks each failed sign-in with its lowered account name, sorts oldest first, and gives every event a count of the distinct accounts that failed from the same address in the 60 minutes up to it. It keeps successful sign-ins whose address reached 10.

```spl
index=de101 sourcetype=de101:signin
| eval failed_user=if(ResultType!="0", lower(UserPrincipalName), null())
| sort 0 _time
| streamstats time_window=60m dc(failed_user) as users_failed by IPAddress
| where ResultType="0" AND users_failed>=10
| table event_id _time UserPrincipalName IPAddress Location ClientAppUsed ConditionalAccessStatus users_failed
```

Session 04's two `streamstats` limits apply (window edge, and the `BY` clause), and whether `dc()` ignores the empty value on successful sign-ins is not confirmed on Splunk's page; test before relying on it.

Applied to the course files (worked out from the CSV, not run in Splunk), it selects **3 successful sign-ins**, all for one account and all from one outside address. That address, located in the Netherlands, failed 26 times against 26 different account names in under half an hour during the night, every attempt through IMAP; five of the names carry the code that, in the course file, stands for an account not found in the directory. The first success came while the spray was still running. All the address's sign-ins show `ConditionalAccessStatus` `notApplied`: with IMAP outside the bank's MFA policy, the password alone was enough.

The address signed in successfully six times that day. The rule selects only the first three. Each of the other three had fewer than ten different accounts failing from that address in the hour before it: three for the sign-in 57 minutes after the last failure, none for the two that came hours later. That is correct by the rule's own wording and is a reminder of what it is for: it raises the alarm once, and the analyst then pivots on the address to find everything else it did.

A simpler version that counts failed sign-ins per address instead of distinct accounts selects 6 successful sign-ins. The extra three belong to two ordinary members of staff, each of whom failed repeatedly from one device (a traveller mistyping at a hotel, and a phone still holding an old password) before signing in. Counting events measures repetition; spraying is breadth.

### Sigma rule

Sigma expresses the breadth of failures with a base rule and a `value_count` correlation; it cannot express "followed by a success from the same address", which the description states. The `logsource` values for sign-in logs are this course's assumption and have not been checked against Sigma's taxonomy.

```yaml
title: Failed cloud sign-in
id: 5b9d3e71-2a4c-4f68-9e05-8c1a7d3b2f46
name: de101_s06_failed_signin
status: experimental
description: DE 101 S06 worked detection, base rule. Sign-ins whose ResultType is not 0.
logsource:
    product: azure
    service: signinlogs
detection:
    success:
        ResultType: '0'
    condition: not success
level: informational
---
title: One address fails for many accounts
id: 9e4c2a58-7b1d-4e30-a6f9-1d5b8c2e7a03
status: experimental
description: DE 101 S06 worked detection. Ten or more distinct accounts failing from one address within 60 minutes. The following success from the same address is not expressed in Sigma.
correlation:
    type: value_count
    rules:
        - de101_s06_failed_signin
    group-by:
        - IPAddress
    timespan: 60m
    condition:
        field: UserPrincipalName
        gte: 10
tags:
    - attack.credential-access
    - attack.t1110.003
level: high
```

### Why each constant

- **10 distinct accounts.** The bank's busiest shared addresses, the two office egress addresses, never had more than four different accounts failing within an hour on the course day. Ten leaves a margin above that evidence; it is reviewed if the bank moves more staff behind one address.
- **60 minutes.** The spray on the course day took under half an hour; an hour also covers sprays that pause between rounds to stay under lockout limits. Slower sprays are a blind spot.
- **A success from the same address.** The alert is about a credential that now works. The breadth of failures alone is worth a separate, lower-severity alert.
- **Lowered account names.** The same account can be written in different case; one account must count once.

### Blind spots

- **Distributed sprays**, spread across many addresses so that few accounts fail behind each one; DET0487's name describes exactly this.
- **Slow sprays**, a few accounts an hour.
- **A success from a different address** from the one that failed.
- **Non-interactive sign-ins**, which are in a different table.
- **Latency**: at the bank the alert arrives 31 to 97 minutes after the sign-in.

### False positives

- Shared addresses: office egress on a bad morning, the carrier-grade NAT address, a training room or a gateway that presents many users as one address.
- A misconfigured application that tries a list of accounts.
- An authorised penetration test (a benign true positive).

## Case

Al Noor Health's SOC reviews overnight sign-in alerts each morning. Huda Rahman, the detection engineer, is asked to look at the following, taken from the hospital group's Entra ID sign-in log and summarised by the night shift. Al Noor's staff use a push notification to a phone app as their second factor.

- Between 01:52 and 02:09 UTC, 17 sign-in attempts for one ward manager's account, all from 203.0.113.166, `Location` not AE, client `Browser`, application My Apps. Each failed with a code whose description on Microsoft's error code page reads "Strong authentication is required and the user did not pass the MFA challenge."
- At 02:11 UTC, a successful interactive sign-in for the same account from the same address.
- At 02:40 UTC, the night shift noticed a directory audit entry, "Consent to application", initiated by the same account, for an application nobody in IT recognises.
- In the morning the ward manager told the service desk that her phone "would not stop buzzing" during the night.

Al Noor's SOC has no detection on any of this; the night shift found it by chance while handling another alert.

1. Which ATT&CK technique or techniques does this record suggest, and for each one, which part of the record is the detectable behaviour rather than the story around it?
2. Write, in words, a detection for the first two bullets that Al Noor could run on its sign-in log: the entity, what is counted, the constant and window you would start with, the assumption behind each constant, and two kinds of legitimate activity that could match.
3. What would you check next, in which log, and what must Al Noor confirm about its data before it can detect the 02:40 activity in future?

## Knowledge check

1. Entra ID Protection's "Password spray" detection is enabled in a tenant with a P2 licence. Why might the SOC still want its own detection on the sign-in log?

Answer: Because Microsoft states the risk detection "is only triggered when an attacker successfully validates a user's password", so a spray that fails everywhere raises nothing. The SOC may want to see the attempt itself, at lower severity, and to control the threshold, window and context of its own alert.

2. What does `IsInteractive` false tell you about a sign-in, and why does it matter for a detection that reads only the `SigninLogs` table?

Answer: That the user did not provide an authentication factor; in Microsoft's words, the client app "uses a token or code" instead. Non-interactive sign-ins have their own table, `AADNonInteractiveUserSignInLogs`, so a detection on `SigninLogs` alone may not see token use at all.

3. Why can a consent abuse detection not be built on the sign-in log alone?

Answer: Granting consent to an application is a directory change, recorded in the audit log (for example the "Consent to application" activity), not a sign-in. The detection needs the audit log, with fields such as who initiated the activity and which application was the target.

## Key terms

- **Application access token** — A credential an identity provider issues to an application so that it can act for a user or itself without the user signing in again.
- **Illicit consent grant** — An attack in which a user is tricked into granting an attacker's registered application access to their data, recorded in the directory's audit log rather than the sign-in log.
- **Impossible travel** — Two successful sign-ins for one account from places too far apart for the user to have travelled between them in the time between the sign-ins.
- **MFA fatigue** — Repeatedly triggering a user's multi-factor authentication prompts, with a password the attacker already has, until the user approves one.
- **Non-interactive sign-in** — A sign-in in which the user provides no authentication factor and a client application uses a token or code instead.
- **Password spraying** — An attack that tries one or a few common passwords against many accounts, so that each account sees only one or two failures.

## Summary

- The bank's Entra ID sign-in log arrives 31 to 97 minutes late, records `ResultType` 0 for success, and shows legacy-protocol sign-ins outside the bank's MFA policy as `notApplied`.
- Spraying: count distinct accounts per address, and raise the alarm on a success after the failures.
- Impossible travel, as a simple country rule, flags both sides of the change, including the user's own sign-ins, and misses attackers in the same country.
- MFA fatigue, token abuse and consent abuse have no example in this session's data; consent needs the directory audit log, which the bank must first confirm it collects.
- **Practical takeaway:** for each identity detection, write down the entity, the log and table it reads, the licence it assumes and the latency it accepts.

## References

- *Password Spraying* (T1110.003) and detection strategy DET0487, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1110/003/ ; https://attack.mitre.org/detectionstrategies/DET0487/
- *Cloud Accounts* (T1078.004) and detection strategy DET0546, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1078/004/ ; https://attack.mitre.org/detectionstrategies/DET0546/
- *Multi-Factor Authentication Request Generation* (T1621) and detection strategy DET0160, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1621/ ; https://attack.mitre.org/detectionstrategies/DET0160/
- *Steal Application Access Token* (T1528) and *Application Access Token* (T1550.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1528/ ; https://attack.mitre.org/techniques/T1550/001/
- *SigninLogs* table reference, Microsoft Learn (Azure Monitor): https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs
- *Example log table queries for SigninLogs*, Microsoft Learn (Azure Monitor): https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/signinlogs
- *AADNonInteractiveUserSignInLogs* table reference, Microsoft Learn: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs
- *AuditLogs* table reference, Microsoft Learn: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs
- *Microsoft Entra audit log activity reference*, Microsoft Learn: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
- *What are risk detections?* (Microsoft Entra ID Protection), Microsoft Learn: https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks
- *How number matching works in MFA push notifications for Authenticator*, Microsoft Learn: https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-number-match
- *Detect and remediate illicit consent grants*, Microsoft Learn (Defender for Office 365): https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants
- *Microsoft Entra authentication and authorization error codes*, Microsoft Learn: https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes
