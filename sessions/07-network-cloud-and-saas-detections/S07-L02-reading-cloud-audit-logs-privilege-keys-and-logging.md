# S07-L02 — Reading cloud audit logs: privilege, keys and logging

## Overview

In the cloud, an attacker does not need malware to take over. Valid keys and the right API calls are enough: create a second key that nobody knows about, attach a policy that grants everything, and switch off the log that would have recorded it. Every one of those steps is an ordinary management call that the organisation's own engineers make every week. This lesson teaches you to read the record of those calls, AWS CloudTrail first and then Azure's activity and sign-in logs, and to write detections that tell the engineers' calls from the attacker's.

## Learning objectives

- **DE101-S07-O2** Read cloud audit logs (AWS CloudTrail, Azure activity and sign-in logs) and detect privilege changes, key creation and logging tampering

## 1. Reading a CloudTrail record

Session 03 introduced the **cloud audit log**: a cloud provider's record of calls to its management interface, such as AWS CloudTrail or the Azure activity log. CloudTrail records **management events** (the control plane: creating users, attaching policies, changing trails) by default, and data events (reading an object in a bucket, for example) only when they are selected and paid for. A **trail**, in AWS's words, "is a configuration that enables delivery of CloudTrail events to an S3 bucket, with optional delivery to CloudWatch Logs and Amazon EventBridge"; it is what feeds a SIEM. An **organisation trail** does the same for every account in an AWS organisation.

Every CloudTrail record has the same top-level fields. The ones a detection uses most are these, in AWS's own words from its record contents page:

| Field | Meaning |
|---|---|
| `eventTime` | "The date and time the request was completed, in coordinated universal time (UTC)." |
| `eventSource` | The service called, "typically a short form of the service name without spaces plus `.amazonaws.com`", such as `iam.amazonaws.com` |
| `eventName` | "The requested action, which is one of the actions in the API for that service." |
| `awsRegion` | "The AWS Region that the request was made to" |
| `sourceIPAddress` | "The IP address that the request was made from." |
| `userAgent` | "The agent through which the request was made", for example a version of the AWS command line tool |
| `errorCode` | "The AWS service error if the request returns an error." AWS marks the field optional |
| `requestParameters` | "The parameters, if any, that were sent with the request." |
| `readOnly` | Whether the operation only reads (`DescribeTrails`) or changes something (`DeleteTrail`) |
| `userIdentity` | Who made the call (section 2) |

Here is one record from this session's file `gmb-cloudtrail`, abridged. The course file flattens CloudTrail's nested record into columns joined with dots, so `userIdentity.arn` is the `arn` inside `userIdentity`. Each leaf keeps AWS's own name; the flattening, and the `event_id` and `timestamp_utc` columns, are the course's.

```json
{"event_id": "GMB7-CT-000003", "timestamp_utc": "2026-12-14 00:05:56", "eventVersion": "1.11",
 "userIdentity.type": "AssumedRole",
 "userIdentity.arn": "arn:aws:sts::111122223333:assumed-role/gmb-sec-audit/posture-scan",
 "userIdentity.accessKeyId": "ASIAU7SRZCUSPEXAMPLE",
 "userIdentity.sessionContext.sessionIssuer.type": "Role",
 "userIdentity.sessionContext.sessionIssuer.arn": "arn:aws:iam::111122223333:role/gmb-sec-audit",
 "eventName": "GetTrailStatus", "eventSource": "cloudtrail.amazonaws.com", "awsRegion": "me-central-1",
 "sourceIPAddress": "198.51.100.122", "requestParameters.name": "gmb-legacy-trail", "readOnly": true}
```

Read it as a sentence: the bank's security audit role, in a session named `posture-scan`, asked CloudTrail in the UAE Region for the status of the trail `gmb-legacy-trail`, and the call succeeded (there is no `errorCode`).

### Errors

A call that fails still produces a record. AWS's own example is an `UpdateTrail` on a trail name that does not exist, which records `"errorCode": "TrailNotFoundException"`. A call refused for lack of permission is also a call with an error code. AWS adds a caution: "Some AWS services provide the errorCode and errorMessage as top-level fields in the event. Other AWS services provide error information as part of responseElements." Before a rule treats an empty `errorCode` as success, check how the service you are watching reports its errors in your own records. This matters in two ways. Detections of a change usually want the successful calls only, because a refused change did not happen. And refused calls are worth watching on their own: an intruder exploring what a stolen key can do leaves a trail of them.

### Regions

IAM is a global service, and AWS states where its events go: "events created by Amazon CloudFront, AWS Identity and Access Management, and AWS STS are recorded in the Region in which they were created, the US East (N. Virginia) Region, us-east-1." To receive them in any other Region, AWS tells users to convert single-Region trails "into multi-Region trails". The bank's organisation trail, `gmb-org-trail`, is multi-Region, with its home Region in me-central-1 (Middle East, UAE). That is why its records show IAM calls in `us-east-1` and the trail's own calls in `me-central-1`. A trail limited to one Region outside us-east-1 would never see a key being created.

At the bank, CloudTrail reaches the SIEM as Session 03's inventory recorded it: the organisation trail covers all five AWS accounts and all Regions, with management events read and write and no data events; it lands in the index `gmb_aws` within 6 to 14 minutes, about 3.5 GB a day, and is kept for 365 days.

CloudTrail also records console sign-ins. AWS's example sign-in record has `eventSource` `signin.amazonaws.com`, `eventName` `ConsoleLogin` and a response element `"ConsoleLogin": "Success"`. This session's file holds command-line calls only.

## 2. Who made the call: principals, keys and sessions

A **principal** is the identity that makes a call: an IAM user, a role session, or the account's root user. The `userIdentity` element names it. The fields to know, from AWS's `userIdentity` page:

- `type`: for example `IAMUser`, or `AssumedRole` for someone (or something) using a role's temporary credentials.
- `arn`: "The Amazon Resource Name (ARN) of the principal that made the call", such as `arn:aws:iam::111122223333:user/Alice` for a user, or `arn:aws:sts::111122223333:assumed-role/<role>/<session>` for a role session.
- `userName`: "The user name of the IAM user". AWS's example of an assumed-role session has no top-level `userName`; the role's name is under `sessionContext.sessionIssuer`.
- `sessionContext.sessionIssuer.arn`: for a role session, the ARN of the role that issued it. This is the field to use when a rule says "only this role may do that", because the session name in the principal's own ARN can change on every run.
- `accessKeyId`: "The access key ID that was used to sign the request. If the request was made with temporary security credentials, this is the access key ID of the temporary credentials."

An **access key** is the pair of an access key ID and a secret that lets a program call AWS as a user. A long-term key belongs to an IAM user; IAM's `UpdateAccessKey` "Changes the status of the specified access key from Active to Inactive, or vice versa", and `DeleteAccessKey` deletes it. A role session uses temporary credentials instead. That is why a long-term key is valuable to an attacker: nothing about it changes until someone deactivates or deletes it.

### The address is not the person

`sourceIPAddress` tells you where the call came from on the network, not who was at the keyboard. Many people share one address behind an office gateway. Staff working from home or on call use consumer broadband, where one provider's carrier-grade address translation can put many subscribers, the bank's staff among them, behind a single address. An attacker can rent a server in your own country or use your own provider's consumer service. "The address is local" is therefore not evidence of innocence, and "the address is unfamiliar" is not proof of guilt.

Attribution in a cloud log rests on several fields read together:

- **The access key**: which key signed the call, and whether that key has been seen before, from where and for what.
- **The principal**: who the key belongs to, and whether this principal normally makes this kind of call.
- **The client**: the `userAgent` string, for example the version of the command line tool. People keep their tools for months, so a principal whose client string changes from one version to another between two consecutive calls, or from a browser-based console session to a script, is worth a second look. A client string is easy to copy, so it supports a conclusion rather than making one.
- **The sequence**: a principal that enumerates roles and buckets, reads its own permissions and then tries one privileged call after another until one works is behaving like someone who does not know the account.

## 3. Three behaviours to detect

### Key creation

`CreateAccessKey`, in AWS's words, "Creates a new AWS secret access key and corresponding AWS access key ID for the specified user." Its user name parameter is optional: "If you do not specify a user name, IAM determines the user name implicitly based on the AWS access key ID signing the request." So in a record, an empty `requestParameters.userName` means the caller created a key for themselves, and a filled one names the user who gets the key, which may be someone else.

A key created for another user is a classic way to keep access: ATT&CK lists it under T1098.001 Account Manipulation: Additional Cloud Credentials (Persistence, Privilege Escalation). Its detection strategy, DET0531, has an IaaS analytic, AN1470, whose Log Sources table names `AWS:CloudTrail` with the channel "CreateAccessKey, ImportKeyPair, CreateLoginProfile, CreateKeyPair", and a mutable element `IAMRoleBaseline`: "Expected services/accounts allowed to create keys." That baseline is the heart of the detection. Key creation is routine: people rotate their own keys, and automation creates keys for service users on a schedule. The detection has to know who is allowed to create keys for whom.

### Privilege changes

A **privilege change** is any call that widens what a principal may do. The IAM actions include `AttachUserPolicy` ("Attaches the specified managed policy to the specified user"), `AttachRolePolicy`, `PutUserPolicy` and `PutRolePolicy` (each "Adds or updates an inline policy document" embedded in a user or role), `AddUserToGroup`, `CreatePolicyVersion` and `SetDefaultPolicyVersion` (a new version of a managed policy; the default version "affects all users, groups, and roles that the policy is attached to"), and `UpdateAssumeRolePolicy` ("Updates the policy that grants an IAM entity permission to assume a role"). AWS's managed policy `AdministratorAccess`, ARN `arn:aws:iam::aws:policy/AdministratorAccess`, "Provides full access to AWS services and resources."

ATT&CK lists this as T1098.003 Account Manipulation: Additional Cloud Roles (Persistence, Privilege Escalation). Its strategy, DET0277, has an IaaS analytic, AN0771, with the channel "AttachUserPolicy, CreatePolicyVersion, PutRolePolicy" and mutable elements such as `RoleScope` and `UserContext`. Notice how many different calls can raise privilege: a detection that watches only one of them has a blind spot the size of the rest.

### Logging tampering

An attacker who has done the above wants it not to be seen next time. The CloudTrail actions that reduce logging are `StopLogging`, `DeleteTrail`, `UpdateTrail` (in AWS's words, it "Updates trail settings that control what events you are logging, and how to handle log files") and `PutEventSelectors` (which "Configures event selectors" for a trail, the settings that choose which events it records). AWS's reference for `StopLogging` says it "Suspends the recording of AWS API calls and log file delivery for the specified trail", and adds: "Under most circumstances, there is no need to use this action. You can update a trail without stopping it first." So a stopped trail has very few legitimate explanations.

ATT&CK lists this as T1685.002 Disable or Modify Tools: Disable or Modify Cloud Log, in the tactic Defense Impairment (the old id T1562.008 now redirects to it). Its strategy, DET0289, has analytic AN0801, which describes "unauthorized StopLogging, DeleteTrail, or UpdateSink operations", with the data component Cloud Service Disable (DC0090), log source `AWS:CloudTrail` and channel "Stop logging for an existing CloudTrail", and a mutable element `AdminRoles`: "Define which roles are authorized to stop or modify logging."

**What still records when a trail stops.** Be careful to claim only what AWS states. Stopping a trail stops that trail: "CloudTrail stops logging activity for that trail." Logs already delivered stay in the trail's Amazon S3 bucket, and the trail "can still receive events that occurred before logging was turned off." Separately, every account has CloudTrail **event history**, which AWS describes as "a viewable, searchable, downloadable, and immutable record of the past 90 days of management events in an AWS Region", and states: "The event history is separate from any trails or event data stores that you create for your account. Changes you make to your event data stores or trails do not affect the event history." Its limits are just as plain: a search covers one account and "only returns events from a single AWS Region". The pages read for this course do not say whether the `StopLogging` call itself appears in the trail it stops, so do not build a detection that depends on it without testing.

The consequence for a SIEM is the important part. The bank's SIEM is fed by the trail. Once the trail stops, the SIEM receives nothing from it, so every CloudTrail detection goes quiet at the same moment, which looks exactly like a calm evening. A tampering detection therefore needs a partner: a data health check that alerts when the CloudTrail source stops arriving.

### Organisation trails

The bank's trail is an organisation trail. AWS states that "member accounts cannot remove or modify the organization trail. Only the management account or delegated administrator account can change or delete the trail for the organization." At the bank, the account in this session's file, 111122223333, is the log-archive account, registered as the organisation's CloudTrail delegated administrator; the organisation's management account is a separate account not shown in the file. At the bank, that narrows where a tampering call can succeed to two accounts, and it makes permissions in the log-archive account matter more than anywhere the file shows. Lesson S07-L05 returns to what a service control policy can do there.

## 4. Over-broad permissions: the finding behind the alert

A cloud detection that fires often teaches you less about the attacker than about your own permissions. Ask two questions of every true positive:

1. **Why was this call allowed?** If a developer's user can create keys for service users, the attacker who steals that developer's key inherits the same power. If a service user that only needs to read logs can also stop the trail, a stolen service key can switch off the bank's eyes.
2. **Who should be the only principal able to do it?** At the bank, two such rules exist: only the key-rotation automation creates keys for other users, and only the platform pipeline changes trails. A detection encodes that rule as an exclusion for one exact role ARN, and alerts on everyone else.

The detection is the safety net; the fix is the permission. **Least privilege** means giving each principal only the permissions its job needs. Every alert from a cloud detection like these should end with a note to the cloud team: which permission made the call possible, and whether it is needed. Lesson S07-L05 returns to controls the platform itself can enforce, which stop the call instead of reporting it.

## 5. Azure activity and sign-in logs

The Azure **activity log** is Azure's cloud audit log for management operations. Session 03 quoted Microsoft: it records management (control plane) operations, it "doesn't typically capture read operations", and "Azure retains activity log events for 90 days and then deletes them"; keeping them longer needs a diagnostic setting. Fields a detection uses, from Microsoft's activity log schema, include `caller` (who made the call), `operationName`, `status` (for example Started, Succeeded or Failed), `category` and `resourceId`.

The operations behind this session's three behaviours have Azure counterparts:

| Behaviour | Azure operation (from Microsoft's permissions reference) |
|---|---|
| Privilege change | `Microsoft.Authorization/roleAssignments/write`, "Create a role assignment at the specified scope"; also `roleDefinitions/write` |
| Logging tampering | `Microsoft.Insights/DiagnosticSettings/Write` and `Microsoft.Insights/DiagnosticSettings/Delete` (a diagnostic setting decides where activity and resource logs are sent) |

Microsoft notes that these action strings are case-insensitive and capitalised inconsistently, so a detection should compare them after lowering, never as exact text. ATT&CK's DET0289 also has an Identity Provider analytic (AN0802, log source `azure:policy`) and an Office Suite analytic (AN0803, log source `m365:unified`) beside the AWS one.

The Microsoft Entra ID sign-in log (the `SigninLogs` table), Session 03's identity provider record of each attempt to sign in, has one row per attempt. Its columns include `UserPrincipalName`, `IPAddress`, `ResultType` ("0 indicates success; other values are failures"), `AppDisplayName`, `Location`, `ConditionalAccessStatus` and `ClientAppUsed`. Microsoft marks `MfaDetail` as deprecated, and the risk columns are filled only for Entra ID P2 customers. Session 06 covered the identity attacks these columns reveal (password spraying, impossible travel, token and consent abuse, MFA fatigue); this session uses them as context for cloud changes: who signed in, from where, just before a role assignment.

Two cautions. First, names differ by where you read the log: in a Log Analytics workspace the activity log is the `AzureActivity` table, whose column names this course has not checked, so confirm them in your own workspace before writing a rule. Second, latency: the bank's SIEM receives the activity log 40 to 95 minutes and the sign-in log 31 to 97 minutes after the event. A detection on either cannot respond faster than that.

## Worked detection

### Requirement

Notice AWS's AdministratorAccess managed policy being attached to a user or a role by anyone other than the bank's platform pipeline, the only route for approved privilege changes. This is T1098.003 Account Manipulation: Additional Cloud Roles.

### Data source and fields

CloudTrail management events in `gmb-cloudtrail` (the bank's `gmb_aws` in production). Fields: `eventName`, `eventSource`, `errorCode`, `userIdentity.arn`, `userIdentity.sessionContext.sessionIssuer.arn`, `requestParameters.userName`, `requestParameters.roleName`, `sourceIPAddress`, `userAgent`, and the policy ARN. In the course file the policy appears in a column named `requestParameters.policyArn`. AWS's AttachUserPolicy page names the request parameter `PolicyArn`, but none of AWS's example records read for this course shows how CloudTrail spells it inside `requestParameters`, so check one of your own records before relying on the name.

### Logic

The search keeps the two attach actions for the AdministratorAccess ARN, drops failed calls and the pipeline role, and ends with the fields an analyst needs.

```spl
index=de101 sourcetype=de101:cloudtrail eventSource="iam.amazonaws.com" eventName IN ("AttachUserPolicy", "AttachRolePolicy")
    "requestParameters.policyArn"="arn:aws:iam::aws:policy/AdministratorAccess"
| eval issuer=coalesce('userIdentity.sessionContext.sessionIssuer.arn', ""), err=coalesce(errorCode, "")
| where err="" AND issuer!="arn:aws:iam::111122223333:role/gmb-platform-pipeline"
| eval target=coalesce('requestParameters.userName', 'requestParameters.roleName')
| eval severity="high", mitre_technique="T1098.003"
| table _time event_id eventName userIdentity.arn target sourceIPAddress userAgent severity mitre_technique
```

Field names containing dots are quoted with single quotes inside `eval` and `where`, as Splunk's `where` page requires for names with non-alphanumeric characters. How a field that is missing from a JSON record behaves in these comparisons is not documented on the pages this course read, which is why the search turns missing values into empty text with `coalesce` first.

Applied to the course file (worked out from the CSV, not run in Splunk), the logic selects two rows over the three days: one attach to a developer's user and one to an application role, made by two different platform engineers from the office address. The simpler version, every attach of the AdministratorAccess ARN, gives four. The two it adds are the pipeline's own approved attach to the break-glass role, and one refused attempt (a call with an error code) by a developer to attach the policy to their own user.

### Sigma rule

```yaml
title: AdministratorAccess attached outside the platform pipeline
id: 9a4e7c13-2b68-4f05-a1d9-6e3b8c0f2d47
status: experimental
description: DE 101 S07 worked detection. AWS AdministratorAccess managed policy attached to a user or role, successfully, by any principal other than the platform pipeline role. Inline policies and custom broad policies are not covered.
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventSource: iam.amazonaws.com
        eventName:
            - AttachUserPolicy
            - AttachRolePolicy
        requestParameters.policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess'
    failed:
        errorCode|exists: true
    pipeline:
        userIdentity.sessionContext.sessionIssuer.arn: 'arn:aws:iam::111122223333:role/gmb-platform-pipeline'
    condition: selection and not failed and not pipeline
tags:
    - attack.persistence
    - attack.privilege-escalation
    - attack.t1098.003
level: high
```

The rule has not been converted. Whether a backend reads the dotted field names as nested JSON paths depends on the backend and its field mapping, which this course has not set up.

### Why each constant

- **Only AdministratorAccess.** It is AWS's broadest managed policy and has an exact ARN, so the rule is precise. The price is in the blind spots.
- **Two actions.** ATT&CK's AN0771 lists `AttachUserPolicy`; `AttachRolePolicy` is the course's addition, because a role with full access is as dangerous as a user.
- **The pipeline role ARN.** At the bank, approved privilege changes go through the platform pipeline. The exclusion matches the issuer's exact ARN, not a name pattern, so a role called something similar is not excluded.
- **Successful calls only.** A refused attach changed nothing. Refused attempts are a separate, lower-severity signal.

### Blind spots

- **Inline policies** (`PutUserPolicy`, `PutRolePolicy`) and **custom policies** with broad permissions.
- **Indirect routes**: adding a user to a group that already has full access, a new version of a policy that is already attached, or changing a role's trust policy so that the attacker can use it.
- **A compromised pipeline**, whose changes the rule excludes by design.
- **Missing records**: a stopped trail, a single-Region trail, or the SIEM's 6 to 14 minutes of latency.

### False positives

- An emergency change made by hand during an outage, outside the pipeline.
- Engineers building or testing in a development account, if the bank does not scope the detection by account.
- A break-glass procedure that is documented but bypasses the pipeline.

## Knowledge check

1. In a CloudTrail record of an assumed-role session, which field tells you which role was used, and why is `userIdentity.userName` the wrong field for an exclusion such as "the deployment role may do this"?

Answer: `userIdentity.sessionContext.sessionIssuer.arn` holds the ARN of the role that issued the session (its `userName` holds the role's name). AWS's example of an assumed-role session has no top-level `userName`, so an exclusion on it would match nothing, and the session name inside the principal's own ARN can change on every run.

2. A detection treats any `sourceIPAddress` outside the office egress addresses as suspicious and anything inside them as safe. Why is that a weak basis for attribution, and what would you read alongside it?

Answer: An address identifies a point on a network, not a person: home broadband and carrier-grade address translation put many people behind one address, and an attacker can use a local provider or a stolen session from inside the office. Read the access key that signed the call, the principal, the client (`userAgent`), the time and the sequence of calls, and check with the person.

3. Microsoft states that Azure RBAC action strings are case-insensitive and capitalised inconsistently. How should a detection for deleted diagnostic settings compare `operationName`?

Answer: Lower the value first and compare it with the lower-case form, for example `microsoft.insights/diagnosticsettings/delete`, so that every capitalisation matches. An exact, case-sensitive comparison with one spelling can silently miss events.

## Key terms

- **Access key** — The pair of an access key ID and a secret that lets a program call AWS as an IAM user.
- **Activity log** — Azure's cloud audit log of management operations on subscriptions and resources.
- **Cloud audit log** — A cloud provider's record of calls to its management interface, such as AWS CloudTrail or the Azure activity log.
- **Event history** — CloudTrail's record of the past 90 days of management events in an account and Region, kept separately from any trail.
- **Least privilege** — Giving each user, role or service only the permissions its job needs.
- **Management event** — In CloudTrail, a record of a control plane operation, such as creating a user, attaching a policy or changing a trail.
- **Organisation trail** — A CloudTrail trail created for a whole AWS organisation, logging the management account and every member account to one place.
- **Principal** — The identity that makes a cloud API call, such as an IAM user, a role session or the root user.
- **Privilege change** — A call that widens what a principal may do, such as attaching a policy, adding a user to a group or changing who may use a role.
- **Trail** — A CloudTrail configuration that delivers events to an S3 bucket, and optionally to other destinations, continuously.

## Summary

- A CloudTrail record says who (`userIdentity`), did what (`eventSource`, `eventName`, `requestParameters`), where from (`sourceIPAddress`, `userAgent`), in which Region, and whether it worked (`errorCode`). IAM events are recorded in us-east-1, so only a multi-Region trail sees them from elsewhere.
- Key creation, privilege changes and logging tampering are all routine calls; the detection is in knowing exactly which principal is allowed to make each one, matched on the issuing role's ARN.
- A stopped trail silences every detection it feeds. Pair a tampering detection with a health check on the source, and know what AWS says still records: event history, per account and Region, for 90 days.
- Azure's activity log and Entra ID sign-in log carry the same behaviours under different names; compare Azure operation names without regard to case and allow for latency.
- **Practical takeaway:** for every cloud detection, write down who is allowed to make the call, and treat every true positive as a question about why that permission existed.

## References

- *CloudTrail record contents for management, data, and network activity events*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
- *CloudTrail userIdentity element*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html
- *CloudTrail concepts* (global service events, organization trails), AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html
- *Working with CloudTrail event history*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html
- *Turning off logging for a trail*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-turning-off-logging.html
- *Creating a trail for an organization*, AWS CloudTrail User Guide: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html
- *StopLogging*, AWS CloudTrail API Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html
- *CreateAccessKey*, AWS IAM API Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html
- *AttachUserPolicy*, AWS IAM API Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachUserPolicy.html
- *Logging IAM and AWS STS API calls with AWS CloudTrail*, AWS IAM User Guide: https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
- *Azure Monitor activity log schema*, Microsoft Learn: https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log-schema
- *SigninLogs table reference*, Microsoft Learn: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs
- *Detection Strategy for Additional Cloud Credentials in IaaS/IdP/SaaS* (DET0531), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0531/
- *Detection Strategy for Role Addition to Cloud Accounts* (DET0277), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0277/
- *Detection Strategy for Disable or Modify Cloud Log* (DET0289), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0289/
