# S05-L02 — Documenting a detection with the ADS framework

## Overview

A rule file says what a detection selects. It does not say why it exists, what it cannot see, what an analyst should do at 03:00 when it fires, or how anyone proved it works. Session 01 made documentation one of the lifecycle's eight stages and noted that confusing detections are usually ones that were never documented. This lesson teaches Palantir's Alerting and Detection Strategy framework, section by section, using a complete example from Gulf Meridian Bank, so that you can write documentation that a reviewer can check and a triage analyst can act on.

## Learning objectives

- **DE101-S05-O2** Document a detection using a structured format (goal, categorisation, strategy, technical context, blind spots, false positives, validation, response)

## 1. Why a fixed structure

Session 01 defined **detection documentation** as the written record that lets someone other than the author understand, triage and maintain a detection: at least its goal, how it works, its blind spots, its expected false positives and the response. A free-form note can do that, but free-form notes vary. One author writes three paragraphs on the logic and nothing on the response; another writes a runbook and forgets the blind spots. A fixed structure turns "is it documented?" into a question a reviewer can answer section by section.

The **Alerting and Detection Strategy (ADS) framework** is Palantir's open documentation template for detections, with nine sections that must be completed before a detection goes into production. Palantir's Incident Response Team published it in 2017 under the MIT licence, in a public GitHub repository with the template and six worked examples. Its README explains the problem it solved: "a lack of rigor around the creation, development, and implementation of an alert", which "led to sub-optimal alerts going to production without documentation or peer-review."

Three statements in the README shape how this course uses it:

- The sections are not optional: each "must be completed prior to production implementation".
- The documents live with the work: each alert's ADS "is stored in a durable, version-controlled, and centralized location". In a detection-as-code repository that means beside the rule file, under the same review.
- Review is part of the method: the README's steps for adopting it include "Perform peer review of each new ADS and provide critical feedback."

A note on wording. This session's objective lists eight parts: goal, categorisation, strategy, technical context, blind spots, false positives, validation, response. Palantir's framework has nine sections; the ninth, **Priority**, sits between Validation and Response. This course teaches all nine, with the names exactly as Palantir's repository gives them, including the American spelling "Categorization" in the section heading.

## 2. The nine sections

The table gives each section's name as Palantir writes it, what Palantir's template says it is for, and the question a reviewer at Gulf Meridian Bank asks of it. The quoted descriptions are Palantir's; the reviewer's questions are this course's.

| Section | What Palantir's template says it holds | The reviewer's question (course) |
|---|---|---|
| Goal | "a simple, plaintext description of the type of behavior you're attempting to detect" | Is it one behaviour, stated so that the logic can be checked against it? |
| Categorization | "a mapping of the ADS to the relevant entry in the MITRE ... ATT&CK" framework, with "both the parent and child category" | Does the technique match what the logic selects, and the rule's tags? |
| Strategy Abstract | "what the alert is looking for, what technical data sources are used, any enrichment that occurs, and any false positive minimization steps" | Could I describe the logic from this paragraph alone? |
| Technical Context | "a self-contained reference for a responder to make a judgement call on any potential alert" | Does it explain the fields, the normal activity and the tools, without assuming I know them? |
| Blind Spots and Assumptions | "the recognized issues, assumptions, and areas where an ADS may not fire" | Is every constant's assumption here, and every known way it can miss? |
| False Positives | "the defining characteristics of any activity that could generate a false positive alert" | Could a triage analyst recognise each one from the alert's fields? |
| Validation | "the steps required to generate a representative true positive event which triggers this alert" | Could I repeat the test from these steps, and what result proves it worked? |
| Priority | "the criteria for the specific priorities" | When is it low, medium or high, and how does the rule set that? |
| Response | "the general response steps in the event that this alert fired" | Does the first responder know what to check first and when to escalate? |

Palantir's template file also has a tenth heading, Additional Resources, for useful references. The README does not list it among the required sections, so this course treats it as optional.

## 3. Writing each section well

### Goal

One or two sentences, in plain language, naming one behaviour. Palantir's advice on titles points the same way: a title should be "informative but succint, and should be targeting a singular event". A goal such as "detect suspicious PowerShell" is too wide to check. "Detect PowerShell started with an encoded command by anything other than the approved deployment agent" can be checked against the logic word by word, and that is the test: a reviewer should be able to read the goal, read the condition, and say whether they select the same thing.

### Categorization

Name the ATT&CK tactic and technique, and the sub-technique where one fits, in the form Palantir asks for, parent then child (its own example is "Credential Access / Brute Force"). Session 02 taught how to choose the mapping. Two checks matter here. First, the mapping must describe what the logic actually selects, not what the author hopes it catches; a detection that selects every remote desktop client start is not evidence of lateral movement in general. Second, the Categorization section and the rule's `tags` must agree, because coverage maps are often built from the tags and analysts read the document.

### Strategy Abstract

A short paragraph that walks through how the detection works: which data, which conditions, what enrichment, and how false positives are kept down. It is written for a reader who has not seen the rule. If you cannot write it in five or six sentences, the detection is probably doing more than one thing.

### Technical Context

This section is easy to leave thin. Palantir describes it as "a self-contained reference" for a responder, "even if they do not have direct subject matter expertise". Explain the fields the alert shows and what normal values look like, the tool or behaviour involved, and any environment facts the responder needs, such as which systems send the data and which do not. Link to the product documentation for the event rather than copying it.

### Blind Spots and Assumptions

Palantir puts these together on purpose: a blind spot is often an assumption that does not hold. Session 04 taught the **assumption record** for every constant: its value, what it assumes, the evidence, what breaks if it is false, and when it will be reviewed. This section is where those records go. Then list the known ways the detection fails to fire: missing data on part of the scope, evasions such as renaming a file, and behaviours the logic deliberately leaves out. A reviewer should read "None known" as "not yet thought about".

### False Positives

Palantir asks for "the defining characteristics" of each kind of benign activity that could fire the alert. Write them so that an analyst can recognise them from the alert's fields: not "admin activity", but "a contractor in IT whose account was created outside the naming convention; check the account against the IT staff list". Where a false positive has been excluded in the logic, say so and say what the exclusion costs. "None expected" is a defect for the same reason as "None known".

### Validation

Palantir calls this section "similar to a unit test": it describes how to cause the detection to fire, and states that "Each alert / detection strategy must have true positive validation." Its four steps are to generate a scenario that should produce a true positive, document it, generate the alert from a testing device, and confirm the strategy detected it. Good validation therefore names what was done, on which system, with which account, and what result counts as a pass. This course adds a second half, which Palantir's text does not require: a negative test, an action that is close to the behaviour but should not fire, such as the approved tool doing the same thing. Lesson S05-L04 turns both into automated tests against sample events. "Tested, works" describes no test.

### Priority

Palantir notes that the alert should carry its priority when it fires, through the SIEM's configuration, and that this section "details the criteria for the specific priorities". So the section is not just a word such as "medium". It says what makes an alert from this detection low, medium or high, for example the account type or how critical the host is, as Session 04's severity rules did with `case`. The rule's `level` should be the default the criteria start from.

### Response

The first steps a responder takes: what to check, in what order, which teams or owners to contact, and when to escalate. Session 02's expected response in each requirement is the starting point. The response should be specific enough that two analysts handling the same alert would do the same first three things.

## 4. A complete example: the administrative tools detection

The worked detection below is Session 04's "administrative tool started by a user outside IT". Here is its ADS document as the bank's detection engineer, Rana Saleh, would put it into the repository beside the rule. The content is the course's own; only the section names and their order come from Palantir.

**Goal.** Detect the remote desktop client, the Microsoft Management Console or Server Manager being started on a bank computer by an account that is not one of the IT team's accounts.

**Categorization.** Lateral Movement / Remote Services: Remote Desktop Protocol (T1021.001), ATT&CK v20.1. The mapping fits the remote desktop client. The console and Server Manager are administrative tools rather than remote desktop, and are not mapped to a technique; the detection covers them because, at the bank, a non-IT user starting any of the three has no business reason.

**Strategy Abstract.** The detection reads Sysmon process creation events (event 1) and selects starts whose program file name ends in `mstsc.exe`, `mmc.exe` or `ServerManager.exe`. It removes starts by accounts following the IT naming conventions: everyday accounts beginning `it.support` and administrator accounts beginning `adm-`. No enrichment is added in the rule; the SIEM adds the asset and identity context described in Session 04. False positives are kept down by the account exclusion only.

**Technical Context.** Sysmon event 1 records each process start with the full path of the program (`Image`), its command line, the account (`User`, written `DOMAIN\name`) and its parent. At the bank, Sysmon runs on the 1,240 workstations of the head office workstation group and on 38 core data centre servers and the 6 domain controllers; the 610 branch workstations do not yet run it. The three tools are given to IT only in the standard desktop build. On a normal day the tools are started many times, always by IT: on the course's sample day, 77 starts on 11 hosts, all by IT support or administrator accounts. An alert therefore means a non-IT account started a tool that is not part of its job. The responder should look at which tool, on which host, the parent process (a user double-clicking, a script, or a remote support session) and what the account did just before and after.

**Blind Spots and Assumptions.**
- Assumption: the three file names are the tools the build restricts to IT. Evidence: the desktop build standard. If false, a new restricted tool is missed. Review when the build changes.
- Assumption: every IT account begins `it.support` or `adm-`. Evidence: the joiner process. If false, a new IT account raises false positives, or a non-IT account given such a name is never seen. Review quarterly against the IT staff list.
- Blind spot: the 610 branch workstations have no Sysmon.
- Blind spot: a renamed copy of a tool does not match on the file name.
- Blind spot: other remote tools, PowerShell remoting and web consoles are not in the list.
- Blind spot: an intruder using an IT account is excluded by design.

**False Positives.**
- An IT contractor whose account was created outside the naming conventions: the account appears in the IT staff list but does not begin `it.support` or `adm-`.
- A service desk engineer working on a user's own logged-in desktop: the tool starts under the user's account, usually soon after a remote support session begins.
- A business user given temporary rights to manage a local printer or certificate: recorded in the change calendar.

**Validation.**
- Positive: on a test workstation that runs Sysmon, sign in with a non-IT test account and start `mstsc.exe` from the Start menu. Pass: one alert with the test account, the host and the tool, within one run of the detection.
- Negative: on the same workstation, sign in with an `it.support` test account and start `mmc.exe`. Pass: no alert.
- Sample events: the same two cases, and an upper-case administrator account, are kept as test events in the repository and checked automatically before release (Lesson S05-L04).
- Last run: record the date, the tester and the result here each time.

**Priority.** Default medium (the rule's `level`). High if the host is a server or a payment operations or treasury workstation, or if the account belongs to someone outside the bank, because the tools there reach systems that hold payments and money. Low is not used: any non-IT start needs a look.

**Response.** Check the parent process and command line to see how the tool was started. Contact the user's manager, or the user, to ask whether it was intended. If the user did not start it, or a caller asked them to, treat it as a possible compromised account: escalate to the SOC lead within 30 minutes and ask IT to suspend the account's remote access. If it was a service desk session, record the ticket number and close as benign.

Read it as a reviewer. Every constant in the logic has an assumption with a review point. The Categorization admits what it does not map instead of over-tagging. The Validation names an action, a system, an account and a pass result, and has a negative test. And a triage analyst who had never seen the detection could handle the first alert from it.

## 5. Keeping the rule and the document consistent

The rule file and the ADS document describe the same detection twice, so they can drift apart. Four pairs should always match, and a reviewer checks each one:

| In the rule | In the ADS document | What goes wrong when they differ |
|---|---|---|
| `title` and `description` | Goal | The rule detects something narrower or wider than the goal says |
| `tags` | Categorization | The coverage map, built from tags, claims a technique the document does not support |
| `falsepositives` | False Positives | The rule's list is a summary of the document's, never a different list |
| `level` | Priority | The default level and the criteria disagree, so analysts see one and read another |

The logic itself is the fifth pair: the condition must select what the Goal and Strategy Abstract describe. A rule whose goal says "any logon attempt" but whose selection keeps only successful logons will look healthy in every check that reads the two separately.

A few habits keep the two aligned. Write the Goal first, before the logic, and check the condition against it at the end. Change both files in the same change, so that a reviewer sees them together (Lesson S05-L03). And when a reviewer finds a difference, fix the side that is wrong, not whichever is easier to edit.

## Worked detection

### Requirement

Notice an administrative tool (the remote desktop client, the Microsoft Management Console or Server Manager) being started by a user who is not in IT. Session 04 built this detection (Lesson S04-L02); this lesson documents it. ATT&CK v20.1 lists remote desktop use by an attacker under T1021.001 Remote Services: Remote Desktop Protocol.

### Data source and fields

Sysmon event 1 (process creation) in the course file `gmb-sysmon`. Fields: `windows_event_code`, `Image`, `User` (written `DOMAIN\name`), `host`, `timestamp_utc`.

### Logic

As in Session 04, the raw search keeps starts of the three tools, removes the IT support and administrator accounts, and summarises what is left by host and user.

```spl
index=de101 sourcetype=de101:sysmon windows_event_code=1 (Image="*\\mstsc.exe" OR Image="*\\mmc.exe" OR Image="*\\ServerManager.exe")
| eval user=lower(User)
| where NOT (like(user, "gmb_it.support%") OR like(user, "gmb_adm-%"))
| stats count min(_time) as first_seen max(_time) as last_seen values(Image) as tools by host user
```

On the course files, worked out from the CSV in Session 04 and not run in Splunk, the three tools were started 77 times on 11 hosts, every time by an IT account, so the logic selects nothing. A detection that is silent on a normal day cannot be validated from that day: its Validation section needs a test that makes it fire.

### Sigma rule

The rule from Session 04, unchanged. Its `falsepositives` and `level` are now summaries of the ADS document's False Positives and Priority sections.

```yaml
title: Administrative tool started by a user outside IT
id: 6f2c8e41-9b3d-4a57-8c10-7d4e2f6a9b85
status: experimental
description: DE 101 S04 worked detection. Remote desktop client, MMC or Server Manager started by an account outside the bank's IT naming conventions.
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith:
            - '\mstsc.exe'
            - '\mmc.exe'
            - '\ServerManager.exe'
    filter_it:
        User|startswith:
            - 'GMB\it.support'
            - 'GMB\adm-'
    condition: selection and not filter_it
falsepositives:
    - New IT staff whose accounts do not yet follow the naming conventions
tags:
    - attack.lateral-movement
    - attack.t1021.001
level: medium
```

Converted with sigma-cli 4.2.0 and the Splunk backend 3.3.0 on 22 December 2026 (Lesson S05-L01), this rule gave a query with no condition for its `process_creation` log source. The ADS Technical Context should therefore say which index or source the converted query must be pointed at; the bank adds that through its own pipeline.

### Why each constant

- **The three tools**: the standard desktop build gives them to IT only. Reviewed when the build changes.
- **The two naming conventions**: assume the joiner process enforces names. A list of IT accounts in a lookup is sturdier, as Session 04 noted.
- **Default level medium**: a non-IT start is worth a prompt look but is often benign; the Priority section raises it for servers and payment and treasury workstations.

### Blind spots

- Branch workstations without Sysmon.
- Renamed or copied tools.
- Other remote tools, PowerShell remoting and web consoles.
- Intruders using IT accounts.

### False positives

- IT contractors whose accounts break the naming conventions.
- Service desk sessions on a user's own desktop.
- Temporary rights granted to a business user, recorded in the change calendar.

## Knowledge check

1. A colleague's ADS document says, under Validation, "Rule tested on 10 December, works as expected." What is missing, by Palantir's description of the section, and what would you ask them to add?

Answer: It describes no test. Palantir asks for the steps that generate a representative true positive, so that someone else can repeat them. Ask for the action taken, the system and account used, the result that counts as a pass, the date and tester, and, as this course adds, a negative test close to the behaviour that should not fire.

2. A rule is tagged `attack.t1110.003` but its ADS Categorization says "Credential Access / Brute Force: Password Guessing". Why does the difference matter, and how should the reviewer decide which is right?

Answer: Coverage maps are often built from tags while analysts read the document, so the two would claim different techniques for the same detection. The reviewer reads the logic: if it counts many accounts from one source, it is spraying (T1110.003) and the document is wrong; if it counts many attempts against one account, it is guessing (T1110.001) and the tag is wrong.

3. Why does the ADS framework put assumptions in the same section as blind spots?

Answer: Because a blind spot is often an assumption that does not hold: if a constant's assumption is false, the detection fails to fire in a way nobody sees. Writing them together makes the author state, for each assumption, what is missed when it breaks.

## Key terms

- **Alerting and Detection Strategy (ADS) framework** — Palantir's open documentation template for detections, with nine sections that must be completed before a detection goes into production.
- **ADS document** — One detection's documentation written in the ADS framework's nine sections, kept beside its rule under version control.
- **Assumption record** — A short written record for one constant in a detection: its value, what it assumes, the evidence, what breaks if it is false, and when it will be reviewed.
- **Detection documentation** — The written record that lets someone other than the author understand, triage and maintain a detection: at least its goal, how it works, its blind spots, its expected false positives and the response.
- **Negative test** — A test action close to the targeted behaviour that the detection should not fire on, such as an approved tool doing the same thing.
- **True positive validation** — A repeatable test that generates the targeted behaviour and confirms the detection fires on it.

## Summary

- The ADS framework's nine sections are Goal, Categorization, Strategy Abstract, Technical Context, Blind Spots and Assumptions, False Positives, Validation, Priority and Response. The objective lists eight; this course teaches all nine.
- Each section answers a reviewer's question; "None known", "None expected" and "Tested, works" are the three commonest defects.
- Validation describes a repeatable true positive test with a pass result; this course also asks for a negative test.
- The rule and the document must agree on goal, technique, false positives and priority, and the condition must select what the Goal says.
- **Practical takeaway:** write the Goal before the logic, and finish by reading the condition against it; if they do not select the same thing, one of them is wrong.

## References

- *Alerting and Detection Strategies Framework*, README, 2017, Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework
- *ADS-Framework.md*, the section template, Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework/blob/master/ADS-Framework.md
- *ADS-Examples*, Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework/tree/master/ADS-Examples
- *Sysmon*, Microsoft Sysinternals: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
