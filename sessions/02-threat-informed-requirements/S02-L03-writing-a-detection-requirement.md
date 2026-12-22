# S02-L03 — Writing a detection requirement

## Overview

A behaviour statement tells you what an attacker did. A detection requirement tells your team what it has agreed to notice, where, with what data, and what happens when it fires. The difference is the difference between an observation and a commitment. This lesson teaches the four parts of a requirement (behaviour, scope, data needed and expected response), the faults that make requirements fail, and the course's requirement record, which you will use in this session's exercise.

## Learning objectives

- **DE101-S02-O3** Write a detection requirement: behaviour, scope, data needed, expected response

## 1. From behaviour statement to requirement

Session 01 defined a **detection requirement** as a written statement of the behaviour a detection must notice, the systems it covers, the data it needs and the response expected when it fires. It is written before any logic, in plain language, so that people who will never read the query can agree with it. Lesson S01-L02 showed one for Gulf Meridian Bank: notice a new Windows service installed on a server from outside the standard directories, on all Windows servers, using service installation events, with the triage analyst confirming the change with the server owner and escalating within 30 minutes if it was not planned.

A behaviour statement from Lesson S02-L02 is the raw material. To become a requirement it needs three things it does not yet have:

- a **scope** the organisation can check against its asset inventory;
- a **data needed** line that the data stage of the lifecycle can test;
- an **expected response** that the triage team has agreed to perform.

It also loses one thing: the attacker's story. A requirement does not say "the group in last month's report does this". It says what the bank will notice, whoever does it. The threat report is recorded as the requirement's source, not built into its wording.

### Who a requirement is for

A requirement is read by four people, and each needs something different from it:

| Reader | What they need from the requirement |
|---|---|
| SOC lead | Enough to judge whether it is worth building and how urgent it is |
| Detection engineer | A behaviour precise enough to write logic and a test for |
| SIEM or data owner | A plain statement of the data that must arrive, from where |
| Triage analyst | What will be in front of them when it fires, and what they must do |

If any of the four cannot get what they need from the text, the requirement is not finished.

## 2. Behaviour: what must be noticed

The behaviour line says what the detection must notice. It is usually a refined version of a behaviour statement. Four tests tell you whether it is good enough.

**Is it observable?** It must describe something a system records: a process starting, a sign-in, a rule being created, a file being written. "The attacker gains a foothold" is not observable. "A program running from a user's profile folder creates a Run key entry pointing at itself" is.

**Is it testable?** You should be able to describe a harmless test that would make the detection fire, because Session 01's lifecycle requires one before release. If you cannot imagine the test, the behaviour is too vague.

**Is it at the right level?** Session 01's question applies: what would the attacker have to change for this to miss? "Notice the program `svchelper.exe`" is a host artefact that one rename defeats. "Notice a program in a user profile folder creating a scheduled task" survives a rename. Requirements should sit as high on the Pyramid of Pain as the data allows. A requirement may still be indicator-based where that is the right choice, but then it should say so and carry an expiry date.

**Is it one behaviour?** A requirement that bundles three behaviours ("notice phishing, credential theft and data theft") cannot be built, tested or scored as one thing. Split it. The exception is a deliberate **sequence**, where the behaviour that matters is two events in order, such as many failed logons followed by a success. Then the sequence is the behaviour, and the requirement says so.

Two habits make behaviour lines worse, and both are common.

- **Naming a tool or product.** "Detect the file-copying utility from the report" stops working the day the attacker uses another program. Describe what the tool does that matters: "a removable drive attached to a pharmacy workstation receives more than a hundred files within ten minutes".
- **Writing the query.** "process_name=powershell.exe AND ..." belongs to the logic stage. A requirement written as a query hides its intent and fixes field names before the data has been checked.

## 3. Scope: where it must be noticed

The scope line says which systems, accounts or activities the requirement covers, and which it deliberately does not. A **requirement scope** is that statement, written so that it can be checked against the organisation's asset inventory.

Good scope lines have three properties.

**They name groups the organisation can count.** "All payment operations workstations (22)" can be checked; "critical systems" cannot. Use the names and counts in the asset inventory, so that the data stage can compare the scope with what actually sends data.

**They say what is out of scope, and why.** "Out of scope: servers, which are covered by a separate requirement" or "Out of scope: the internet banking web servers, which record no process activity". An exclusion stated in the requirement is a decision; an exclusion nobody wrote down is a blind spot.

**They are no wider than the response can bear.** If the expected response is "call the user within 15 minutes", a scope of every workstation in the group may be more than the triage team can handle. Either narrow the scope, or plan for the volume.

### Scope is not coverage

The most important point about scope is that it is a statement of intent. It does not say the data exists. A requirement can have a scope of 46 file servers while only six of them record the event it needs. That is not a fault in the requirement. The fault would be to hide it. Write the requirement for the scope that matters to the organisation, record any part of the scope that cannot yet be seen, and let the data stage (Session 03) turn that into a logging change. Lesson S02-L05 shows why this distinction is the heart of an honest coverage map.

## 4. Data needed: what must be recorded

The data needed line says what must be recorded for the detection to work, in general terms. Lesson S01-L02 set the rule: a requirement names the data it needs, but not a product, a query or a field name. This keeps the requirement valid if the bank changes its EDR vendor or its SIEM, and it leaves the field-level check to the data stage.

ATT&CK's data components give you a shared vocabulary for this line. A requirement can say "Process Creation with the parent process and the command line" or "User Account Authentication results, with source address", and an engineer anywhere will know what is meant. Name the facts the logic will depend on, not just the event type, because an event that arrives without the fact you need is no better than no event. For example:

- not "process events", but "process creation events with the parent process, the command line and the account";
- not "VPN logs", but "VPN authentication results with account, source address and time, from both gateways";
- not "email logs", but "records of inbox rules being created or changed, with the rule's conditions and actions and the account that made the change".

Add one more thing: **whether you believe the data is collected today**, and how you know. This is not the full data check, which belongs to Session 03, but it is cheap to note from an asset inventory and it matters for prioritisation. "Not collected: mailbox audit records are not sent to the SIEM" is a perfectly good data line. It tells the SOC lead that this requirement has a **logging dependency**, a data source that must be collected before the detection can be built.

## 5. Expected response: what happens when it fires

The expected response line says who acts on an alert, how quickly, and what they do first. An **expected response** is that agreed statement. It is the part of a requirement most often left out, and its absence is the commonest cause of the alert that analysts close without knowing why it exists.

A good expected response has four parts:

1. **Who.** The triage analyst, the on-call engineer, the payments operations duty manager. Name the role.
2. **How fast.** A time that matches the harm. A behaviour that leads to an outgoing payment within an hour needs a response within minutes; one that leads to harm over days can wait for the morning.
3. **First steps.** What to check and what to do: confirm with the account owner by phone, check the change calendar, isolate the host, suspend the account. One or two lines.
4. **When to escalate.** The condition under which this becomes an incident.

The response also tells you what **context** the alert must carry. If the analyst must confirm with the server owner, the alert must name the owner, or point to where the owner is recorded. If the analyst must check whether the beneficiary is new, the alert must show it. Writing the response first, before the logic, is the cheapest way to make a detection actionable, the Session 01 property.

Check the response is possible. "Call the user" does not work for a service account. "Isolate the host" may not be allowed for a payments gateway during the business day without the payments duty manager's agreement. A response that cannot be carried out will be ignored, and the requirement should be changed rather than the analysts blamed.

## 6. The requirement record

The course records each requirement in a fixed set of fields. This **requirement record** is the course's own format, and it is the backlog template you will use in the exercise:

| Field | What goes in it |
|---|---|
| Id and title | A stable identifier and a short name that describes the behaviour, not the threat |
| Behaviour | What must be noticed, observable and testable |
| Scope | Which systems, accounts or activities; what is out of scope and why |
| Data needed | What must be recorded, in general terms, and whether it is collected today |
| Expected response | Who, how fast, first steps, when to escalate |
| Source | The report and paragraph numbers, or the incident, that led to it |
| ATT&CK technique | Technique or sub-technique id with the ATT&CK version, and whether the mapping is direct or inferred |
| Existing coverage | Any current detection that claims this behaviour, and whether it would really detect it (Lesson S02-L05) |
| Priority factors and score | Threat relevance, impact, data availability, effort, the score and the reason (Lesson S02-L04) |

### Worked example: Al Noor Health

From the extraction in Lesson S02-L02, Al Noor Health's detection engineer writes this requirement from behaviours 4 and 5 (the program saved in a profile folder, then the Run key entry).

| Field | Requirement ANH-REQ-012 |
|---|---|
| Title | New program in a profile folder set to start at logon |
| Behaviour | Notice a process started by an Office application writing a program file into a user's profile folder, followed by a new Run key entry that points at that file |
| Scope | All Al Noor Health clinical and administrative workstations with the EDR agent. Out of scope: servers, covered by a separate requirement for services and scheduled tasks |
| Data needed | Process creation events with the parent process; file creation events with the creating process; registry key changes with the process responsible, from every workstation in scope. Process and file creation are collected from all workstations with the agent; registry changes are collected from about half of them |
| Expected response | Triage analyst isolates the workstation through the EDR console and calls the user within 15 minutes; escalate to incident response if the file is not a known software installer |
| Source | Sector note, October 2026, paragraphs 2 and 3 |
| ATT&CK technique | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (v20.1, direct) |
| Existing coverage | None |

Notice what the record does. The behaviour is a sequence and says so. It does not name the attacker's program or its hash, which go to a watchlist. The scope names a group the hospital can count, and states what is out of scope. The data line names three kinds of record and admits that one of them reaches only half the scope, which is a known blind spot and a logging change waiting to be written. The response is specific, fast enough for the harm, and possible: the EDR console can isolate a workstation. The record is ready to be prioritised, which Lesson S02-L04 does with this same requirement.

### A weak requirement, rewritten

Al Noor Health's backlog also contains this item, written two years ago:

> Detect credential theft on endpoints. Use EDR. High priority.

It fails every test. "Credential theft" is a tactic, not a behaviour: there is no test you could design for it. It has no scope beyond "endpoints". "Use EDR" names a product category, not the data. There is no response. "High priority" has no reason, so nobody can tell whether it still applies.

Rewritten from row 6 of the extraction:

| Field | Requirement ANH-REQ-013 |
|---|---|
| Title | Browser password store read by a program that is not a browser |
| Behaviour | Notice a process other than the installed web browsers opening the files in which the browsers store saved passwords |
| Scope | All Al Noor Health workstations with the EDR agent; out of scope: shared clinical kiosks, which do not save passwords in browsers by policy |
| Data needed | File access events on browser profile files, with the accessing process, from every workstation in scope. Not collected today: the EDR records file creation but not file reads |
| Expected response | Triage analyst checks the process against the software inventory; if unknown, isolate the workstation and reset the user's passwords; escalate to incident response |
| Source | Sector note, October 2026, paragraph 4 |
| ATT&CK technique | T1555.003 Credentials from Password Stores: Credentials from Web Browsers (v20.1, direct) |
| Existing coverage | None |

It is now a requirement that can be scored, and its data line shows at once that it cannot be built until the logging changes. That is useful information, not a failure.

### Common faults

| Fault | Example | Fix |
|---|---|---|
| Tactic instead of behaviour | "Detect persistence" | Name the observable action: what is created, by what, where |
| Tool or value instead of behaviour | "Detect update-helper.exe" | Describe what the tool does; put the value on a watchlist with an expiry |
| Written as a query | "EventID 4697 where path not like..." | Describe the behaviour and the data in words; write the query at the logic stage |
| No scope or a vague one | "All systems" | Name inventory groups and counts; state what is out of scope |
| Data line names a product or a field | "Splunk index gmb_vpn, field src" | Describe what must be recorded; leave products and fields to the data stage |
| No response | (blank) | Who, how fast, first steps, when to escalate |
| Several behaviours in one | "Detect phishing and credential theft" | Split into one requirement per behaviour, unless it is a deliberate sequence |

## Knowledge check

1. A backlog item reads: "Alert on netscan64.exe on workstations." Name two faults, and say what the behaviour line should describe instead.

Answer: It names a tool by its file name, which a rename defeats, and it gives no scope beyond "workstations", no data needed and no response. The behaviour line should describe what the tool does in observable terms, for example one workstation connecting to many internal hosts on many ports within a few minutes, with a countable scope, the data needed and the response added.

2. A requirement's scope is "all 46 file servers", but its data line says only 6 of them record the event it needs. Is the requirement wrong?

Answer: No. Scope states where the organisation needs to notice the behaviour; the data line honestly records that most of the scope cannot yet be seen. The gap is a known blind spot and a logging dependency for the data stage. It would be wrong only if the gap were hidden, or if the scope were silently cut to the six servers.

3. Why should the expected response be written before the detection logic?

Answer: Because it decides what context the alert must carry and how fast the triage team must act, which shapes the logic, the severity and whether the scope is manageable. Writing it first makes the detection actionable and confirms with the triage team that the response is possible.

## Key terms

- **Detection requirement** — A written statement of the behaviour a detection must notice, the systems it covers, the data it needs and the response expected when it fires.
- **Expected response** — The agreed statement, in a detection requirement, of who acts on an alert, how quickly, what they do first and when they escalate.
- **Logging dependency** — A data source that must be collected, or a setting that must be enabled, before a detection requirement can be built.
- **Requirement record** — The course's fixed set of fields for a detection requirement: id and title, behaviour, scope, data needed, expected response, source, ATT&CK technique, existing coverage and priority.
- **Requirement scope** — The part of a detection requirement that states which systems, accounts or activities it covers and which it deliberately does not, written so that it can be checked against the asset inventory.

## Summary

- A requirement turns a behaviour statement into a commitment with four parts: behaviour, scope, data needed and expected response.
- The behaviour line must be observable, testable, at the right level on the Pyramid of Pain and one behaviour (or one deliberate sequence); it never names a tool or contains a query.
- Scope names countable inventory groups and states what is out of scope. Scope is intent, not coverage: record any part of it that cannot yet be seen.
- Data needed describes what must be recorded, in general terms and with the facts the logic depends on, and notes whether it is collected today; a gap is a logging dependency.
- **Practical takeaway:** write the expected response before anything else, and check it is possible; it decides the alert's context, urgency and whether the scope is realistic.

## References

- *Data Components*, MITRE ATT&CK v20.1: https://attack.mitre.org/datacomponents/
- *Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder* (T1547.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1547/001/
- *Credentials from Password Stores: Credentials from Web Browsers* (T1555.003), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1555/003/
- David J Bianco, *The Pyramid of Pain*, 2013 (revised 2014), Enterprise Detection & Response blog: https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html
