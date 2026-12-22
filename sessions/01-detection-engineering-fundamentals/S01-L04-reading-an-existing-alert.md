# S01-L04 — Reading an existing alert

## Overview

Most detection engineers spend their first months with detections they did not write. Some have documentation; many have only a name, a query and a reputation among the analysts. Before you can improve a detection, or decide to retire it, you need to read it: what it is trying to catch, what it reads, what it will wrongly catch and what it will miss. This lesson gives you a method for doing that quickly and in writing, and practises it on a Gulf Meridian Bank detection.

## Learning objectives

- **DE101-S01-O4** Read an existing alert and name its goal, its data source, its likely false positives and its blind spots
- **DE101-S01-O3** Use the Pyramid of Pain to compare indicator-based and behaviour-based detections

## 1. Why reading comes first

When Rana Saleh joined Gulf Meridian Bank as its detection engineer, the SOC had 140 scheduled detections. Fewer than twenty had written documentation. Some had been imported from a vendor content pack, some written by analysts who had since left, and some created during incidents and never revisited. The SOC lead's first request was not "write new detections". It was "tell me which of the ones we have are worth keeping".

That request is common, and it is a good test of a detection engineer. Reading a detection well means answering four questions in writing:

1. **Goal.** What behaviour is this detection trying to notice, and why would the bank care?
2. **Data source.** Which data does it read, which fields does it depend on, and is that data actually arriving from everywhere it should?
3. **Likely false positives.** What legitimate activity will match the logic, and how often?
4. **Blind spots.** In what situations will the targeted behaviour happen without the detection firing?

These map directly onto the lifecycle stages of Lesson S01-L02: the goal is the requirement, the data source is the data stage, and false positives and blind spots are what the documentation and testing stages should have recorded. When you read an undocumented detection, you are reconstructing the stages that were skipped.

True and false positives are as defined in Lesson S01-L01. Between the two sits the **benign true positive**: an alert where the logic correctly found the behaviour it describes, but the behaviour was authorised, such as a penetration tester's password guessing or an administrator's planned use of a remote tool. Teams count these differently; what matters is that a detection's documentation says which kind the analyst should expect.

A **false negative** is the opposite failure: the targeted behaviour happened and the detection did not fire. Blind spots are where false negatives come from. You cannot count false negatives from the alert queue, because by definition they never appear there. You find them by reasoning about the logic and the data, and by testing.

## 2. A method for reading a detection

Work through a detection in this order. Each step takes a few minutes for a simple detection.

### Step 1: read the name, then ignore it

Names are written once and rarely updated. "Suspicious PowerShell" tells you the author's intent at the time, not what the logic does today. Note the name, then read the logic as if it had none.

### Step 2: restate the logic in plain words

Translate the query or rule into one or two sentences that a non-specialist could follow: what events it selects, what conditions it applies, what it counts or compares, and what has to be true for it to fire. If you cannot do this, you cannot judge it, and nor can the analyst who receives its alerts.

### Step 3: name the goal

From the logic, state the behaviour it catches and why that behaviour matters, in one sentence. Then compare that with the name and any documentation. A gap between the two is a finding in itself: a detection named "Ransomware activity" whose logic matches one file extension has the goal "notice files renamed with one extension", which is much narrower than its name promises.

This is also where you place the detection on the Pyramid of Pain from Lesson S01-L03. Is it matching a value or a behaviour? What would an attacker have to change for it to miss?

### Step 4: identify the data source and check it

Name the source, the fields the logic depends on and the systems it should cover. Then check three things in the data, not in the documentation:

- **Is the source arriving at all?** When did the SIEM last receive an event from it?
- **Is it arriving from everything in scope?** How many hosts or devices sent events in the last week, compared with how many should?
- **Are the fields the logic uses populated?** A field renamed by a parser change produces no error; the condition simply stops matching.

### Step 5: predict the false positives

List the legitimate activity that matches the logic. Think about who in the organisation does the same thing for a good reason: administrators, deployment tools, backup jobs, security tools, scheduled tasks, testers. Then check your prediction against evidence: the alert volume, the dispositions analysts recorded, and their comments.

### Step 6: find the blind spots

Look for blind spots in three places:

- **Data.** Systems not sending the source; events not enabled; fields not parsed.
- **Logic assumptions.** Every constant is a bet. A threshold of 20 assumes the attacker will make at least 20 attempts; a time window of 10 minutes assumes they will make them quickly; a list of process names assumes the attacker will use one of them.
- **Evasion.** From the pyramid: what single change by the attacker would make the logic miss? A renamed file, a different address, a slower pace, a different account, a different spelling.

### Step 7: write it down

A short written critique, in a fixed shape, is the output. The shape used in this course is shown in section 4.

## 3. A worked example at Gulf Meridian Bank

This is detection GMB-DET-031 as Rana found it. It has a name, a schedule and a query, and nothing else.

- **Name:** "Brute force on Windows accounts"
- **Schedule:** every 10 minutes, searching the last 10 minutes
- **Severity:** high
- **Alerts in the last 30 days:** 212, of which analysts closed 207 as "user forgot password" or "service account", 4 as "pentest" and 1 escalated, which turned out to be a misconfigured application

The query reads Gulf Meridian Bank's authentication index, which holds Windows logon events mapped to the Splunk CIM Authentication data model. In that model, `action` is the outcome (the data model prescribes the values `success`, `failure`, `pending` and `error`), `user` the account, `src` the source of the attempt and `dest` the system the attempt was made against.

```spl
index=gmb_auth action=failure
| stats count by user, src
| where count >= 20
```

### Steps 1 and 2: name and logic

In plain words: in the last 10 minutes, count failed logons for each combination of account and source, and alert on any combination with 20 or more failures.

### Step 3: goal

The goal, as built: notice one source making many failed logon attempts against one account in a short period, which is password guessing against a single account. The name says "brute force on Windows accounts", which sounds broader. The detection catches one shape of brute force, not all of them.

On the Pyramid of Pain, this is behaviour-based. It does not depend on an address, a tool or a file. It does depend on the attacker's pace and on their choice to attack one account at a time.

### Step 4: data source

The source is Windows logon events in `gmb_auth`, specifically failures, and the fields `action`, `user` and `src`. Rana checks the data:

- **Domain controllers:** all of them are sending events. Microsoft's documentation for credential validation auditing states that the domain controller is authoritative for domain accounts and the local computer for local accounts, so domain controllers are where failed domain-account logons are validated and recorded. (Which events a domain controller writes for a failure depends on the authentication protocol; NTLM validation, for example, is event 4776. Session 06 covers the Kerberos events.)
- **Member servers and workstations:** this index collects only from domain controllers. Failed logons to local accounts are validated by the individual server or workstation, so they never reach the index.
- **The `src` field:** populated for most events, but empty for a share of network logons. Microsoft's documentation for event 4624 notes that some network logons lack workstation or address details, depending on the authentication package. Before trusting the counts, Rana checks how many failures have no `src` value at all and whether the search counts them: events missing a field used to group the count may be left out of the results entirely, so those failures would never count towards the threshold.

### Step 5: likely false positives

The evidence is already in the volume: 207 of 212 alerts were closed as forgotten passwords or service accounts. Predicting them from the logic:

- **Users after a password change.** A user changes their password but a phone or a mapped drive keeps retrying the old one, producing a steady stream of failures from one device.
- **Service accounts with a stale password.** An application configured with an old password retries constantly from one server, forever.
- **Authorised testing.** The 4 "pentest" alerts are benign true positives: the behaviour was real and authorised.

None of these is an attack, and all of them match the logic exactly. That tells you the problem is not the threshold alone: a user with a stale password on a phone can produce 20 failures in 10 minutes easily.

### Step 6: blind spots

- **Data:** local account logons on servers and workstations are not collected in this index; logons to the bank's cloud services and VPN are in other indexes and are not searched; failures recorded without a `src` value may not be counted at all.
- **Logic assumptions:** the threshold of 20 in 10 minutes has no recorded reason. An attacker making 15 attempts every 10 minutes, or 19, never fires it. A guess-one-password-against-many-accounts attack (password spraying) produces one or two failures per account per source, so it never fires either.
- **Evasion:** spreading attempts across several sources splits the count; slowing down drops below the threshold; spraying avoids it altogether. And the detection reports only failures, so it says nothing about whether any attempt succeeded, which is the event the bank most needs to know about.

### Step 7: Rana's written critique

| Item | Finding |
|---|---|
| Goal | Notice password guessing by one source against one Windows domain account within 10 minutes |
| Data source | Windows domain controller logon failures in `gmb_auth`; fields `action`, `user`, `src`. Local-account failures not collected in this index; `src` sometimes empty, and those events may not be counted |
| Likely false positives | Stale passwords on user devices and service accounts (most of the volume); authorised tests |
| Blind spots | Password spraying; slow or distributed guessing; local, VPN and cloud logons; no check for a following success |
| Pyramid level | Behaviour (TTP), but narrowly shaped by an unexplained threshold |
| Verdict | Keep the behaviour, rebuild the logic: add a following-success condition, record the threshold's reason, handle service accounts by a scoped exclusion, and raise a separate requirement for password spraying |

Notice what the critique does not do. It does not say "this detection is bad". It says what the detection is for, what it really sees, what it wrongly catches, what it misses, and what to do next. That is the output the SOC lead asked for. The rebuilt detection belongs to Session 04; spraying is taught in Session 06.

## 4. Reading the evidence around a detection

The logic and the data tell you what a detection could do. The evidence around it tells you what it does. Four pieces of evidence are usually available, even for an undocumented detection:

- **Alert volume over time.** Not just the total, but the shape. A steady high volume suggests a noise problem. A sudden drop to zero suggests a silent failure. A detection that has never fired may be watching for something rare, or may never have worked.
- **Analyst dispositions.** How the alerts were closed. If nearly all are closed with the same reason, that reason is the main false positive.
- **Analyst comments.** Free-text notes often say what the dispositions do not: "same service account again", "fires every Monday after patching", "muted until fixed".
- **Change history.** When the detection was created and last changed, and what else changed around it: a new log source, a parser update, a decommissioned system.

Use them together. Here are common patterns:

| What you see | Most likely explanation | What to check |
|---|---|---|
| Hundreds of alerts a month, nearly all closed with one reason | One class of benign activity matches the logic | Whether a narrow exclusion would remove it without hiding attacks |
| Steady alerts, then zero from a specific date | Silent failure: the data stopped or a field changed | When the source last sent events; any change on that date |
| Zero alerts since creation | Rare behaviour, or the detection never worked | Run a test that should make it fire |
| Two detections whose alerts always arrive together | Duplication: one covers the other | Whether one is a subset of the other, and which to keep |
| Alerts closed as "cannot tell" or left open | The alert lacks context or a response | The documentation, and what the analyst would need |
| An indicator list that has not changed in a year | Stale indicators | When each entry was added and whether any still matter |

That last row deserves a note. An indicator-based detection that never fires is not necessarily healthy. If its list was loaded from a report a year ago, it may be watching for values that no attacker uses any longer, while appearing in coverage reports as protection.

## 5. Severity, response and what the analyst receives

Reading a detection also means reading what it hands the analyst. Three questions:

- **Does the severity match the evidence?** GMB-DET-031 was set to high, yet 211 of its 212 alerts in 30 days were not attacks, and the one escalation was a misconfigured application. A high-severity detection that is almost always benign teaches analysts that "high" means "probably nothing", which damages every other high-severity alert.
- **Does the alert carry the context needed to triage it?** For a logon failure detection: the account's owner and type (person or service), whether the source is internal, and whether any attempt succeeded. If the analyst has to search for all of that by hand, triage is slow and inconsistent.
- **Is there a response?** Even one written line, such as "confirm with the account owner; if not recognised, reset the password and check for a successful logon from the same source", turns an alert into an action.

Session 09 builds alert context and triage runbooks properly. When you are reading an existing detection, it is enough to note whether these exist.

## Case

Al Noor Health, the fictional Abu Dhabi hospital group, runs a SOC of six analysts. One of its oldest detections, ANH-DET-007, is named "Patient record snooping". It reads the audit log of the group's patient records application, which records each time a staff member opens a patient's record, with the staff member's account, their department, the patient record number and the time.

The logic, in plain words: for each staff account, count the patient records opened in the last hour; alert when the count is greater than 150.

In the last 30 days it raised 61 alerts. Analysts closed 58 as "emergency department, busy shift" and 3 as "medical records team, scanning backlog". None was escalated. The analysts' comment on the most recent alert reads: "Same as always. Can we turn this off?"

Two weeks ago, Al Noor Health's privacy office received a complaint from a patient who is a well-known public figure. A ward clerk had opened that one patient's record nine times over three days without any clinical reason. ANH-DET-007 did not fire.

1. State the goal of ANH-DET-007 as its logic actually builds it, and the goal the privacy office would want it to have. Where on the Pyramid of Pain does each sit?
2. Name the detection's data source and the fields its logic depends on, and identify its likely false positives from the evidence given.
3. Identify at least three blind spots, including the one the complaint exposed, and say whether you would keep, rebuild or retire the detection, with a reason.

## Knowledge check

1. A detection named "Malware beaconing" alerts when any endpoint connects to an address on a threat intelligence list. What is its real goal, and where does it sit on the Pyramid of Pain?

Answer: Its real goal is to notice connections to specific known-bad addresses, not beaconing in general, which is a behaviour (regular, repeated connections). It sits at IP addresses, near the base of the pyramid, and misses any beacon to an address not on the list.

2. You find a detection that raised five to ten alerts a month for two years, then none at all for the last six weeks. What is your first hypothesis, and what do you check?

Answer: A silent failure: the data source or a field it relies on changed around the date the alerts stopped. Check when the source last sent events, from how many systems, whether the fields the logic uses are still populated, and what changed on or near that date. Then run a test that should make it fire.

3. What is the difference between a false positive and a benign true positive, and why does the difference matter when you read a detection's alert history?

Answer: A false positive is an alert on activity the detection was not meant to find. A benign true positive is an alert on exactly the behaviour the detection describes, which turned out to be authorised, such as a penetration test. Benign true positives show the logic works; a high false-positive count shows the logic catches the wrong thing. Mixing them hides which problem you have.

## Key terms

- **Benign true positive** — An alert where the logic correctly found the behaviour it describes, but the behaviour was authorised, such as a penetration test or a planned administrative action.
- **Detection critique** — A short written assessment of an existing detection that states its goal, data source, likely false positives, blind spots and a recommendation to keep, rebuild or retire it.
- **Disposition** — The outcome an analyst records when closing an alert, such as true positive, false positive or benign true positive, often with a reason.
- **False negative** — A case where the behaviour a detection targets happened and the detection did not fire.
- **False positive** — An alert raised on activity that is not what the detection was built to find, usually legitimate activity that happens to match the logic.
- **Password spraying** — An attack that tries one or a few common passwords against many accounts, so that each account sees only one or two failures.
- **True positive** — An alert raised on the activity the detection was built to find.

## Summary

- Read a detection in seven steps: note and set aside the name, restate the logic, name the goal, check the data source in the data, predict the false positives, find the blind spots, and write it down.
- The goal comes from the logic, not the name. Place it on the Pyramid of Pain by asking what an attacker would have to change for it to miss.
- Blind spots come from data, from the assumption behind every constant, and from evasion. False negatives never appear in the queue; you find them by reasoning and testing.
- Alert volume, dispositions, comments and change history show what a detection really does: noise, silence, duplication or staleness.
- **Practical takeaway:** for every inherited detection, write a one-row critique (goal, data source, false positives, blind spots, verdict) before changing anything.

## References

- *4624(S): An account was successfully logged on*, Microsoft Learn (Windows security auditing reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
- *Audit Credential Validation*, Microsoft Learn (Windows security auditing reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-credential-validation
- *Authentication data model* (CIM 8.9), Splunk: https://help.splunk.com/en/splunk-enterprise/common-information-model/8.9/data-models/authentication
- David J Bianco, *The Pyramid of Pain*, 2013 (revised 2014), Enterprise Detection & Response blog: https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html
- *Brute Force* (T1110), MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/techniques/T1110/
