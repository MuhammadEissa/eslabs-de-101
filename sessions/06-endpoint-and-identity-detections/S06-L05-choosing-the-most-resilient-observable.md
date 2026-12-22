# S06-L05 — Choosing the most resilient observable

## Overview

Every detection rests on one observable more than any other: a hash, an address, a file name, a command-line option, a parent and child, a count of accounts. The easiest observable to match is rarely the one that keeps working when the attacker or the estate changes. This lesson turns Session 01's Pyramid of Pain into a working method for choosing the observable a detection should rest on, applies it to the techniques of this session, and builds one identity detection whose observable was chosen that way, with the trade-off it brings.

## Learning objectives

- **DE101-S06-O5** Choose the most resilient observable for a technique, not the easiest one

## 1. The question from Session 01

Session 01 defined an **observable** as any fact that can be seen in data, such as a file hash, an address, a process name or a command line; most observables describe normal activity. It placed observables on the **Pyramid of Pain**, David J Bianco's model (2013, revised 2014) that ranks six types of indicator, from hash values up to TTPs, by how much difficulty it causes an attacker when defenders detect and respond to them. From the base to the top: hash values, IP addresses, domain names, network and host artifacts, tools, and tactics, techniques and procedures (TTPs). In Bianco's words, "the amount of pain you cause an adversary depends on the types of indicators you are able to make use of", and the top level, the behaviour itself, is where "you force them to do the most time-consuming thing possible: learn new behaviors".

Session 01 also left you one question to ask of any detection: **what would the attacker have to change for this to miss?** And it warned that a behaviour detection can slide down the pyramid if it depends, in practice, on one string.

This lesson adds the second half of the question, which Session 01's definition of a **resilient** detection already contains: one that "keeps working when the attacker changes tools or values and when the environment changes its data". The environment changes too. Software moves folders, names appear in different case, offices change their internet addresses, and new hosts join without the agent. An observable can be expensive for the attacker to change and still break every time the bank patches.

## 2. One technique, six observables

Take the technique from Lesson S06-L01's worked detection, a built-in program used to download a tool (T1105 Ingress Tool Transfer, with certutil as ATT&CK's example in software entry S0160), and list every observable an analyst could build a detection on:

| Observable | Pyramid level | What the attacker changes to evade it | What the environment does to it |
|---|---|---|---|
| The SHA-256 hash of `certutil.exe` | Hash values | Nothing: it is the same file as the legitimate program | Matches every start of the program, including all the routine ones; changes whenever the file itself changes |
| The address or domain the file came from | IP addresses, domain names | Uses another server | Nothing, until the address is reassigned to someone else |
| The downloaded file's name | Host artifacts | Renames the file | Nothing |
| The program's file name, `certutil.exe` | Host artifacts (a file name is a host artifact, not a tool) | Copies and renames the program | Matches routine use: 40 starts on the course day, 39 of them ordinary |
| The program's name and the option that downloads | Close to TTPs: a way of using a built-in program | Uses another download method, or a renamed copy | Stable while the option keeps its meaning |
| Any built-in program fetching a file from outside the bank | TTPs: the behaviour | Must avoid fetching tools from outside, a change of method | Needs network data from the endpoint, and has to learn what the bank's own programs fetch |

Read the second column from top to bottom and the cost to the attacker rises, as Bianco intended. Read the fourth column and a different pattern appears: the most precise observable (the hash) is useless here, because the abused program is the legitimate one; the most resilient observable (the behaviour) needs data the bank may not collect on every host, and the most work to keep quiet. The worked detection in Lesson S06-L01 chose the fifth row: it is high enough on the pyramid that the attacker must change method or tooling, and narrow enough that it selected one start out of 40 on the course day.

That is the point of the method. **The most resilient observable is not automatically the right choice.** It is the right choice when the data supports it on the hosts in scope and the noise it brings can be handled. Otherwise, choose the most resilient observable that does, and write down what it gives up.

## 3. A method for choosing

For each technique in a requirement, the course uses five questions, in this order. They are a **course model**, not a published standard.

1. **What does the technique need to do?** State the behaviour without naming a tool: "an Office program starts a program that runs code", "one account asks for tickets for many services", "one address fails for many accounts". That sentence is your candidate top-level observable.
2. **What would the attacker change to evade each candidate?** Place each candidate on the pyramid. Prefer the one that forces a change of method over one that forces a change of value.
3. **What would the environment change?** List the ordinary reasons a match could break: folders, letter case, quoting, renamed or updated software, new address ranges, a second copy of a program elsewhere. Design the logic so they do not matter (compare file names, ignore case, strip quotes), or record them as review triggers.
4. **Does the data support it where you need it?** Check the source, the fields and the hosts covered (Session 03). A top-level observable on a source the branch workstations do not send is a blind spot for 610 workstations.
5. **Can triage handle what it selects?** Estimate the matches from a day of data, as the worked detections in this session did, and check that an analyst can tell the routine from the unusual with the fields the alert shows.

When two candidates are close, **layer** them rather than choose: a precise, fragile observable alongside a resilient, noisier one. Session 01 described the same idea for indicators and behaviours. Each layer has its own assumption and its own review date.

## 4. What indicators find, and what they do not

An **indicator search** is a search of the data for a known value, such as an address or a hash taken from a report or an earlier alert. It is the quickest thing an analyst can do after an intrusion, and it is often where hunting starts. It is also a good way to see the difference between the two kinds of observable.

Consider an intrusion, invented for this lesson, that runs in five stages over a week: a password is guessed for a remote access account; a user opens a shortcut file from a downloaded archive, which starts PowerShell to fetch code from the attacker's server; that code installs a new service whose program it has already saved in `C:\ProgramData\`; the attacker uses a stolen credential to open sessions on several file servers; finally it creates a new local account on one of them. The threat report that follows names one indicator: the server's address.

An indicator search for that address finds the stage whose command line contained it, and anything else that happened to record it. It finds nothing for the new service, whose program was already on disk, nothing for the file server sessions or the new account, which record accounts and hosts rather than outside addresses, nothing for the password guessing if it came from another address, and nothing at all once the attacker moves to a new server next week. A behaviour detection for each stage (a success after many failures; a shortcut file starting PowerShell that downloads; a service installed from outside the software folders; one account reaching many hosts; a local account created outside the build process) finds every stage, whichever server, file or address the attacker used, and keeps finding them in the next intrusion.

That does not make the indicator useless. It is fast, precise for as long as it is current, and excellent for asking "did this ever touch us?" across historical data. It needs an expiry date (Session 01), and it is a starting point for the analyst, not the detection the bank relies on.

## 5. Applying the method to this session's techniques

| Technique | Easy observable | More resilient observable | What the resilient choice costs |
|---|---|---|---|
| Malicious document (T1204.002) leading to a script host or LOLBin | The attachment's file name, or the server address in a command line | The Office program as parent of a script host or LOLBin, by file name, ignoring case and folder | Two lists to own; a renamed child escapes unless the original file name is checked |
| Scheduled task persistence (T1053.005) | The task name from a report | A root task, or any task, whose program runs from outside the software folders | A list of approved folders; software that installs per user |
| Group change (T1098.007) | The name of the account that was added | An addition to a privileged group by anyone not on the approved list | The approved list must be complete and maintained |
| Kerberoasting (T1558.003) | One service account's name | One requester, RC4 tickets, many distinct services, short window | Legacy RC4 accounts must be known; AES requests escape it |
| Password spraying (T1110.003) | The spraying address | Many distinct accounts failing from one address, then a success | Shared addresses must be handled; distributed sprays escape it |

Two rows show the method's limit. For the Kerberoasting pattern, a rule that requires RC4 is more precise than one that counts distinct services whatever the encryption type, and less resilient, because a requester can ask for AES tickets (Lesson S06-L03: a course statement, not Microsoft's). A breadth rule without the encryption condition would be harder to evade and noisier, because accounts that legitimately reach many services, such as a vulnerability scanner's, may also ask for many tickets in a short time. Neither is the single right answer; layering them, with the noisier one at lower severity, is defensible. For GMB-DET-027 (Session 01), the resilient observable is the parent-child pair, but its child list is a constant like any other: a name missing from the list is a hole the size of that name. Resilience is a property of the observable and of the way the lists around it are kept.

## 6. Writing the choice down

The observable a detection rests on belongs in its documentation, next to the constants. A useful record has four lines:

- **Observable:** what the logic depends on, in fields ("`ParentImage` file name in list A and `Image` file name in list B").
- **Level:** where it sits on the pyramid, and why.
- **Evasion:** what the attacker would have to change for it to miss, and what the environment could change.
- **Layer:** the other observable that covers what this one gives up, if any, and its detection's id.

This is the reasoning this session's lab asks for in each justification. A reviewer reading it should be able to say, without running anything, what the detection will survive and what it will not.

## Worked detection

### Requirement

Notice a successful sign-in for an account that had another successful sign-in from a different country in the two hours before it: the course's simple form of impossible travel (Lesson S06-L04, section 3).

### Data source and fields

`gmb6-entra-signin`. Fields: `ResultType` (0 for success), `UserPrincipalName` (the account), `Location` (a two-letter country code), `timestamp_utc`, and for triage `IPAddress`, `ClientAppUsed` and `AppDisplayName`.

**Why this observable.** Compared with an address watchlist (IP addresses on the pyramid, changed by the attacker in minutes) or the client application (a value the attacker chooses), a change of country for one account is a consequence of the attacker not being where the user is. To evade it the attacker must sign in from the user's own country, which is a change of method, not of a value. It needs only fields every sign-in has. Its cost is precision, as the result shows.

### Logic

The search keeps successful sign-ins, lowers the account, sorts oldest first, and gives each sign-in the number of distinct countries for that account in the 120 minutes up to and including it, keeping those with two or more.

```spl
index=de101 sourcetype=de101:signin ResultType="0"
| eval user=lower(UserPrincipalName)
| sort 0 _time
| streamstats time_window=120m dc(Location) as countries by user
| where countries>=2
| table event_id _time user IPAddress Location ClientAppUsed AppDisplayName countries
```

The same `streamstats` limits as in Lessons S06-L03 and S06-L04 apply.

Applied to the course files (worked out from the CSV, not run in Splunk), it selects **11 successful sign-ins**, all for one account: the account that the spray in Lesson S06-L04 reached. Six are the outside address's sign-ins from the Netherlands. The other five are **the user's own**: sign-ins from the Dubai office egress address and from the user's phone on home broadband, each selected because one of the foreign sign-ins came less than two hours before it. The rule flags both sides of the change of country, as Lesson S06-L04 warned, and triage must tell them apart by address, client and application. Here that is easy: the foreign sign-ins all used IMAP from one outside address.

A simpler version that selects every successful sign-in by any user with successes from more than one country during the day selects 26. It adds the account's other nine successful sign-ins, none of which had a sign-in from another country in the two hours before it (two came shortly before the first foreign sign-in, which the rule does not look ahead to; the rest came well after the last), and a member of staff who really did fly to London, whose sign-ins from the two countries are many hours apart.

### Sigma rule

A base rule for successful sign-ins and a `value_count` correlation on `Location` per account express the same logic. The `logsource` values are the course's assumption, and the rules have not been converted.

```yaml
title: Successful cloud sign-in
id: 2f6a9d14-8c3b-4e57-b1a0-6d4e2c9f7b18
name: de101_s06_successful_signin
status: experimental
description: DE 101 S06 worked detection, base rule. Sign-ins whose ResultType is 0.
logsource:
    product: azure
    service: signinlogs
detection:
    selection:
        ResultType: '0'
    condition: selection
level: informational
---
title: One account signs in from two countries within two hours
id: 7d3e1b62-4a9f-4c85-9e27-0b8f5a3c6d91
status: experimental
description: DE 101 S06 worked detection. Two or more distinct countries in successful sign-ins for one account within two hours. Flags both sides of the change.
correlation:
    type: value_count
    rules:
        - de101_s06_successful_signin
    group-by:
        - UserPrincipalName
    timespan: 2h
    condition:
        field: Location
        gte: 2
tags:
    - attack.t1078.004
level: medium
```

### Why each constant

- **120 minutes.** It stands in for "could not have travelled": the course's data has no distances, and the course assumes that two hours is shorter than a journey from the UAE to most countries the bank's staff visit. It is too long for neighbouring countries, which is recorded as a false positive source.
- **Two distinct countries.** The smallest change that means anything with country codes alone.
- **Successful sign-ins only.** A failure from abroad shows an attempt, not a credential in use; it belongs to a different, lower-severity detection.

### Blind spots

- **An attacker in the user's country**, or signing in through an address located there.
- **Non-interactive sign-ins** (token use), which are in another table.
- **Country codes only**: a long journey inside one large country, or between two close ones, is invisible or misjudged.
- **Latency**: the bank's sign-in log arrives 31 to 97 minutes late, which shortens the time to act.

### False positives

- Both sides of every real change: the user's own sign-ins after an attacker's.
- Staff whose traffic leaves through a provider or VPN located in another country, and phones on networks that route abroad.
- Genuine short trips to a neighbouring country.

Two of this session's worked detections (the scheduled task and the certutil download) found members of staff breaking policy, not an intruder, and this one flags a user's own sign-ins next to the attacker's. All three were working as designed. Choosing a resilient observable means accepting that it finds everyone who shows the behaviour, and designing the triage for that.

## Knowledge check

1. A colleague proposes adding the SHA-256 of `rundll32.exe` to the bank's bad-hash lookup after an incident in which the attacker used it. What is wrong with the idea, and what would you suggest?

Answer: The attacker used the legitimate Windows program, so its hash matches every computer and every routine use; the lookup would alert on Windows itself, or be excluded and do nothing. Suggest an observable about how it was used: its parent, its command line and what it loaded, which is where the behaviour is.

2. Why can an observable be expensive for the attacker to change and still make a poor detection?

Answer: Because resilience has a second half: the environment. If ordinary changes (a software update moving a folder, a different letter case, a new address range) break the match, or the data is missing on hosts in scope, or the matches are too many for triage, the detection fails for reasons that have nothing to do with the attacker.

3. When would you layer an indicator-based detection with a behaviour-based one for the same technique, rather than choosing?

Answer: When the indicator is fresh and precise (for example from an active campaign) but short-lived, and the behaviour detection is durable but noisier. The indicator catches the known campaign quickly; the behaviour catches what the indicator misses. Each layer has its own assumption and review date, and the indicator its expiry.

## Key terms

- **Indicator search** — A search of the data for a known value, such as an address or a hash from a report or an earlier alert, used to find where that value appears.
- **Observable** — Any fact that can be seen in data, such as a file hash, an address, a process name or a command line; most observables describe normal activity.
- **Pyramid of Pain** — David J Bianco's model (2013, revised 2014) that ranks six types of indicator, from hash values up to TTPs, by how much difficulty it causes an attacker when defenders detect and respond to them.
- **Resilient** — Of a detection: keeps working when the attacker changes tools or values and when the environment changes its data.
- **Resilient observable** — The observable a detection rests on that is costly for the attacker to change and stable when the environment changes, while the available data supports it on the hosts in scope.

## Summary

- Ask two questions of every observable: what the attacker would change to evade it, and what the environment would change to break it.
- For built-in programs the hash and the name are near useless; the parent, the command line and the use are where the behaviour is.
- An indicator search finds the stages that recorded the value; behaviour detections find every stage, in this intrusion and the next.
- The most resilient observable is right only when the data supports it and triage can handle it; otherwise choose the most resilient one that does, and layer.
- **Practical takeaway:** document each detection's observable, its level on the pyramid, what evades it and what layer covers the gap.

## References

- David J Bianco, *The Pyramid of Pain*, 2013 (revised 2014), Enterprise Detection & Response blog: https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html
- *Ingress Tool Transfer* (T1105) and *certutil* (S0160), MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/techniques/T1105/ ; https://attack.mitre.org/software/S0160/
- *Valid Accounts: Cloud Accounts* (T1078.004) and detection strategy DET0546, MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1078/004/ ; https://attack.mitre.org/detectionstrategies/DET0546/
- *Rename Legitimate Utilities* (T1036.003), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1036/003/
- *Kerberoasting* (T1558.003), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1558/003/
- *What are risk detections?* (Microsoft Entra ID Protection), Microsoft Learn: https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks
- *SigninLogs* table reference, Microsoft Learn (Azure Monitor): https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
