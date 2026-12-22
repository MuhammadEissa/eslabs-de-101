# S04-L04 — Adding context at search time

## Overview

An alert that says only "account X, host Y, event 4625" sends the analyst off to look things up: whose account is it, is it a person or a service, what does the host do, how worried should they be, and what kind of attack is this? Every minute spent looking that up is a minute not spent deciding. This lesson shows how to put the answers into the detection itself, at search time, with asset and identity lookups, a severity worked out by rule, and technique tags, and how to do it without creating new blind spots.

## Learning objectives

- **DE101-S04-O4** Add context at search time: asset and identity lookups, severity, technique tags

## 1. What the analyst needs in the alert

**Context** is the information added to an alert, beyond the matching events themselves, that an analyst needs to judge it: who the account belongs to, what the system is for, how much it matters, and what technique the behaviour represents. **Enrichment** is the act of adding that context, either when the detection runs (at search time) or later, by hand or by an automation tool.

Doing it at search time has three advantages. The context is the same for every alert of that detection, rather than depending on which analyst looked it up. It can change the result: an alert on a critical server can be given a higher severity, and an alert about a test account can be suppressed. And it is recorded with the alert, so a reviewer months later sees what the analyst saw.

A useful test is to ask what the analyst would search for in the first five minutes of triage, then put the answers into the alert. For an authentication alert at Gulf Meridian Bank that usually means:

| Question | Where the answer comes from |
|---|---|
| Whose account is this, and is it a person, an administrator or a service? | Identity lookup |
| Is the account active, disabled or a leaver? | Identity lookup, fed from HR and the directory |
| What does this host do, and how critical is it? | Asset lookup |
| Who owns the host, and in which site is it? | Asset lookup |
| How urgent is this alert? | Severity rule in the detection |
| What kind of attack does it suggest? | Technique tag in the detection |

## 2. Lookups in SPL

A **lookup** is a table that Splunk matches against fields in events at search time, adding the table's other columns to each matching event. The common kind is a **CSV lookup**, which Splunk describes as "file-based lookups that match field values from your events to field values" in a table. Setting one up has two parts: you upload the lookup table file, and then "You must create a lookup definition from the lookup table file". Searches use the definition's name.

The `lookup` command adds the columns:

```spl
| lookup gmb_assets host AS asset OUTPUT role criticality site
```

Read it as: in the `gmb_assets` table, find the row whose `host` column equals this event's `asset` field, and copy its `role`, `criticality` and `site` columns into the event. The `AS` clause maps a lookup column to an event field with a different name. Two output keywords behave differently: "If the OUTPUT clause is specified, the output lookup fields overwrite existing fields", while with `OUTPUTNEW` "the lookup is not performed for events in which the output fields already exist". Use `OUTPUT` unless you deliberately want to keep values the event already has.

Three practical rules follow from Splunk's documentation and from experience with lookups that went wrong.

**Normalise the keys.** A CSV lookup defined in Splunk Web has a "Case sensitive match" option that is "Selected by default". If the table says `gmb-fs01` and the event says `GMB-FS01`, they do not match. Store every key in lower case, and lower the event field before the lookup, as Lesson S04-L03 recommended for comparisons.

**Decide what happens when there is no match.** Splunk's `lookup` page does not say what the output fields contain when no row matches, so do not leave it to chance. Give each output field an explicit default straight after the lookup with `coalesce`, which "returns the first value that is not NULL":

```spl
| eval criticality=coalesce(criticality, "unknown")
```

An "unknown" asset is itself useful context: a host missing from the asset table is either new or unmanaged, and both deserve a look.

**Look at the table.** Splunk's reference says to use `inputlookup` "to search the contents of a lookup table", so `| inputlookup gmb_assets` shows what the detection will match against. Check it when a detection's context looks wrong.

## 3. Asset and identity lookups

An **asset lookup** is a lookup keyed on a host name or address that adds what the system is, who owns it and how critical it is. An **identity lookup** is a lookup keyed on an account name that adds who the account belongs to, what kind of account it is and whether it is still active.

A small part of Gulf Meridian Bank's two tables, as the SOC keeps them:

| host | role | criticality | site | owner_team |
|---|---|---|---|---|
| gmb-dc01 | domain controller | critical | DXB | Infrastructure |
| gmb-fs01 | file server | high | DXB | Infrastructure |
| gmb-rds01 | remote desktop server | high | DXB | End-user services |
| gmb-wks-dxb-001 | teller workstation | medium | DXB | Branch operations |

| account | account_type | department | status | left_date |
|---|---|---|---|---|
| teller.dxb01 | person | Branch operations | active | |
| svc-backup | service | Infrastructure | active | |
| adm-it01 | administrator | IT support | active | |
| teller.dxb07 | person | Branch operations | left | 2026-10-31 |

Designing them well matters more than the SPL that reads them:

- **One key column, normalised.** Lower-case host names and account names, without domain prefixes, unless the detection needs the domain to tell two accounts apart.
- **Few, decision-ready columns.** `criticality` with four agreed values beats a free-text "notes" column. Each column should answer a triage question.
- **A named source and refresh.** The asset table is built from the bank's configuration database every night; the identity table from the HR leavers list and the directory every morning. Each table records when it was last built.
- **An owner.** Someone is responsible for each table being right, and the detection's documentation names them.

A lookup is data the detection depends on, so it can fail silently like any other data source. A stale identity table that still lists a leaver as active hides exactly the alert this lesson's worked detection exists to raise. Add the tables to the SOC's data health checks: alert if a table has not been rebuilt for two days, or if its row count drops sharply.

## 4. Severity at search time

**Severity** is the urgency a detection assigns to an alert, which decides how quickly and by whom it is handled. Setting one fixed severity for a detection treats every alert the same, whether it hits a teller's workstation or a domain controller. Working it out at search time, by a written rule, makes severity carry information.

The `if` and `case` functions do this. `case` "accepts alternating conditions and values" and "returns the first value for which the condition evaluates to TRUE", so the order of the conditions is the order of precedence:

```spl
| eval severity=case(criticality="critical", "high", account_type="administrator", "high", criticality="high", "medium", criticality="unknown", "medium", criticality="medium", "low", criticality="low", "low", true(), "medium")
```

Three rules keep severity honest:

- **Write the rule in the documentation**, as a short table, so that an analyst can see why an alert is "high".
- **Base it on context, not on fear.** Severity should go up for the things the bank has agreed are most important (critical assets, privileged accounts), not because the behaviour sounds alarming.
- **Give it a default.** Splunk's reference states: "The function defaults to NULL if none of the `<condition>` arguments are true." An alert with no severity can drop out of queues and sorts, so end every `case` with `true()`, a function that returns TRUE, followed by the default value, as Splunk's own example does. In the example, the four agreed criticality values (critical, high, medium, low) and "unknown" each have a condition, and `true(), "medium"` catches anything else, such as a value someone mistyped in the table.

Sigma has a fixed `level` field (`informational`, `low`, `medium`, `high`, `critical`), which is the starting severity of the rule. Search-time severity rules sit on top of that in the SIEM.

## 5. Technique tags

A **technique tag** is a field or label on a detection or alert that names the ATT&CK technique it detects, such as T1110.003 for password spraying. In SPL it is usually a fixed field added with `eval`:

```spl
| eval mitre_technique="T1078.002", mitre_tactic="initial-access"
```

In Sigma it goes in `tags`, in the specification's `attack` namespace: technique identifiers are written as `attack.t1110.003` and tactics as names such as `attack.credential-access`.

Tags are used three ways: by the analyst, to recognise the kind of activity and find the right playbook; by the detection engineer, to build the coverage map that Session 02 introduced; and by the risk-based alerting that Session 09 teaches, where alerts on the same entity are combined across techniques. Each use only works if the tag is accurate. Tag the technique the logic actually detects, not the one you hope it detects. A detection of administrative tools started by non-IT users suggests remote services use but does not prove it; if in doubt, tag the narrower technique and say why in the documentation.

## Worked detection

### Requirement

Notice any logon attempt, successful or not, by an account that the bank's HR leavers list records as having left. A leaver's account should be disabled on their last day; an attempt to use it means the account was not disabled, or someone still has the password, or a device somewhere is still configured with it. The alert must say who the account belonged to, when they left, what system was targeted and how critical it is. ATT&CK v20.1 lists misuse of an existing domain account under T1078.002 Domain Accounts.

### Data source and fields

Windows Security events 4624 (successful logon) and 4625 (failed logon) in `gmb-windows-security`. Fields: `windows_event_code`, `TargetUserName`, `host`, `IpAddress`, `timestamp_utc`. Context from the `gmb_identities` and `gmb_assets` lookups shown in section 3.

### Logic

The search keeps logon events, normalises the account and host names, adds the identity context and keeps only leavers, then adds the asset context with a default, works out the severity, tags the technique and summarises per account and host.

```spl
index=de101 sourcetype=de101:security (windows_event_code=4624 OR windows_event_code=4625)
| eval account=lower(TargetUserName), asset=lower(host)
| lookup gmb_identities account OUTPUT status department left_date
| where status="left"
| lookup gmb_assets host AS asset OUTPUT role criticality owner_team
| eval criticality=coalesce(criticality, "unknown")
| eval outcome=if(windows_event_code=4624, "success", "failure")
| eval severity=if(outcome="success" OR criticality="critical", "high", "medium")
| eval mitre_technique="T1078.002"
| stats count min(timestamp_utc) as first_utc max(timestamp_utc) as last_utc values(outcome) as outcomes values(IpAddress) as sources values(department) as department values(left_date) as left_date values(role) as role values(criticality) as criticality values(severity) as severity values(mitre_technique) as mitre_technique by account asset
```

The context fields go into `values()` rather than the `BY` clause on purpose: as Lesson S04-L03 noted, the `stats` page does not say what happens to events missing a `BY` field, and the context fields are exactly the ones that may be empty.

Applied to the course files with the identity table above (worked out from the CSV, not run in Splunk), the logic selects one row: two failed logons for `teller.dxb07` on `GMB-FS01`, from one workstation address, 15 seconds apart at 05:02 UTC, which is 09:02 at the branch. With `gmb-fs01` rated "high" and no success, the severity is "medium". The likely story, which the analyst confirms, is a shared branch PC that still has the leaver's account saved for a mapped drive. The finding is still worth the alert: it shows that a leaver's credentials are stored on a shared device.

### Sigma rule

Sigma has no lookup command. Its placeholder mechanism stands in for a list that would be filled in when the rule is converted: the specification leaves the replacement of a placeholder written with the `expand` modifier to the conversion tool's processing pipeline, and says a tool that cannot handle a placeholder "must reject the rule". No pipeline for `%leaver_accounts%` exists in this course, and the rule has not been converted. The asset context and the severity rule stay in the SIEM.

```yaml
title: Logon attempt by a leaver account
id: 4e8b2d17-6a39-4c50-9f84-1b7d3e5a2c96
status: experimental
description: DE 101 S04 worked detection. Successful or failed logon for an account on the HR leavers list. The leavers list is supplied at conversion time through the leaver_accounts placeholder.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID:
            - 4624
            - 4625
        TargetUserName|expand: '%leaver_accounts%'
    condition: selection
falsepositives:
    - Devices that still hold a leaver's saved password
tags:
    - attack.initial-access
    - attack.t1078.002
level: medium
```

### Why each constant

- **"left" in the identity table.** Taken from the HR leavers feed, which the bank treats as the authoritative record of who has left. The detection is only as current as the last refresh.
- **Both successes and failures.** A failure shows a credential is stored somewhere; a success shows the account is still enabled. Both need action, at different urgency.
- **Severity rule.** "High" for any success or any critical asset, because either means the account works or the target matters most; "medium" otherwise. Agreed with the SOC lead and recorded in the documentation.

### Blind spots

- **A stale leavers feed.** If HR records the leaver late, the attempts before the update are missed.
- **Renamed or reused accounts.** An account renamed before the person left, or a name reused for a new joiner, breaks the match.
- **Other authentication paths.** VPN, web mail and cloud sign-ins are not in this source.
- **Failed lookups.** If the identity table is missing or empty, every event's `status` is empty and the detection silently selects nothing; the table needs its own health check.

### False positives

- A shared device or service still configured with a leaver's saved credentials, which is a real finding but not an attack.
- A leaver kept on for a short handover with HR's agreement but recorded as "left" early.
- Test events created by the SOC to check the detection.

## Case

Al Noor Health, the fictional Abu Dhabi hospital group, has a detection named ANH-DET-044, "Remote access to the pharmacy system". It alerts on any successful remote desktop logon to the four servers that run the group's pharmacy dispensing application. It enriches each alert with an asset lookup (server role, criticality, owning team) and an identity lookup (account owner, department, account type), and gives every alert the severity "high".

Last month it raised 212 alerts. The SOC's notes show three things. First, 190 alerts were the pharmacy vendor's support engineers, whose accounts the identity lookup shows as "unknown" department and "unknown" type. Second, eleven alerts showed the asset role as "unknown" because the infrastructure team rebuilt two of the servers with new names in capitals, while the asset table still lists the old names in lower case. Third, the one alert that the SOC escalated, a logon by a ward clerk's account at 03:10, had to be found by an analyst reading every alert, because it looked the same as the other 211.

1. Explain why the vendor accounts and the rebuilt servers show "unknown", and say what you would change in the lookups and in the detection's logic to fix each problem.
2. Propose a search-time severity rule for ANH-DET-044 that would have made the ward clerk's logon stand out, and state the assumption behind each condition in your rule.
3. Which ATT&CK technique would you tag on this detection, and what would make the tag misleading?

## Knowledge check

1. A detection runs `| lookup gmb_assets host OUTPUT criticality` without changing the event's `host` field, and every alert shows an empty criticality. The table has rows for every server. What is the likely cause and the fix?

Answer: The events record host names in capitals and the table stores them in lower case, and CSV lookups match case-sensitively by default. Lower the field first (`eval asset=lower(host)`) and look up `host AS asset`, and give the output a default with `coalesce` so that a missing row shows as "unknown".

2. Why should a severity rule built with `case()` end with `true()` and a default value?

Answer: `case()` returns the value for the first condition that is true and, as Splunk documents, defaults to NULL if none is true. An alert with a NULL severity can drop out of queues or sorts that rely on that field. A final `true(), "medium"` (or whatever default the SOC agrees) gives every alert a severity.

3. What is the risk of tagging every authentication detection with T1110 Brute Force "to show coverage"?

Answer: The coverage map then claims protection the logic does not give, so gaps are hidden from the people deciding what to build next, and analysts are pointed to the wrong playbook. Tag the technique the logic actually detects.

## Key terms

- **Asset lookup** — A lookup keyed on a host name or address that adds what the system is, who owns it and how critical it is.
- **Context** — The information added to an alert, beyond the matching events, that an analyst needs to judge it, such as who owns the account and how critical the system is.
- **CSV lookup** — A Splunk lookup whose table is an uploaded CSV file, used through a lookup definition.
- **Enrichment** — Adding context to an alert, either when the detection runs or afterwards.
- **Identity lookup** — A lookup keyed on an account name that adds who the account belongs to, what kind of account it is and whether it is still active.
- **Lookup** — A table that Splunk matches against fields in events at search time, adding the table's other columns to each matching event.
- **Severity** — The urgency a detection assigns to an alert, which decides how quickly and by whom it is handled.
- **Technique tag** — A field or label on a detection or alert that names the ATT&CK technique it detects.

## Summary

- Put into the alert what the analyst would otherwise look up in the first five minutes: owner, account type, status, asset role, criticality, severity and technique.
- CSV lookups match case-sensitively by default: store keys in lower case and lower event fields before looking them up. Give every output field an explicit default.
- Asset and identity tables are data sources: give each a source, a refresh, an owner and a health check.
- Work severity out by a written rule from agreed context, and tag the technique the logic actually detects.
- **Practical takeaway:** for each detection, list the triage questions, map each to a lookup, a severity rule or a tag, and record the table owners in the documentation.

## References

- *lookup* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/lookup
- *Define a CSV lookup in Splunk Web*, Splunk Enterprise 10.9 Knowledge Management Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.9/use-lookups-in-splunk-web/define-a-csv-lookup-in-splunk-web
- *inputlookup* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/inputlookup
- *Comparison and Conditional functions*, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/evaluation-functions/comparison-and-conditional-functions
- *Sigma rules specification* (placeholders), v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *Sigma tags appendix*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md
- *Valid Accounts* (T1078), MITRE ATT&CK v20.1, The MITRE Corporation: https://attack.mitre.org/techniques/T1078/
