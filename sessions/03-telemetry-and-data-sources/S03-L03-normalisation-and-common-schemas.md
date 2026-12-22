# S03-L03 — Normalisation and common schemas

## Overview

The same fact arrives under different names from different sources: a command line is `CommandLine` in one log, `process` in a Splunk data model and `process.command_line` in Elastic's schema. A detection written against one set of names silently fails against another, with no error message. This lesson explains how normalisation solves that problem, compares the three schemas you are most likely to meet (Splunk CIM, Elastic ECS and OCSF), and shows why consistent fields decide whether a rule can move between sources and tools.

## Learning objectives

- **DE101-S03-O3** Explain normalisation and common schemas (Splunk CIM, Elastic ECS, OCSF) and why field consistency decides whether a rule is portable

## 1. One fact, many names

Take one fact a detection needs: the full command line of a process that started. Here is where it lives in sources and schemas this course uses (field names as each publisher documents them):

| Where | Field holding the command line | Field holding the account | Field holding the source address of a logon |
|---|---|---|---|
| Windows Security 4688 / 4624 | `CommandLine` | `SubjectUserName` (4688), `TargetUserName` (4624) | `IpAddress` (4624) |
| Sysmon event 1 | `CommandLine` | `User` | not applicable |
| Splunk CIM 8.9 | `process` (Endpoint, Processes dataset) | `user` | `src` (Authentication) |
| Elastic ECS 9.6.0 | `process.command_line` | `user.name` | `source.ip` |
| OCSF 1.10.0 | the `process` object's `cmd_line` attribute (Process Activity class) | the `user` object | the `src_endpoint` object (Authentication) |

The words differ, and so do the shapes. CIM uses flat names. ECS uses dotted names grouped into field sets (`process`, `user`, `source`). OCSF builds events from objects: a Process Activity event has a `process` object, which has a `cmd_line` attribute.

Values differ too. A successful logon is Windows event 4624; in CIM's Authentication data model the `action` field takes one of the prescribed values `success`, `failure`, `pending` or `error`; ECS's `event.outcome` takes `failure`, `success` or `unknown`; OCSF's Authentication class uses `status_id`, where 1 is Success and 2 is Failure.

**Normalisation** (in this session's sense) is the work of mapping each source's fields and values onto one shared set of names and values, so that a search or rule written once works for every source mapped to that set. It is a broader idea than to **normalise** a single value, which means to convert values to one standard form, such as lower case or a path without quotes, before comparing or grouping them; that is one step inside it, and Session 04 will use it in detection logic. A **schema** is the published set of names, types and allowed values that sources are mapped to. A **field mapping** is the record of which source field feeds which schema field, and how values are converted.

## 2. Three schemas

All three publish their documentation openly and are versioned. Version numbers below are at the time of writing (Dec 2026); check for the current release before you rely on a field.

### Splunk Common Information Model (CIM), 8.9.0

The CIM is Splunk's shared set of **data models** and field names, released as a Splunk-supported add-on (8.9.0, 8 December 2026; a splunk.com account is needed to download it). A **data model** is a named, structured set of datasets and fields defined over events, such as the CIM Authentication model, so that searches can use consistent field names whatever product logged the event; Lesson S04-L02 will show how to search one. The CIM is organised by kind of activity: Authentication, Endpoint, and others. Events join a data model's dataset through tags, for example `authentication` for the Authentication dataset. Field names are flat and short: `user`, `src`, `dest`, `action`, `app` in Authentication; `process`, `process_name`, `parent_process`, `parent_process_name`, `process_id` in the Endpoint Processes dataset; `service_name`, `service_path`, `start_mode` in Endpoint Services.

What the CIM gives you: searches and accelerated data models that work across every product mapped to it in your Splunk. What it asks of you: the mapping, usually supplied by a source's add-on and checked by you, because a data model only holds what the mapping fills.

### Elastic Common Schema (ECS), 9.6.0

ECS is Elastic's open schema, documented as "ECS version 9.6.0" at the time of writing and published under the Apache-2.0 licence. It groups fields into **field sets** such as Event, Host, Process, Source and User. Every event must have `@timestamp`, "Date/time when the event originated". Examples of its fields:

- `process.command_line`: "Full command line that started the process, including the absolute path to the executable, and all arguments."
- `process.executable`: "Absolute path to the process executable."; `process.name`: "Process name."
- The parent process uses the same process fields again under `process.parent`, described as "Information about the parent process".
- `user.name`: "Short name or login of the user."; `source.ip`: "IP address of the source (IPv4 or IPv6)."
- `event.category`, with allowed values that include `authentication`, `process`, `network` and `file`; `event.outcome`, with `failure`, `success` or `unknown`.

ECS also separates times that matter for data quality: `@timestamp` is when the event happened, `event.created` "when the event was first read by an agent, or by your pipeline", and `event.ingested` "when an event arrived in the central data store". Lesson S03-L04 uses that distinction.

### Open Cybersecurity Schema Framework (OCSF), 1.10.0

OCSF is an open schema project (Apache-2.0), at version 1.10.0 at the time of writing, with 1.11.0 in development. It organises events into **categories** and **classes**, each with a number:

- Category 1, System Activity, includes the **Process Activity** class (class UID 1007). Its `activity_id` says what happened to the process: 1 Launch, 2 Terminate, 3 Open, 4 Inject, 5 Set User ID. Required attributes include `process`, `actor`, `device` and `time` (a UTC epoch value in milliseconds).
- Category 3, Identity & Access Management, includes the **Authentication** class (class UID 3002), with `activity_id` 1 Logon, 2 Logoff, 3 Authentication Ticket, 4 Service Ticket Request and others; `user`, `src_endpoint`, `dst_endpoint`; and `status_id` 0 Unknown, 1 Success, 2 Failure, 99 Other.

The Process object has `cmd_line` ("The full command line used to launch an application, service, process, or job"), `name`, `path`, `pid`, `parent_process` and `user`.

OCSF's design choice is that an event says what kind of activity it is with numbers (class, activity, status) as well as names.

### Comparing them

| | Splunk CIM | Elastic ECS | OCSF |
|---|---|---|---|
| Version at the time of writing | 8.9.0 | 9.6.0 | 1.10.0 |
| Shape | Data models and datasets with flat field names | Field sets with dotted field names | Categories, classes and nested objects with attributes |
| How an event's kind is shown | Tags place it in a dataset | `event.category` and related fields | `category_uid`, `class_uid`, `activity_id` |
| Outcome of a logon | `action`: success, failure, pending, error | `event.outcome`: success, failure, unknown | `status_id`: 1 Success, 2 Failure (0 Unknown, 99 Other) |

None of them is "the standard". The one that matters to you is the one your SIEM and your detection content use, and the job is the same with each: map the sources, then check the mapping.

## 3. Why field consistency decides portability

A rule is **portable** when it gives the same result on every source and tool it is meant to run on. Portability needs three things, and normalisation provides only the first by itself.

**Same name.** The fields the rule reads must exist under the names it uses. Here is the same detection written twice, first against raw Sysmon fields in a course index, then against CIM fields. The first selects PowerShell process starts whose command line contains the full encoded-command parameter, using Sysmon's own names; the second does the same through the CIM names. Neither has been run in Splunk.

```spl
index=gmb_sysmon EventID=1 Image="*\\powershell.exe" CommandLine="*-EncodedCommand*"
```

```spl
index=gmb_endpoint process_name=powershell.exe process="*-EncodedCommand*"
```

The first works only on data that keeps Sysmon's field names (and only if `EventID` is the name your add-on gives the Sysmon event number, which you should check in your own data). The second works on any source whose mapping fills `process_name` and `process`, from Sysmon, Windows 4688 or an EDR feed, provided each mapping fills them. Run the first against an index of 4688 events and it returns nothing: not an error, just nothing. That is the most dangerous failure in detection engineering, because it looks exactly like "no attack today".

**Same meaning.** A field with the right name can hold a different thing. Does `user` hold `DOMAIN\name`, `name` or `name@domain`? Does `src` hold the address of the client or of a load balancer in front of it? Does a source's "process" field hold the full command line or only the file name? Two products mapped to the same name with different meanings give the same rule different results. Check a sample of values from each source, not just the field list.

**Same values.** Outcomes, categories and actions must use the schema's vocabulary. If one source's mapping writes `action=Success` and another `action=success`, a case-sensitive comparison, one that treats `Success` and `success` as different values, splits them (Session 04 will show where SPL compares this way). If one product's failed logon is mapped to `failure` and another's to `error`, a rule for failures misses half of them.

Sigma (Session 05) meets the same problem from the other side. The Sigma specification tells authors to use field names "as they appear in the log source", and conversion tools let you choose a **processing pipeline** at conversion time (sigma-cli, for example, takes one with its `-p` option) to adapt a rule to the target environment. What a given pipeline changes is described in its own documentation, and it was not checked for this course; for the purposes of this course, a Sigma rule written with Sysmon field names would need to be mapped before it can search CIM-named data.

## 4. Checking a mapping before you trust it

Normalisation moves the field problem; it does not remove it. A detection engineer checks the mapping for every field a detection depends on, for every source it should read. A **field mapping check** has four questions per field per source:

1. **Mapped?** Does this source's mapping fill the schema field at all?
2. **Filled?** In a sample of recent events, what share has a value? (Lesson S03-L04 calls this the fill rate.)
3. **Same meaning?** Do the values look like the same thing as in the other sources (format, scope, which side of a connection)?
4. **Same vocabulary?** Do enumerated values (outcome, action, category) use the schema's allowed values, in the same case?

Write the result as a small table beside the detection:

| Field the detection needs | Source A: Sysmon | Source B: Windows 4688 | Source C: EDR feed |
|---|---|---|---|
| `process_name` | mapped, filled 100% | mapped, filled 100% | mapped, filled 100% |
| `process` (command line) | mapped, filled 100% | mapped, filled 99% | not mapped |
| `parent_process_name` | mapped, filled 100% | not mapped | mapped, filled 97% |
| `user` | `DOMAIN\name` | `name` only | `name@domain` |

(This table is an illustration, not any organisation's real data.) Read it as a detection engineer: the rule works on source A; on source B any condition on the parent process can never be true, because the mapping does not fill the field even though the raw event has it; on source C an encoded-command rule cannot run at all; and any grouping by `user` will treat one person as three accounts until the formats are aligned.

You can run the check without any SIEM feature. Export a few hundred recent events from each source into a spreadsheet, one sheet per source, and add one column per field the detection needs. Count the blanks to get the fill rate. Sort each field's values and read the first and last twenty: odd formats, wrong-side addresses and unexpected vocabularies show up quickly by eye. Do it again after any parser or add-on change, and keep the sheets: the next person who asks "did this field ever work?" will want them.

Record, too, which schema version each mapping was written for. A mapping written for an older schema version can still run against a newer one and quietly leave new or renamed fields empty.

That last row is the reason many teams add one more step: a small normalising expression in the detection itself, such as lowering and stripping a domain prefix, written once in a shared macro or lookup so every detection treats accounts the same way.

## 5. Normalisation's costs and limits

Normalisation is worth doing, but it is not free and not complete.

- **It loses detail.** A schema keeps the fields it defines. A source-specific field that matters for one detection (for example Sysmon's process GUID) may have no schema field, and the detection must read the raw source.
- **It hides what it cannot map.** A field that maps to nothing simply is not there in the normalised view. Without a mapping check, nobody notices.
- **It changes.** Schemas release new versions and add-ons change their mappings; a parser update can move a value from one field to another. Treat mapping changes like code changes: reviewed, dated and followed by a check that the detections that depend on them still match.
- **It is not the same as quality.** A perfectly mapped field that arrives an hour late or from half the hosts is still a gap. That is the next lesson.

The practical position for most SOCs: write detections against the schema where the mapping is checked and complete for every source in scope; write them against raw source fields where the schema loses something the detection needs; and in both cases, record which fields the detection depends on, so the next mapping change can be checked against that list.

## 6. Worked example: porting one detection across schemas

Suppose a detection, written for a Splunk environment, counts failed logons per account and source address and alerts at 20 in 10 minutes. It is written against the CIM Authentication data model:

```spl
| tstats count from datamodel=Authentication.Authentication by Authentication.action, Authentication.user, Authentication.src
| where 'Authentication.action'="failure" AND count >= 20
```

It counts events per outcome, account and source address from the data model, then keeps the failures that reach 20. It reads three fields and one value. (It has not been run in Splunk; it filters with `where` after `tstats` rather than inside it, because Splunk's `tstats` reference says its WHERE clause "can contain only indexed fields", a condition that Session 04 will return to; and for brevity the time window is left to the search's schedule.) A colleague wants the same detection in an Elastic environment that uses ECS, and a third team wants to send it to a tool that stores OCSF. The port is not a rewrite of the logic; it is a field and value mapping:

| What the detection needs | CIM 8.9 | ECS 9.6.0 | OCSF 1.10.0 |
|---|---|---|---|
| Which events | the Authentication dataset (events tagged `authentication`) | `event.category` is `authentication` | class Authentication (class UID 3002), `activity_id` 1 (Logon) |
| The outcome is a failure | `action` is `failure` | `event.outcome` is `failure` | `status_id` is 2 (Failure) |
| The account | `user` | `user.name` | the `user` object |
| The source address | `src` | `source.ip` | the `src_endpoint` object |

Three questions remain after the mapping, and they are the real portability work:

- **Does every source fill every row?** If one product's logon failures reach ECS without `source.ip`, its failures are grouped under an empty address, or dropped, and the threshold behaves differently there.
- **Do the values mean the same?** CIM has four outcome values (`success`, `failure`, `pending`, `error`), ECS three (`success`, `failure`, `unknown`), OCSF four codes. A product that reports an account lockout as `error` in one mapping and `failure` in another changes the count.
- **Is the account in the same form?** If CIM's `user` holds `DOMAIN\name` and ECS's `user.name` holds `name`, the two versions of the detection group differently, and a shared allow-list matches in one and not the other.

Only after those three are answered for every source can the detection be called portable. Write the answers down beside the rule; Session 05 makes that record part of the detection's documentation.

## Knowledge check

1. A rule written against ECS field names is copied into a SIEM whose data keeps Windows' original EventData names. It runs every 10 minutes and never fires. Is that evidence that the behaviour is not happening?

Answer: No. Fields such as `process.command_line` do not exist in that data, so the conditions can never match; the rule fails silently. The fields must be mapped, or the rule rewritten against the names the data uses, and then tested with an event that should match.

2. Two sources are both mapped to CIM Authentication. One fills `user` as `GMB\r.saleh`, the other as `r.saleh@gmb.example.com`. What goes wrong in a detection that counts failed logons per user across both, and what is the fix?

Answer: The same person is counted as two users, so each count is lower than the truth and a threshold may never be reached. Normalise the account to one form (for example lower case, domain prefix and suffix removed) in a shared expression before counting, and record it in the field mapping check.

3. In OCSF 1.10.0, which class and which `status_id` value describe a failed logon?

Answer: The Authentication class (class UID 3002), with `activity_id` 1 (Logon) and `status_id` 2 (Failure).

## Key terms

- **Data model** — A named, structured set of datasets and fields defined over events, such as the CIM Authentication model, so that searches can use consistent field names whatever product logged the event.
- **Data normalisation** — Mapping each source's fields and values onto one shared set of names and values, so that a search or rule written once works for every source mapped to that set.
- **Elastic Common Schema (ECS)** — Elastic's open schema of field sets with dotted field names, such as `process.command_line`; version 9.6.0 at the time of writing.
- **Field mapping** — The record of which source field fills which schema field, and how its values are converted.
- **Field mapping check** — A check, for each field a detection needs and each source it reads, that the field is mapped, filled, has the same meaning and uses the same vocabulary.
- **Normalise** — To convert values to one standard form, such as lower case or a path without quotes, before comparing or grouping them.
- **Open Cybersecurity Schema Framework (OCSF)** — An open, vendor-neutral schema that organises events into numbered categories and classes built from objects; version 1.10.0 at the time of writing.
- **Portable rule** — A detection rule that gives the same result on every source and tool it is meant to run on.
- **Processing pipeline** — In Sigma conversion tools, a named set of transformations chosen at conversion time to adapt a rule to a target environment.
- **Schema** — A published set of field names, types and allowed values that sources are mapped to.

## Summary

- The same fact has different names, shapes and values in different sources and schemas; normalisation maps them onto one set so a rule can be written once.
- Splunk CIM 8.9.0 uses data models with flat names, Elastic ECS 9.6.0 uses field sets with dotted names, and OCSF 1.10.0 uses numbered classes built from objects.
- A rule is portable only when every source gives it the same field name, the same meaning and the same values; a missing field fails silently.
- Normalisation loses detail, hides what it cannot map and changes over time.
- **Practical takeaway:** for every detection, keep a field mapping check: mapped, filled, same meaning, same vocabulary, per source.

## References

- *Endpoint data model* and *Authentication data model* (CIM 8.9), Splunk: https://help.splunk.com/en/splunk-enterprise/common-information-model/8.9/data-models/endpoint and https://help.splunk.com/en/splunk-enterprise/common-information-model/8.9/data-models/authentication
- *ECS Field Reference* (ECS 9.6.0), Elastic: https://www.elastic.co/docs/reference/ecs/ecs-field-reference
- *Process Fields*, Elastic Common Schema: https://www.elastic.co/docs/reference/ecs/ecs-process
- *Event Fields*, Elastic Common Schema: https://www.elastic.co/docs/reference/ecs/ecs-event
- *Process Activity* class (1.10.0), OCSF: https://schema.ocsf.io/1.10.0/classes/process_activity
- *Authentication* class (1.10.0), OCSF: https://schema.ocsf.io/1.10.0/classes/authentication
- *Process* object (1.10.0), OCSF: https://schema.ocsf.io/1.10.0/objects/process
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
