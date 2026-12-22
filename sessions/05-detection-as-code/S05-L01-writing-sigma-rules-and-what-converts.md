# S05-L01 — Writing Sigma rules and what converts

## Overview

A detection that lives only inside one SIEM's search screen is hard to review, hard to move and easy to lose. Writing it as a Sigma rule turns it into a text file that anyone can read, compare and convert. This lesson takes you through the Sigma rule format field by field, then through what a converter does with a rule, so that you can tell which parts of your rule will come out of conversion meaning what you wrote and which parts you must test on your own SIEM.

## Learning objectives

- **DE101-S05-O1** Write a rule in Sigma and explain what converts cleanly to a SIEM query and what does not

## 1. Detection as code

Session 04 wrote every detection twice: in SPL, which runs in Splunk, and as a Sigma rule. This session is about the second form and what it makes possible.

**Detection as code** is the course's name for managing detections the way software teams manage source code: each detection is a text file kept under version control, every change is reviewed by someone other than its author, automated checks run before a change is accepted, and changes reach production through a planned release that can be rolled back. The definition is this course's, not a standard's.

Each part of that definition is one lesson in this session:

| Practice | What it gives the detection | Lesson |
|---|---|---|
| A portable rule format | A file that can be read without the SIEM and converted for more than one | S05-L01 (this lesson) |
| Structured documentation beside the rule | An analyst can triage and maintain it without the author | S05-L02 |
| Version control and review | Every change is recorded, explained and checked by a second person | S05-L03 |
| Automated checks | Broken syntax, missing metadata and failed tests are caught before release | S05-L04 |
| Planned release | The change reaches production in stages, with a way back | S05-L05 |

None of these needs a particular product; the lab practises them with a text editor and a spreadsheet.

Recall from Session 01 that **Sigma** is a vendor-neutral, open format for writing detection rules that can be converted into the query language of many SIEMs. At the time of writing (Dec 2026) the current specification is **Sigma v2.1.0**, released on 2 August 2025, and it is in the public domain. The specification is in three main documents in SigmaHQ's specification repository: the rules specification, the correlation rules specification and the filters specification, with appendices for modifiers, tags and the default taxonomy.

## 2. The parts of a Sigma rule

A Sigma rule is a YAML document: a set of `key: value` lines, with indentation showing what belongs to what. Only three parts are mandatory: `title`, `logsource` and `detection`, and `detection` must contain a `condition`. Everything else is optional in the specification. A team that runs its detections as code usually makes several optional fields compulsory for itself, as Lesson S05-L04 shows.

The specification asks for these conventions so that rules stay interoperable: UTF-8, line feeds, "Indentation of 4 spaces", lower-case keys, single quotes around string values, and no quotes around numbers. Rule files are named in lower case with underscores and the `.yml` extension. This course ships rules as `.txt` files only because the learning platform does not accept YAML downloads.

| Field | Mandatory? | What the specification says it holds |
|---|---|---|
| `title` | yes | A brief title of what the rule is "supposed to detect (max. 256 characters)" |
| `id` | no | A globally unique identifier: "randomly generated UUIDs (version 4)" |
| `name` | no | A unique human-readable name that a correlation rule can use instead of the `id` |
| `related` | no | Links to other rules' ids, with a type such as `derived` or `obsolete` |
| `status` | no | One of `stable`, `test`, `experimental`, `deprecated`, `unsupported` |
| `description` | no | What the rule detects, short and accurate |
| `references`, `author`, `date`, `modified` | no | Sources, creator, creation date and last change date, dates written `YYYY-MM-DD` |
| `logsource` | yes | Which log data the rule applies to: `category`, `product`, `service`, optionally `definition` |
| `detection` | yes | Named searches and the `condition` that combines them |
| `fields` | no | Fields worth showing to the analyst |
| `falsepositives` | no | "A list of known false positives that may occur" |
| `level` | no | One of `informational`, `low`, `medium`, `high`, `critical` |
| `tags` | no | Namespaced labels such as `attack.t1110.003` and `attack.credential-access` |

Three of these fields are easy to get subtly wrong.

**`id`.** The specification says to give a rule a new id after a major change, such as "a different rule logic", and to use `related` to point back to the old one. A copied rule that keeps its parent's id breaks every tool that tracks rules by id.

**`status`.** `experimental` is described as a rule that "could lead to false positives results or be noisy"; `stable` as one that "may be used in production systems or dashboards". The status is a statement about the rule's maturity, so it should change when the evidence changes, not stay at whatever the author typed on day one.

**`logsource`.** It does not name an index or a file. It names a kind of data, and conversion tools translate it into something concrete for each environment. `category` groups logs by type (for example `process_creation`), `product` names the system (`windows`) and `service` names a subset (the specification's example is "the "Security" Eventlog on Windows systems", written `service: security`). The `definition` key is free text for a human reader and, in the specification's words, "is not automatically evaluated by the converters". If your rule needs a setting switched on, such as command-line logging, say so there.

## 3. The detection section and the condition

The `detection` section holds one or more **search identifiers**: named blocks such as `selection`, `selection_image` or `filter_agent`, each describing a set of events, and a `condition` that combines them by name.

Inside a search identifier, the specification's rules are short:

- A **map** (several `field: value` lines) means AND: every line must match.
- A **list** of values under one field means OR: any value may match.
- "All values are treated as case-insensitive strings", unless the `cased` modifier is used.
- `*` and `?` are wildcards; a backslash before a wildcard escapes it. A plain backslash not followed by a wildcard can be written once, so a Windows path is written as it appears, for example `'C:\Windows\'`.
- "Regular expressions are case-sensitive by default."
- Field names: "For fields with existing field-mappings, use the mapped field name." Otherwise, "For new or rarely used fields, use them as they appear in the log source and strip all spaces." For Windows event logs that means the names in the event's details view, such as `TargetUserName` or `ServiceFileName`.

**Value modifiers** change how a value is matched. They are written after the field name with a pipe, and can be chained: `Image|endswith`, `CommandLine|re|i`, `CommandLine|windash|contains`. The modifiers appendix lists, among others:

| Modifier | Effect, as the appendix defines it |
|---|---|
| `contains`, `startswith`, `endswith` | The value is matched anywhere, at the start, or at the end of the field |
| `all` | A list of values is joined with AND instead of OR |
| `exists` | The field is present (or absent), whatever its value |
| `cased` | Values are matched case-sensitively |
| `re` with `i`, `m`, `s` | The value is a regular expression; `i` makes it case-insensitive |
| `windash` | Generates every permutation of `-`, `/` and three dash characters, for command-line flags |
| `base64`, `base64offset`, `utf16le` (alias `wide`) | Encode the value before matching |
| `gt`, `gte`, `lt`, `lte` | Numeric comparisons |
| `minute`, `hour`, `day` and others | Extract part of a date value |
| `expand` | Treat the value as a placeholder to be filled at conversion time |

For `re`, the appendix defines a limited PCRE flavour: `.`, `^`, `$`, `*`, `+`, `?`, `{n,m}`, character classes, `|` and `()`. "Other metacharacters are **unsupported** and can not be used." So `\s` for "any whitespace", common in SIEM searches, is not part of Sigma's regular expression flavour; write a space or a character class instead.

The **condition** combines search identifiers with `and`, `or`, `not`, brackets, and the forms `1 of selection*` and `all of selection*`, which apply to every identifier whose name matches the pattern. Its precedence, from least to most binding, is `or`, `and`, `not`, `x of`, brackets, so `selection and not filter_a or filter_b` may not mean what it seems to say on first reading. Use brackets whenever you mix `and` and `or`. The specification discourages `all of them`, because it stops a downstream user from adding a filter that the condition would then also require.

**Empty and missing values.** An empty value is written `''` and a missing value `null`, but the specification warns that their application "depends on the target SIEM system". If your logic depends on a field being empty or missing, that is a part of the rule you must test after conversion.

**Placeholders** are values that get their meaning at conversion time, such as a list of leavers or the names of the jump servers. They are only treated as placeholders when the value carries the `expand` modifier, as Session 04's leaver rule did with `%leaver_accounts%`. The specification is strict: "If the tool isn't able to handle placeholders, it must reject the rule."

## 4. Correlation rules

Session 04 introduced the **correlation rule**: a Sigma rule, defined in its own specification, that counts or relates the events matched by other rules, grouped by chosen fields over a time span. The correlation specification lists four allowed values for a correlation's `type`: `event_count` (how many matching events per group), `value_count` (how many distinct values of a field per group), `temporal` (all of several rules match within the time span, in any order) and `temporal_ordered` (the same, in the order given). It also describes three further types, `value_sum`, `value_avg` and `value_percentile`, which this course does not use.

Every correlation needs `rules` (the ids or names of the rules it builds on), `group-by`, a `timespan` written as a number and a lower-case letter (`30m`, `1h`, `1d`) and, for the counting types, a `condition` such as `gte: 10`. The documents of a multi-document file are separated by a line of three dashes.

Two rules of the correlation specification matter when you write one:

- "Only the outermost correlation rule may define meta information such as status, level, date or anything else." The base rule that selects the events should carry its title, id or name, log source and detection, and leave status, level and tags to the correlation rule.
- For `temporal` correlations, the specification says the time frame "should not be restricted to boundaries if this is not required by the given backend", and its compatibility section expects a converter to warn when "Temporal relationships are only recognized within static time boundaries", because "This could cause false negatives." For the counting types, the specification's text does not say whether the window is fixed or follows each event; how a converter builds it is the converter's choice, as the worked detection below shows. Session 04's lesson on time windows showed why the difference matters.

## 5. What a converter does

A Sigma rule does nothing until a tool reads it. **Conversion** is the step that turns a rule into a query in a target system's language. At the time of writing, SigmaHQ's tools for this are **pySigma**, a Python library (licence LGPL-2.1) that "parses and converts Sigma rules into queries", and **sigma-cli**, its command-line interface, invoked as `sigma`. The legacy converter, `sigmac`, is archived.

Two pieces do the work in pySigma:

- A **backend** is the plug-in that writes the query for one target language, such as Splunk's SPL. Backends are separate packages from pySigma itself.
- A **processing pipeline**, as Session 03 defined it, is in Sigma conversion tools a named set of transformations chosen at conversion time to adapt a rule to a target environment. pySigma's documentation lists what they do: "field name mapping, log source adjustments, value transformations". A pipeline is where Sigma's `EventID` becomes your SIEM's field name, and where `product: windows` and `service: security` become a source, an index or nothing at all.

The order matters. pySigma applies the pipelines to the rule first, then hands the transformed rule to the backend, so the same rule converted with two different pipelines gives two different queries.

### What the specification already tells you about portability

The rules specification divides modifiers into two kinds. **Transformation modifiers**, such as the Base64 modifiers, change the value itself, and "are generally backend-agnostic". **Type modifiers**, such as `re`, tell the backend to treat a value differently, and "must be supported by the backend". Together with the warnings above, that gives a first list of what to check after conversion:

| Part of the rule | What the specification says | What it means for you |
|---|---|---|
| Plain field matches, lists, `contains`, `startswith`, `endswith` | Values are case-insensitive strings | Check that the converted query keeps that meaning in your SIEM |
| Transformation modifiers (Base64 family) | Generally backend-agnostic | Usually expand into more plain values |
| Type modifiers (the specification's example is `re`) | Must be supported by the backend | Expect an error, or a different syntax in the output |
| Modifiers the specification does not classify, such as `cased` | Each backend decides what it supports | Test it; in the course's run below, the backend refused `cased` |
| `null` and `''` | Depend on the target SIEM | Test with an event that lacks the field |
| Placeholders (`expand`) | The tool must reject the rule if it cannot handle them | Needs a pipeline that supplies the values |
| Time modifiers (`hour` and others) | "not designed to handle timezone or format conversions" | Your timestamps must already be in the form the rule expects |
| Correlation rules | Backends may support them partly; must raise an error, should warn | Check how the window was converted |
| Field names and `logsource` | Converters translate them through pipelines | Without the right pipeline, the names are passed through unchanged |

### What one converter did on 22 December 2026

The rows above say where to look. To see what happens in practice, this course ran **sigma-cli 4.2.0 with pySigma 2.5.0 and the Splunk backend 3.3.0** on 22 December 2026, on Session 04's rules. The outputs below are from those versions on that date. **None of the converted queries has been run in Splunk**, so nothing here says how Splunk evaluates them; it says only what text the converter produced.

| Rule or feature | What the converter produced |
|---|---|
| Any rule, with no pipeline given | An error: "Processing pipeline required by backend!" The backend refuses to guess field names |
| The administrative-tools rule (S04-L02), Splunk's Windows pipeline | `(Image IN ("*\\mstsc.exe", ...)) NOT (User IN ("GMB\\it.support*", ...))`: the `process_creation` log source added no condition at all |
| The off-hours rule (S04-L03), `timestamp_utc|hour` | `... (timestamp_utc IN (0, 1, 16, ...))`: the output has no step that takes the hour from the timestamp |
| The leaver rule (S04-L04), `expand` placeholder | An error: "Attempt to convert unhandled placeholder 'leaver_accounts' into query." |
| A rule using `cased` | An error: "Case-sensitive string matching is not supported by backend." |
| `windash` with `contains` | Five `CommandLine="* -enc *"` style terms, one per dash character |
| A rule using `re|i` | A `regex` command with `(?i)` placed in front of the pattern |
| The spraying correlation (worked detection below) | Fixed 30-minute buckets by default, or a following window when asked |

Read the table as evidence, not as rules. Three things did not come out meaning what the rule says: the log source gave no condition, so the converted query would search every event it is pointed at; the time modifier lost its extraction; and the default correlation method used fixed buckets. Two features were refused outright: the placeholder as the specification requires ("must reject the rule"), and `cased` by the backend's own choice. The rest came out as plain search terms that look right, which is still a claim to test until the query has been run.

So "what converts cleanly" depends on the rule, the backend, its version and the pipeline, not on Sigma alone. Convert, read the output line by line against the rule, and run it on events whose answer you already know.

### An optional path: converting a rule yourself

Nothing in this session requires installing anything. If you want to try conversion, sigma-cli's README gives these steps (pySigma needs Python 3.11 or later):

```text
python3 -m pip install sigma-cli
sigma plugin install splunk
sigma list targets
sigma list pipelines
sigma convert -t splunk -p splunk_windows your_rule.yml
```

`sigma plugin install` adds a backend or pipeline package; `sigma list` shows the backends (targets) and pipelines installed; `-t` chooses the backend and `-p` one or more pipelines, by name or as a YAML file. A pipeline of your own can be a short YAML file. The one this course wrote for its files maps Sigma's `EventID` to the course column `windows_event_code`:

```yaml
name: de101_course_fields
priority: 20
transformations:
    - id: eventid_to_course_field
      type: field_name_mapping
      mapping:
          EventID: windows_event_code
```

Install into a virtual environment or with `pipx`, not into your system's Python, and convert your own rules only.

## Worked detection

### Requirement

Notice a single source address failing to log on to many different accounts within a short period: **password spraying**, an attack that tries one or a few common passwords against many accounts, so that each account sees only one or two failures. Session 04 built this detection in SPL and Sigma (Lesson S04-L01). This lesson keeps its logic and asks a new question: what happens when the Sigma version is converted. ATT&CK v20.1 lists it as T1110.003 Password Spraying, under T1110 Brute Force.

### Data source and fields

Windows Security event 4625 (an account failed to log on) from the bank's servers, in the course file `gmb-windows-security`. Fields: `windows_event_code` (Sigma's `EventID`), `TargetUserName`, `IpAddress`, `host`, `timestamp_utc`.

### Logic

As in Session 04, the search keeps failed logons, puts them into 30-minute buckets, counts the distinct accounts each source address failed against in each bucket, and keeps the sources with ten or more.

```spl
index=de101 sourcetype=de101:security windows_event_code=4625
| eval account=lower(TargetUserName)
| bin _time span=30m
| stats dc(account) as accounts count as failures values(host) as targets by _time IpAddress
| where accounts >= 10
| table _time IpAddress accounts failures targets
```

On the course files, worked out from the CSV in Session 04 and not run in Splunk, this selects one source address in one bucket: 25 failures against 25 different account names. No other source failed against more than two accounts in any 30-minute bucket that day.

### Sigma rule

The rule is Session 04's, with one change that follows the correlation specification: the base rule now carries no status, description, level or tags, because only the outermost correlation rule may define meta information.

```yaml
title: Failed logon
id: 8d1f0a52-3c47-4e8b-9f61-2a7b5c9d0e14
name: de101_s04_failed_logon
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    condition: selection
---
title: One source failing against many accounts
id: 3b6e9c21-7a45-4f0d-8e12-5c9a1d7f4b63
status: experimental
description: Ten or more distinct accounts with failed logons from one source address within 30 minutes.
correlation:
    type: value_count
    rules:
        - de101_s04_failed_logon
    group-by:
        - IpAddress
    timespan: 30m
    condition:
        field: TargetUserName
        gte: 10
tags:
    - attack.credential-access
    - attack.t1110.003
level: medium
```

Converted with sigma-cli 4.2.0 and the Splunk backend 3.3.0 on 22 December 2026, using the course pipeline shown in section 5, the default method produced this text (blank lines as printed; not run in Splunk):

```spl
windows_event_code=4625

| bin _time span=30m
| stats dc(TargetUserName) as value_count by _time IpAddress

| search value_count >= 10
```

Asked for the `streamstats` correlation method (`-c streamstats`), the same rule produced a window that follows each event:

```spl
windows_event_code=4625

| sort 0 _time
| streamstats time_window=30m dc(TargetUserName) as value_count by IpAddress

| search value_count >= 10
```

Read against the rule, three differences stand out. The default output uses fixed buckets: the backend's README says of this method that "The timespan is a fixed bucket, so events that belong together but fall into two adjacent buckets ... are not correlated", and describes its `streamstats` method as "the sliding window of the Sigma correlation specification". Neither output has an index or source type, because the course pipeline maps only the field name; with the backend's own Windows pipeline, the first line became `source="WinEventLog:Security" EventCode=4625`, another environment's naming. And neither lowers `TargetUserName` before counting, as the hand-written SPL does; whether that matters depends on how your SIEM counts values that differ only in case, which this course has not tested. Each difference is something to write down and test.

### Why each constant

- **10 distinct accounts.** At the bank one workstation serves one person, and remote desktop users connect from one VPN address each, so a source failing against more than two or three accounts is already unusual. On the course day no other source exceeded two. Ten leaves a wide margin; it is reviewed if the bank adds more shared kiosks or a gateway that hides many users behind one address.
- **30 minutes.** Long enough to catch a round of attempts at a pace of seconds or minutes each. A balance between cost and recall, not a measured spray speed.
- **Fixed buckets or a following window.** The hand-written SPL chose fixed buckets for cost. The Sigma rule does not say which, and the converter chose fixed buckets unless told otherwise. The choice now belongs in the documentation, so that whoever converts the rule makes it on purpose.

### Blind spots

- **Slow sprays** that try a few accounts each hour never reach ten in one window.
- **Bucket edges**, when the default conversion is used: a round of 16 accounts split 8 and 8 across two buckets is missed.
- **Many sources**: a spray spread across many addresses puts few accounts behind each.
- **Other logon paths**: VPN, web mail and cloud sign-ins are not in this source.
- **Missing or shared addresses**: failures recorded with `-` as the address are grouped together.
- **Conversion**: the converted query has not been run in Splunk; until it has, its result on real data is unknown.

### False positives

- A shared device or gateway where many people sign in, such as a training room PC.
- A misconfigured application or script that tries a list of service accounts.
- The bank's own vulnerability scanner or a penetration test, which would be benign true positives if authorised.

## Knowledge check

1. A colleague writes a rule with `condition: selection and not filter_vendor or filter_test`, meaning "the selection, except the vendor's events or the test events". What does Sigma's precedence make it mean, and how should it be written?

Answer: `and` binds more tightly than `or`, so it means "(the selection and not the vendor's events) or any test event", which alerts on every test event. Write `selection and not (filter_vendor or filter_test)`, or name both filters `filter_*` and write `selection and not 1 of filter_*`.

2. Why can a Sigma rule convert without any error and still not mean what its author wrote?

Answer: Conversion only produces text. A pipeline may not map a field or the log source, so names pass through unchanged or the log source adds no condition; a modifier may come out in a different form, as the `hour` modifier did; and a correlation may be converted with fixed buckets. Only reading the output against the rule and running it on known events shows whether the meaning survived.

3. Which three parts of a Sigma rule are mandatory, and which part of the detection section must always be present?

Answer: `title`, `logsource` and `detection`; the detection section must contain a `condition`.

## Key terms

- **Backend** — In Sigma conversion tools, the plug-in that turns a processed rule into a query in one target language, such as SPL.
- **Conversion** — Turning a Sigma rule into a query in a target system's language, with a backend and one or more processing pipelines.
- **Correlation rule** — A Sigma rule, defined in its own specification, that counts or relates the events matched by other rules, grouped by chosen fields over a time span.
- **Detection as code** — Managing detections as text files under version control, with review by someone other than the author, automated checks and a planned release with rollback.
- **Placeholder** — A value in a Sigma rule, marked with the `expand` modifier, that is replaced at conversion time, for example by a list of accounts.
- **Processing pipeline** — In Sigma conversion tools, a named set of transformations chosen at conversion time to adapt a rule to a target environment.
- **Search identifier** — A named block in a Sigma rule's detection section, such as `selection` or `filter_agent`, that the condition refers to.
- **Sigma** — A vendor-neutral, open format for writing detection rules that can be converted into the query language of many SIEMs.
- **Value modifier** — A keyword after a field name in a Sigma rule, such as `endswith` or `re`, that changes how the value is matched.

## Summary

- Detection as code means rule files under version control, reviewed, checked automatically and released with a way back. Sigma v2.1.0 is the format this course uses for the rule file.
- Only `title`, `logsource` and `detection` with a `condition` are mandatory; `id`, `status`, `level`, `tags` and `falsepositives` are optional in Sigma but carry most of what reviewers and triage analysts need.
- Values match case-insensitively by default; regular expressions are case-sensitive unless `|i` is added, and use a limited PCRE flavour.
- Conversion depends on the backend and the pipeline. In this course's run, the log source added no condition, the `hour` modifier lost its extraction, placeholders and `cased` were refused, and correlations defaulted to fixed buckets.
- **Practical takeaway:** after converting any rule, read the output line by line against the rule, write down every difference in the rule's documentation, and test the query on events whose answer you know.

## References

- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *Sigma modifiers appendix*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md
- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- *sigma-cli* README, SigmaHQ: https://github.com/SigmaHQ/sigma-cli
- *pySigma* documentation, Writing Processing Pipelines, SigmaHQ: https://sigmahq-pysigma.readthedocs.io/en/latest/guides/processing_pipelines.html
- *pySigma Splunk backend* README, SigmaHQ: https://github.com/SigmaHQ/pySigma-backend-splunk
