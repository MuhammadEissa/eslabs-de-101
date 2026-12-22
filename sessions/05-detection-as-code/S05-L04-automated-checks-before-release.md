# S05-L04 — Automated checks before release

## Overview

A reviewer's attention is an expensive check and an easy one to waste. If a rule does not even parse, has no id, or stops firing on the one event it was built for, a machine can say so in seconds, before anyone reads it. This lesson describes the three kinds of automated check that teams run on every change, what each one catches and what none of them can catch, and shows the output of real checks run on this course's rules.

## Learning objectives

- **DE101-S05-O4** Describe what automated checks catch before release: syntax, required metadata, unit tests against sample events

## 1. What automated checks are for

An **automated check** is a test that a program runs on a detection change without a person, giving a pass or a fail. In a detection-as-code workflow the checks run every time a change is proposed, and a failing check stops the change until it is fixed. They are part of Session 01's test and release stages: they do not replace testing the detection against real behaviour, and they do not replace review.

Teams group their checks in many ways. This course uses three layers, each catching a different kind of mistake:

| Layer | Question it answers | Typical mistakes it catches | What it cannot tell you |
|---|---|---|---|
| Syntax | Can a tool read the file as a valid rule? | Broken indentation, an unclosed quote, an unknown modifier, a missing condition, an invalid value for a fixed field | Whether the rule means anything sensible |
| Required metadata | Does the file carry everything the team requires, in the right form? | No id, a reused id, no date, no technique tag, no level, no false positives, a missing ADS document or section | Whether the metadata is true |
| Unit tests against sample events | Does the rule fire on the events it must catch and stay silent on the events it must not? | Logic that misses the behaviour, an exclusion that is too wide, a case or quoting error, a wrong threshold | Whether the sample events look like production data, and whether the data reaches the SIEM at all |

The right-hand column is the reason review still matters. A rule can pass every check in this table and still select the wrong thing, because the checks only test what someone thought to write down.

## 2. Syntax checks

The first check is that the file is valid YAML and a valid Sigma rule. Sigma's specification makes `title`, `logsource` and `detection` mandatory and fixes the allowed values of some fields: five values for `status`, five for `level`, the modifiers in the appendix. A tool can check all of that.

sigma-cli has a `check` command that does it. Its own help text, in version 4.2.0, still describes it as "not yet implemented", but on 22 December 2026 it ran and reported. Here is what it said about small, deliberate mistakes made in copies of the administrative-tools rule from Lesson S05-L02 (sigma-cli 4.2.0, pySigma 2.5.0; the course's own run):

| Mistake made in a copy of the rule | What `sigma check` reported |
|---|---|
| `level: severe` | "'severe' is not a valid Sigma rule level" |
| The `condition` line deleted | "Sigma rule must contain at least one condition" |
| `Image|endwith` instead of `Image|endswith` | "Unknown modifier 'endwith'" |
| The condition line indented two spaces too far | A YAML syntax error |
| `falsepositive:` instead of `falsepositives:` | "No validation issues found" |

The last row matters. Sigma allows "arbitrary custom fields", so a misspelt optional key is simply a new custom field, and a syntax check passes it. The rule now has no false-positive list, and only a metadata check that requires `falsepositives` would notice.

This course's own content checks do something similar for the Sigma rules it ships as text files: they read each rule as YAML and confirm that `title`, `logsource` and `detection` are present, and that `detection` has a `condition`. That is a syntax check, and only that.

## 3. Required metadata

Sigma makes most fields optional because the format serves many teams. A team that runs detections as code decides which optional fields it requires, and writes that decision down as a **metadata policy**: the list of fields every rule in its repository must carry, and the form each must take.

Gulf Meridian Bank's policy, which is this course's example rather than any standard, requires:

| Field or file | Required form |
|---|---|
| `id` | A version 4 UUID, not used by any other rule in the repository |
| `title`, `description` | Present, not empty, the title under 256 characters |
| `status` | One of the specification's five values; `stable` only after a completed trial (Lesson S05-L05) |
| `author`, `date` | Present; `date` written `YYYY-MM-DD` |
| `tags` | At least one ATT&CK technique tag, written `attack.t` followed by the number, and its tactic |
| `level` | One of the five values |
| `falsepositives` | At least one entry; "None" is not accepted |
| ADS document | A file in `docs/` with the rule's base name, with all nine section headings, none empty |
| Tests | At least one positive and one negative test file in `tests/` |

A script can check every row for presence and form. It cannot check that the tag names the right technique or that the false positives are real; those are review questions.

pySigma includes validators for some of these. Its documentation names examples such as `IdentifierExistenceValidator`, `IdentifierUniquenessValidator` and `TitleLengthValidator`, and gives issues one of three severities, LOW, MEDIUM and HIGH. Run through `sigma check` on 22 December 2026, they reported, for example:

- two rules in one folder with the same `id`: "IdentifierCollisionIssue", "Rule identifier used by multiple rules", severity HIGH;
- a rule file named `ruleA.yml`: "FilenameLengthIssue", "Rule filename is too short or long", because the specification asks for file names between 10 and 70 characters.

Two cautions. A check that reports a HIGH issue does not necessarily stop anything. Programs report how they finished with an **exit code**, a number that the program or script that ran them can test: Git's hook documentation, for example, treats a "non-zero status" as failure. In that run, `sigma check` ended with exit code 0 for the file-name issue and 1 only when a rule could not be read. Whether an issue blocks a change is a setting the team chooses, and should be written into the team's process. And some metadata cannot be checked by a Sigma tool at all, such as whether the ADS document exists and has nine sections; a small script of the team's own can.

## 4. Unit tests against sample events

A **unit test**, for a detection, is a small set of sample events with a stated expected result for each, run against the rule automatically. Palantir's ADS framework already compares its Validation section to "a unit test"; in a repository, the test becomes a file that a machine can run on every change.

A useful test set has three kinds of event:

- **Positive tests**: events the rule must fire on. At least one for each way the behaviour can appear, such as each program name or each spelling the rule claims to cover.
- **Negative tests**: events the rule must not fire on, such as the approved tool doing the same thing.
- **Near-miss tests**: events one condition away from firing, such as nine failures when the threshold is ten, or the right program from the wrong folder. They prove that each condition is doing its job, and they are the tests that catch a constant changed by accident.

Each test event uses the field names of the data the rule reads, holds only the fields the rule needs, and carries its own label so that a failure points to it. Test events are written or anonymised for the purpose; they never contain a real person's data.

**What a run looks like.** sigma-cli's `match` command "can match log events directly against Sigma rules with the matching engine of pySigma, without conversion into a query language". Its README adds that it "is not intended for high-volume production workloads". On 22 December 2026 the course ran it on five hand-written events against the administrative-tools rule:

| Label | Event (summary) | Expected |
|---|---|---|
| T1 | `GMB\teller.dxb03` starts `C:\Windows\System32\mstsc.exe` | fires |
| T2 | `GMB\fin.analyst02` starts `MMC.EXE` (upper case) | fires |
| T3 | `GMB\it.support02` starts `mmc.exe` | does not fire |
| T4 | `GMB\ADM-IT03` starts `ServerManager.exe` (upper-case account) | does not fire |
| T5 | `GMB\teller.dxb03` starts `notepad.exe` | does not fire |

The command named the log source of the test events, because a JSON file does not carry one:

```text
sigma match --product windows --category process_creation -e admintools-tests.jsonl admin_tool_outside_it.yml
```

It printed the two matching events, T1 and T2, and ended "5 events processed, 2 matches of 1 rule." It also warned that the events had no timestamp field and that it used the current time instead. That is harmless for a single-event rule and important for a correlation rule, whose windows depend on event times. T2 and T4 together show the rule's case-insensitive matching working in both directions in pySigma's matcher; they do not show what a converted query does in a SIEM, which is a separate test.

To turn this into a check that passes or fails, the team compares the matched labels with the expected ones. sigma-cli also has an option, `--fail-on-match`, that will "exit with code 1 if any rule matched", which suits a file of negative tests: in the course's run it returned exit code 1 on the file above, because two events matched.

**What the matcher cannot test.** In the same run, the matcher refused one of Session 04's rules: "Timestamp part modifier of field 'timestamp_utc' is not supported". The worked detection below is that rule, and shows what to do when a tool cannot run a test.

## 5. Where the checks run, and what they still miss

Checks can run in two places, and teams usually use both.

**On the author's machine, before a commit.** Git runs **hooks**, scripts at fixed points in its work. Its documentation says the pre-commit hook runs before a commit is made, that "Exiting with a non-zero status from this script causes the git commit command to abort", and that it "can be bypassed with the --no-verify option". The Pro Git book adds that "client-side hooks are not copied when you clone a repository". So a local hook is a convenience for the author, not a control the team can rely on.

**On the shared repository, before a merge.** A server-side hook such as pre-receive runs when changes are pushed, and "Its exit status determines the success or failure of the update." A hosting platform, if the team uses one, may offer its own way to run checks on every pull request and to block a merge until they pass; check its documentation, since this course does not describe any product's settings. Wherever they run, the team's rule is the same: the checks run on every change, a failed check blocks the merge, and nobody overrides a failure without recording why.

**A conversion check.** A fourth check suits teams that convert their rules: convert every rule affected by a change with the team's own pipeline, and compare the output with the query last reviewed. At the bank, "affected" means a change to the rule itself, to the pipeline, or to the version of the conversion tool or backend, so an upgrade is followed by converting every rule. A difference is not an error, but it means a reviewer must read the new query. Lesson S05-L01 showed why: the same rule converted differently depending on the pipeline and the correlation method.

**What still gets through.** A rule can parse, carry every required field and pass its tests while:

- naming a field that does not exist in the production data, if the test events were written with the same wrong name;
- naming a log source that does not fit the data the rule is meant to read;
- selecting something narrower or wider than its Goal, if nobody wrote a test for the difference;
- documenting no real blind spot or false positive, as long as the sections are not empty.

Every item on that list is a question for the reviewer's checklist, and most need the reviewer to look at the data itself. The checks free the reviewer's time for exactly those questions.

## Worked detection

### Requirement

Notice an interactive logon or an unlock on a bank workstation outside the extended working hours the SOC sets, 06:00 to 20:00 Gulf Standard Time (UTC+4). Session 04 built this detection (Lesson S04-L03) and showed a draft that compared office hours with UTC hours by mistake. This lesson writes the unit tests that would have caught that draft, and shows what happens when the test tool cannot run them. ATT&CK v20.1 lists the use of stolen legitimate credentials under T1078 Valid Accounts, sub-technique T1078.002 Domain Accounts.

### Data source and fields

Windows Security event 4624 in the course file `gmb-windows-security`, from hosts whose names start `GMB-WKS-`. Fields: `windows_event_code` (Sigma's `EventID`), `LogonType` (2 interactive, 7 unlock), `TargetUserName`, `host`, `timestamp_utc` (UTC text, `YYYY-MM-DD HH:MM:SS`).

### Logic

As in Session 04, the search keeps interactive logons and unlocks on workstations, takes the hour from the UTC text, and keeps hours before 02 or from 16, which is outside 06:00 to 20:00 Gulf time.

```spl
index=de101 sourcetype=de101:security windows_event_code=4624 (LogonType=2 OR LogonType=7) host="GMB-WKS-*"
| eval utc_hour=tonumber(substr(timestamp_utc, 12, 2))
| where utc_hour < 2 OR utc_hour >= 16
| eval account=lower(TargetUserName)
| stats count as logons min(timestamp_utc) as first_utc max(timestamp_utc) as last_utc by account host
```

On the course files, worked out in Session 04 and not run in Splunk, this selects nothing; the draft that used `utc_hour < 6 OR utc_hour >= 20` selected 69 logons by 30 people.

**The unit tests.** Eight test events, each with its UTC time, its Gulf time and the expected result. All use `windows_event_code` 4624 and the account `teller.dxb04`; the host is `GMB-WKS-DXB-004` unless stated.

| Label | UTC time | Gulf time | Other fields | Expected | What it proves |
|---|---|---|---|---|---|
| P1 | 17:30:00 | 21:30 | logon type 2 | fires | an evening logon is caught |
| P2 | 00:15:00 | 04:15 | logon type 7 | fires | an unlock at night is caught |
| P3 | 16:00:00 | 20:00 | logon type 2 | fires | 20:00 is outside the hours |
| P4 | 01:59:59 | 05:59 | logon type 2 | fires | the last second before 06:00 is caught |
| N1 | 02:00:00 | 06:00 | logon type 2 | does not fire | 06:00 is inside the hours |
| N2 | 03:30:00 | 07:30 | logon type 2 | does not fire | an early starter is not flagged |
| N3 | 17:30:00 | 21:30 | logon type 3 | does not fire | network logons are out of scope |
| N4 | 17:30:00 | 21:30 | logon type 2, host `GMB-FS01` | does not fire | servers are out of scope |

Run against the draft (fire when the UTC hour is before 6 or from 20), four tests fail. N1 and N2 fail because 02:00 and 03:30 UTC are before 6, so the draft fires at 06:00 and on an ordinary early starter at 07:30 Gulf time. P1 and P3 fail because 17:30 and 16:00 UTC are before 20, so the draft misses logons at 21:30 and 20:00 Gulf time. P2, P4, N3 and N4 pass on both versions. Four failing tests would have stopped the draft before review, without anyone needing to spot the time zone error by reading.

### Sigma rule

The rule from Session 04, unchanged.

```yaml
title: Workstation logon outside extended working hours
id: 1c7a5e93-2d48-4b6f-a0e1-9f3b8c6d2e47
status: experimental
description: DE 101 S04 worked detection. Interactive logon or unlock on a workstation outside 06:00-20:00 Gulf Standard Time. Hours are UTC (UTC+4 offset applied by hand).
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        LogonType:
            - 2
            - 7
        host|startswith: 'GMB-WKS-'
    selection_time:
        timestamp_utc|hour:
            - 0
            - 1
            - 16
            - 17
            - 18
            - 19
            - 20
            - 21
            - 22
            - 23
    condition: selection and selection_time
tags:
    - attack.initial-access
    - attack.t1078.002
level: medium
```

**What the tools did with it** on 22 December 2026 (sigma-cli 4.2.0, pySigma 2.5.0, Splunk backend 3.3.0). The matcher refused to run the tests: "Timestamp part modifier of field 'timestamp_utc' is not supported". The converter produced a query, but one whose time condition reads `(timestamp_utc IN (0, 1, 16, 17, 18, 19, 20, 21, 22, 23))`, with no step that takes the hour from the timestamp (Lesson S05-L01). Neither result says the rule is wrong. Both say the same thing: this rule's most important condition cannot be tested with these tools, and a check that cannot run must not be reported as a pass.

What the team does about it is part of its process. The tests above stay in the repository. Until a tool can run them, they are run by hand against the course files with the spreadsheet method from Session 04, and the result and date are written in the ADS Validation section. The rule's description and documentation say that its time condition needs checking after conversion, and the bank's conversion check flags any change in the converted query.

### Why each constant

- **06:00 to 20:00 Gulf time**: two hours either side of office hours, from Session 04. Tests P3, P4 and N1 pin the edges, so that a change to them is visible.
- **The UTC+4 offset**: written into the rule because the data is UTC. Tests P1, P3, N1 and N2 fail if anyone writes the local hours by mistake.
- **Logon types 2 and 7, `GMB-WKS-` prefix**: test N3 and N4 fail if either condition is dropped.

### Blind spots

- Remote use of a workstation that produces no interactive logon or unlock.
- Cached logons away from the network (logon type 11), not selected.
- An intruder who works during the day.
- Workstations outside the naming standard, and days when offices keep other hours.
- The tests themselves: they prove the logic on sample events, not that production events carry the same field names and time format.

### False positives

- Staff working late at month end or during an incident.
- Branch staff arriving early for a cash delivery.
- An IT engineer working overnight on workstations with a personal account.

## Case

Al Noor Health keeps its detections in its own repository, which Huda Rahman, its detection engineer, set up after the 3 December incident review. Every change runs three automated checks before it can be merged: a Sigma syntax check, a metadata check against the team's policy, and unit tests against sample events.

One rule in the repository is ANH-DET-052, "Logon to clinical servers from outside the clinical network". It selects Windows logon events (4624) on the 14 clinical application servers where `IpAddress` does not start with `10.40.`, the clinical network's prefix. Its test file has two events: a positive test, a logon from `10.50.3.20` (an address written for the test, outside the clinical network), and a negative test, a logon from `10.40.12.7`.

A SOC analyst opens a pull request titled "Reduce noise on 052". It adds one filter, so that logons whose `IpAddress` starts with `10.12.` are excluded, with the message "IT admin workstations, expected". The administration workstations are in `10.12.0.0/16`, including the compromised workstation at `10.12.8.31` that the attacker used on 3 December. All three checks pass, and the pull request reaches Huda for review.

1. Explain why each of the three automated checks passed. Write one sample event that, added to the tests, would have made the unit tests fail on this change, and say whether it is a positive or a negative test.
2. Which questions on a review checklist should catch this change, and what decision should Huda record, with which reasons?
3. If the team decided that some logons from the administration network are genuinely expected, what would a narrower change look like, and what must the ADS document's Blind Spots and Assumptions section then say?

## Knowledge check

1. A rule passes `sigma check` with no issues, but its file has `falsepositive:` (no final "s") with two entries. Why did the check pass, and which kind of check would catch it?

Answer: Sigma allows arbitrary custom fields, so a misspelt optional key is read as a new custom field and is not a syntax error. A metadata check that requires `falsepositives` to be present and not empty would fail the rule.

2. A team's test file for a brute-force rule (threshold 10 failures) has one positive test with 25 failures and one negative test with 1 failure. A colleague changes the threshold to 30 by mistake. Does the test catch it, and what test should be added?

Answer: It catches this change, because the 25-failure positive test stops firing; but a change to 20 would pass unnoticed. Add near-miss tests at the edge, such as exactly 10 failures (fires) and 9 failures (does not fire), so that any change to the threshold fails a test.

3. Why is a pre-commit hook on the author's machine not enough as the team's control?

Answer: Git's documentation says the pre-commit hook can be bypassed with `--no-verify`, and the Pro Git book says client-side hooks are not copied when a repository is cloned, so a colleague may never have it. The checks that the team relies on must run on the shared repository before a merge.

## Key terms

- **Automated check** — A test that a program runs on a detection change without a person, giving a pass or a fail, before the change can be merged.
- **Exit code** — The number a program reports when it finishes, which the program that ran it can test; Git's hooks treat a non-zero exit status as failure.
- **Hook** — In Git, a script that Git runs at a fixed point, such as before a commit or when changes are pushed, whose exit status can stop the action.
- **Metadata policy** — A team's written list of the fields every rule in its repository must carry, and the form each must take.
- **Near-miss test** — A sample event one condition away from firing a detection, used to prove that each condition and constant is doing its job.
- **Negative test** — A test action close to the targeted behaviour that the detection should not fire on, such as an approved tool doing the same thing.
- **Syntax check** — An automated check that a rule file can be read as valid YAML and as a valid rule in its format.
- **Unit test** — For a detection, a set of sample events with a stated expected result for each, run against the rule automatically.

## Summary

- Syntax checks catch files a tool cannot read; metadata checks catch missing or malformed fields the team requires; unit tests catch logic that does not fire, or fires, as stated.
- A misspelt optional key, a wrong log source, a field that does not exist in the data and an empty-sounding false-positive line can all pass syntax checks. Only metadata checks, good tests and review catch them.
- Good unit tests have positive, negative and near-miss events; near-miss tests at each constant's edge make an accidental change fail.
- A test the tool cannot run is not a pass: run it another way and record the result.
- **Practical takeaway:** for every constant in a rule, write one test event just inside and one just outside it.

## References

- *sigma-cli* README (Matching Events), SigmaHQ: https://github.com/SigmaHQ/sigma-cli
- *pySigma* documentation, Validating Sigma Rules, SigmaHQ: https://sigmahq-pysigma.readthedocs.io/en/latest/guides/rule_validation.html
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *githooks*, Git documentation, git-scm.com: https://git-scm.com/docs/githooks
- *Git Hooks*, Pro Git, 2nd edition, git-scm.com: https://git-scm.com/book/en/v2/Customizing-Git-Git-Hooks
- *Alerting and Detection Strategies Framework*, Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework
