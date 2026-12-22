# S04-L05 — Readable logic and stated assumptions

## Overview

A detection is read far more often than it is written: by the analyst triaging its alerts, by the reviewer approving it, by the engineer who inherits it next year, and by whoever has to explain to an auditor why it did or did not fire. If they cannot follow the logic, or cannot see why a threshold is 10 and not 20, they cannot trust it, tune it or fix it. This lesson shows how to lay out SPL so that it reads like a sentence, and how to give every constant a stated assumption that someone else can check and challenge.

## Learning objectives

- **DE101-S04-O5** Write logic another analyst can read, with a stated assumption for every constant
- **DE101-S04-O3** Avoid the common logic errors: wrong time window, unbounded wildcards, case and encoding evasion, counting the wrong thing

## 1. Who reads a detection, and what they need

Session 01 named **explainable** as one of the five properties of a good detection: its logic, purpose and limits can be understood by someone other than its author, through readable logic, stated assumptions and documentation. This lesson is about the first two of those.

Four readers matter, and each needs something slightly different:

| Reader | What they are trying to do | What they need from the logic |
|---|---|---|
| Triage analyst | Decide quickly whether an alert is real | To see in seconds what was matched and why it fired |
| Reviewer | Approve the detection for production | To check each condition against the requirement, and each constant against evidence |
| Next engineer | Tune or fix it, often months later | To change one constant without breaking another, and to know which constants were guesses |
| Auditor or incident reviewer | Understand why it did or did not fire on a given day | To reconstruct its decision from the logic and its recorded assumptions |

None of them has the author beside them. **Readable logic** is detection logic written so that a competent analyst who did not write it can state, in plain words, what it selects, what it counts and when it fires, without running it. It is not about being short. A three-line search that nobody can explain is less readable than a nine-line one that reads top to bottom.

## 2. Laying out SPL so it reads like a sentence

These conventions are the ones this course uses in every query. None is a Splunk rule; together they make a search read as a sequence of steps.

**One command per line, each line starting with the pipe.** Every line then answers one question: what is kept, what is calculated, what is counted, what is decided, what is shown.

**Filter first, with field and value pairs.** The first line names the index, the source type and the event codes, so the reader knows at once which data the detection reads, and the search reads less of it.

**Normalise once, near the top.** One `eval` that lowers the account and host names, strips quotes from paths and gives missing fields a value. Every later line can then compare values without repeating the cleaning, and the reader can see in one place what was cleaned.

**Name fields for what they mean.** `failures_10m`, `distinct_accounts` and `first_seen` tell the reader what a number is. `c`, `x` and `count2` do not. Use `as` in every `stats` that produces a number you will test.

**Make the decision one visible line.** The threshold or condition that turns rows into alerts sits on its own line, as a `where` with named fields, such as `| where distinct_accounts >= 10`. A reader looking for "when does it fire?" finds it at once.

**End with what the analyst needs.** A final `table` or `stats` lists the fields for triage in a sensible order: when, who, where, what, and why it fired.

**Prefer explicit forms to clever ones.** A list of approved values in a lookup is easier to read and to change than a long `OR` chain. Separate `where` lines for separate conditions are easier to review than one line with nested brackets. A regular expression may be the right tool, but write beside it, in the documentation, what it is meant to match and what it must not match.

Splunk's Search Manual (the 10.9 edition) also describes comments inside a search, enclosed in backtick characters. This course keeps explanations beside the query, in the detection's documentation, rather than inside it: the explanation then survives copy and conversion to Sigma, and the query stays easy to paste.

## 3. Constants and stated assumptions

Lesson S04-L01 defined a **constant** as a fixed value written into detection logic, such as a threshold, a window length or a list of approved values. A **stated assumption** is the written reason for a constant: what the value assumes about the environment or the attacker, the evidence for it, what goes wrong if it is false, and when it will be checked again.

Every constant is a bet, as Session 01 put it. The stated assumption makes the bet visible, so that someone can see it is a bet and check whether it still holds. The course records each one as a short **assumption record** with five parts:

| Part | Question it answers | Example (the L01 spraying detection's threshold) |
|---|---|---|
| Value | What is the constant? | 10 distinct accounts per source in 30 minutes |
| Assumption | What does it assume? | One source at the bank normally fails against no more than two or three accounts |
| Evidence | What shows the assumption is true? | On the measured day, no source other than the spray exceeded two |
| If false | What breaks, and how would we notice? | A new shared kiosk or gateway would raise false positives; the alert volume would show it |
| Review | When is it checked again? | Quarterly, and whenever a shared device or gateway is added |

Constants come in five kinds, and each kind has its own typical evidence:

- **Thresholds**: counts and rates. Evidence is a measured baseline of normal activity, ideally over several weeks, not one day.
- **Windows**: how quickly the behaviour must happen. Evidence is how fast the attack usually runs, from testing or threat reports, and how fast the benign activity runs.
- **Lists**: approved paths, approved parents, admin tools, exempt accounts. Evidence is an authoritative source: the software inventory, the change process, the IT account register. Lists live better in lookups with an owner than inline in the query.
- **Patterns**: name conventions, prefixes and regular expressions. Evidence is the standard that defines them, and tests showing each pattern matches what it should and nothing else.
- **Severity and scope rules**: which assets or accounts raise or lower the severity, and which hosts are in scope. Evidence is an agreement with the SOC lead or the asset owners.

Two things a stated assumption is not. It is not a justification after the fact: "10 because that is what we picked" is a value, not an assumption. And it is not a promise that the value is right: "assumed, not yet measured; review after 30 days of alerts" is an honest assumption, and much better than silence.

## 4. Before and after: rewriting an unreadable detection

Gulf Meridian Bank's SOC inherited this detection, named "Locked screen attacks", with no documentation:

```spl
index=de101 4625 7 | eval u=lower(TargetUserName) | stats count by host u | where count>3
```

Read it as a reviewer would. `4625 7` are bare search terms tied to no field, so the reader cannot tell whether "7" is meant to be the logon type or something else in the event, and the search does not say it reads only Windows event 4625 with logon type 7. Written as field and value pairs, the intent would be unambiguous. `u` and `count` say nothing. "3" has no reason. There is no time window apart from whatever range the schedule uses, and that is not written down. It also counts events per host and user, which is probably right, but nobody can tell.

After asking the SOC lead what it was meant to find, the requirement turned out to be: notice someone repeatedly failing to unlock a workstation that is locked with another person's session, which suggests someone trying to guess the password of the person who walked away. The rewritten logic:

```spl
index=de101 sourcetype=de101:security windows_event_code=4625 LogonType=7 host="GMB-WKS-*"
| eval account=lower(TargetUserName)
| bin _time span=15m
| stats count as failed_unlocks min(timestamp_utc) as first_utc max(timestamp_utc) as last_utc by _time host account
| where failed_unlocks >= 5
| table first_utc last_utc host account failed_unlocks
```

In plain words: keep failed unlocks (logon type 7) on workstations; count them per workstation and account in 15-minute buckets; alert when one account fails five or more times on one workstation in a bucket; show when, where, who and how many.

And its assumption records, in short form:

| Constant | Assumption | Evidence | Review |
|---|---|---|---|
| Logon type 7 on `GMB-WKS-*` | Unlock failures on workstations are the behaviour; servers are covered elsewhere | Microsoft's logon type list; the bank's host naming standard | When the naming standard changes |
| 5 failed unlocks | A person mistyping their own password rarely fails five times running | Assumed, not yet measured (section 5 shows how to measure it) | 30 days after release, then quarterly |
| 15-minute buckets | Someone guessing at an unattended desk does so within a short visit | Assumed; fixed buckets can split a burst at the edge, accepted for cost | With the threshold |

The rewritten detection does not have to be perfect. It has to be explainable: a reviewer can now disagree with "5" or with "15 minutes" for a stated reason, which was impossible before. It also keeps the honest note that two constants are assumptions awaiting evidence.

## 5. Turning an assumption into evidence

"Assumed, not yet measured" is honest, but it should not stay that way for long. Most thresholds and windows can be measured with the same data the detection reads, by running the detection's own grouping without its decision line and looking at what normal activity produces.

For the failed-unlock detection, the measurement keeps everything up to the `stats` and then asks how often each count occurs:

```spl
index=de101 sourcetype=de101:security windows_event_code=4625 LogonType=7 host="GMB-WKS-*" earliest=-30d
| eval account=lower(TargetUserName)
| bin _time span=15m
| stats count as failed_unlocks by _time host account
| stats count as buckets by failed_unlocks
```

The first `stats` produces one row per workstation, account and 15-minute bucket; the second counts how many buckets had one failure, how many had two, and so on. That small table is the evidence. If, over 30 days, no bucket of ordinary activity went above three, a threshold of five has a margin of two above the worst normal case, and the assumption record can say so with a date. If a few buckets reached six or seven, the record must explain them (a known user, a faulty keyboard, a shared PC) before the threshold is set, or the detection will start life noisy.

Applied to the one day in the course files (worked out from the CSV, not run in Splunk), there were 20 failed unlocks on workstations, falling into 9 workstation, account and bucket groups, and no group had more than three. That is consistent with a threshold of five, but it is one day, so the record says "one day measured; confirm over 30 days".

Three cautions make the measurement trustworthy:

- **Measure over enough time.** A week includes a Monday morning; a month includes a month end. A single day can miss the busiest pattern.
- **Remove known attacks from the baseline.** If the measured period contains an incident, its events inflate "normal" and push the threshold up to where it would miss that incident next time.
- **Keep the measurement search.** Save it with the detection, so the next reviewer can rerun it when the assumption is due for review, and compare.

The same approach works for windows (measure how long benign bursts last) and for lists (count which values occur, and who owns each). It is also the first half of what Session 08 calls tuning with evidence.

## 6. Readability and the logic errors

Readable logic is also how logic errors are caught. Each error in Lesson S04-L03 is easier to see in a well-laid-out search:

- **A wrong time window** shows up when the window is a named constant with an assumption record, because the reviewer can ask "is 15 minutes how fast this happens?"
- **An unbounded wildcard** stands out on a filter line of its own, and its assumption record has to say what it is meant to match.
- **Case and encoding evasion** is checked in the single normalising `eval`: if a compared field is not lowered there, the reviewer asks why.
- **Counting the wrong thing** is visible when the count has a meaningful name. `failed_unlocks` per `host` and `account` invites the question "is that the unit we want?" where `count` does not.

A review checklist for readability, which pairs with the pre-release checklist in Lesson S04-L03:

1. Can you state, in one or two plain sentences, what the logic selects, counts and decides, without running it?
2. Does the first line name the index, source type and event codes?
3. Is all normalisation in one place, and does it cover every field compared in `where`, `eval` or a lookup?
4. Does every number and every list have an assumption record with evidence or an honest "assumed, not yet measured"?
5. Is the firing condition one visible line with named fields?
6. Does the output show what an analyst needs, in a sensible order?
7. Does the Sigma version say the same thing, and do its `description`, `falsepositives`, `level` and `tags` match the documentation?

## 7. SPL and Sigma side by side

This session writes every detection twice: in SPL, which runs in Splunk, and in Sigma, the vendor-neutral format that can be converted into the query language of many SIEMs. Writing both is a readability exercise in itself. Sigma forces you to name each selection and to write the condition in words, such as `selection and not filter_it`, and its fields for a description, expected false positives, a level and tags ask for exactly the context and assumptions this lesson is about.

The two do not always say the same thing with the same ease. Sigma has no lookup command, its time modifiers are "not designed to handle timezone or format conversions", and a "followed by" sequence needs a correlation rule, which is a separate specification. When your Sigma version cannot say something the SPL says, write that in the rule's description, as the worked detections in this session do. Session 05 covers what converts cleanly and what does not.

For the lab, each detection you submit is a small record: the SPL, ending with the triage fields, a severity and an ATT&CK technique tag; the Sigma rule; the result on the course files; and a short justification that names the constants, their assumptions, and the look-alike events your logic had to exclude. A **look-alike** is an event that resembles the targeted behaviour closely enough for a simpler or careless version of the logic to select it, but is not that behaviour, such as an approved tool doing the same thing for a good reason. The conventions in this lesson are how you make that record easy for your instructor to check.

## Knowledge check

1. A colleague's detection contains `| where c > 7`. What two questions should a reviewer ask, and what would a readable version of the line look like?

Answer: What is `c` a count of (events, accounts, hosts?), and why 7 (what assumption and evidence?). A readable version names the field for its meaning, such as `| where failed_logons_30m >= 8`, with an assumption record for the number and a clear choice between "more than 7" and "at least 8".

2. An assumption record says "Threshold: 50. Assumption: none needed, this is the vendor default." Why is that not a stated assumption, and what would you write instead?

Answer: It records where the value came from, not what it assumes about this environment, and gives no evidence or review date. Write what the value assumes about normal activity at the bank (for example, the normal daily maximum per host), the evidence or "assumed, not yet measured", what breaks if it is wrong, and when it will be reviewed.

3. Why does this course put the explanation of a query in its documentation rather than in comments inside the search?

Answer: The documentation survives copying the query and converting it to Sigma or another SIEM, keeps the query easy to paste and run, and sits beside the other parts of the record (assumptions, blind spots, false positives) where reviewers look for them.

## Key terms

- **Assumption record** — A short written record for one constant in a detection: its value, what it assumes, the evidence, what breaks if it is false, and when it will be reviewed.
- **Constant** — A fixed value written into detection logic, such as a threshold, a window length or a list of approved values; each needs a stated assumption.
- **Explainable** — Of a detection: its logic, purpose and limits can be understood by someone other than its author, through readable logic, stated assumptions and documentation.
- **Look-alike** — An event that resembles the targeted behaviour closely enough for a simpler or careless version of the logic to select it, but is not that behaviour.
- **Readable logic** — Detection logic written so that a competent analyst who did not write it can state in plain words what it selects, counts and decides, without running it.
- **Stated assumption** — The written reason for a constant: what the value assumes about the environment or the attacker, with its evidence and review date.

## Summary

- Four readers depend on a detection's logic: the triage analyst, the reviewer, the next engineer and the auditor. None has the author beside them.
- Lay SPL out as steps: one command per line, filter first, normalise once, name fields for their meaning, one visible firing condition, and analyst-ready output.
- Give every constant an assumption record: value, assumption, evidence, what breaks if false, and review date. "Assumed, not yet measured" is honest; silence is not.
- Readable logic is how logic errors are caught: named windows, bounded wildcards on their own lines, one normalising step and meaningful counts.
- **Practical takeaway:** before you submit any detection, say its logic aloud in two sentences and write an assumption record for every number and list in it.

## References

- *Add comments to searches*, Splunk Enterprise 10.9 Search Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/use-the-search-app/add-comments-to-searches
- *stats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/stats
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *Alerting and Detection Strategy framework*, Palantir: https://github.com/palantir/alerting-detection-strategy-framework
- *4625(F): An account failed to log on*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625
