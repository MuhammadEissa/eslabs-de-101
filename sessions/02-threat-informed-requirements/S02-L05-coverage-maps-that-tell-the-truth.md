# S02-L05 — Coverage maps that tell the truth

## Overview

Sooner or later someone will ask your SOC what it can detect, and the answer will be a coverage map: ATT&CK techniques coloured by whether a detection exists. Most such maps overstate coverage, because they record that a rule exists and say nothing about whether it would fire. This lesson shows how to build a coverage map that records the evidence behind each cell, how to read anyone's map critically, and how to turn what it reveals into backlog items and an honest report.

## Learning objectives

- **DE101-S02-O5** Build and read a coverage map without mistaking "a rule exists" for "we would detect it"

## 1. What a coverage map is for

A **coverage map** is a record, usually laid out against ATT&CK techniques, of which attacker behaviours an organisation's detections address, and how well. It has three jobs:

- **Show gaps,** so that the backlog can be fed with the behaviours nobody detects.
- **Show weaknesses,** so that detections which exist but would not work are fixed rather than trusted.
- **Support honest reporting,** so that the SOC can tell leadership what it can and cannot see.

MITRE offers a tool for drawing such maps, the ATT&CK Navigator. MITRE's Get Started page says to "Use it to visualize defensive coverage, red/blue team planning, the frequency of detected techniques, and more." A spreadsheet works just as well, and this course uses one, because what matters is what each cell records, not how it is drawn.

The commonest map in a SOC records one fact per technique: does any detection carry this technique's tag? Lesson S02-L01 defined the **technique tag**, a field or label on a detection or alert that names the ATT&CK technique it detects. Count the tags, colour the cells, and the map is done in an afternoon. That map answers the question "have we written anything for this technique?". It does not answer the question leadership thinks it answers, which is "would we notice if this happened?".

## 2. Why "a rule exists" is not "we would detect it"

For a detection to notice a real attack, a chain of conditions must all hold. The chain below is the course's own way of laying them out; each link is something you have met in Session 01 or earlier in this session.

| Link | The question | How it fails while the tag stays in place |
|---|---|---|
| 1 Procedure | Does the logic cover the way attackers actually perform this technique against us? | The rule catches one procedure; the attacker uses another |
| 2 Scope | Does the rule look at every system where the behaviour matters? | The rule watches the data centre; the attack lands at head office |
| 3 Data | Does the data the logic needs arrive from that scope, with the facts it needs? | The event is not generated, not collected or missing a field |
| 4 Health | Is the data still arriving today, and would anyone notice if it stopped? | A silent failure since last month's upgrade |
| 5 Logic | Has the logic been tested and shown to fire? | A condition that never matches, unnoticed because nothing fires |
| 6 Action | When it fires, does the alert reach an analyst who acts on it? | It is muted, excluded too widely or closed in bulk with the noise |

A technique tag tells you about none of these links. It is a statement of intent by whoever wrote the rule.

### The chain, at Gulf Meridian Bank

You already know two Gulf Meridian Bank detections well enough to see the chain break.

**GMB-DET-031, "Brute force on Windows accounts"** (Lesson S01-L04) would carry a tag for T1110 Brute Force. Its logic counts 20 or more failed logons for one account from one source in ten minutes. It breaks at link 1 for password spraying (T1110.003), which by design produces one or two failures per account: Rana Saleh's spraying test in Lesson S01-L05 did not make it fire once. It breaks at link 2 and 3 for local accounts on servers and workstations, whose failures never reach the index it reads. A map that colours T1110 green because GMB-DET-031 exists tells the bank it is protected against a sub-technique its own test showed it would miss.

**GMB-DET-038, the new-service detection from Lesson S01-L02,** would carry a tag for T1543.003 Create or Modify System Process: Windows Service. It was tested and fired, so link 5 holds. But until November 2026 about forty head office servers did not record service installation events, and the detection still searches only the data centre, so links 2 and 3 fail for most of the bank's file servers. The map should say "tested; covers the data centre only", not show a green cell.

Neither detection is bad. Both are useful, and the second is well built. The problem is the map that hides what they miss.

### MITRE's own warning

MITRE makes the same point about its own framework. Its Get Started page advises: "Don't shout 'Bingo' when you have one technique." It explains that a single way of performing a technique "doesn't mean it's time to declare success and color a box green", because "Adversaries have multiple ways they can perform most techniques." The page also says "Don't try to achieve 100% coverage", because "Not every tactic or technique will apply to everyone". A map that aims at a percentage of all ATT&CK techniques is aiming at the wrong thing.

## 3. Building a map that records evidence

The fix is to record, for each technique that matters to you, *what evidence you have*, not just whether a rule exists. The course uses four **coverage levels**. They are the course's own scale, chosen so that each level needs evidence the one below it does not.

| Level | Name | Evidence required |
|---|---|---|
| 0 | None | No detection addresses the behaviour in this scope |
| 1 | Rule exists | A detection carries the tag and runs in production; no recorded test |
| 2 | Tested | A recorded, repeatable test made the detection fire on the targeted behaviour (Session 01's test stage) |
| 3 | Validated | Tested on production systems across the stated scope, with the data source monitored for silence and the alerts handled by triage with a written response |

Level 3 is the one leadership assumes every green cell means. **Validated coverage** is the course's term for it: coverage confirmed by a recorded test on production systems across the scope, with the data source health-checked and the alerts acted on. Session 10 uses validated coverage as a programme metric for exactly this reason: it is much harder to inflate than a count of tags.

### What each row records

A useful map has one row per technique and scope that matters, not one cell per technique. The course's coverage map record has these columns:

| Column | What it records |
|---|---|
| Technique | ATT&CK id and name, with the ATT&CK version |
| Scope | The asset groups the row is about (one technique may need several rows) |
| Detections | The detection ids that address it |
| Procedures covered | In words: which ways of performing the technique the logic catches, and which it does not |
| Data in scope | How much of the scope sends the data the logic needs, as a count |
| Last test | The date and result of the last recorded test, or "none" |
| Level | 0 to 3, by the evidence above |
| Gap and action | What is missing, and the backlog item that will fix it |

### Worked example: part of Gulf Meridian Bank's map

Here is a small part of the bank's map as Rana Saleh rebuilt it in October 2026, recorded against ATT&CK v20.1.

| Technique | Scope | Detections | Procedures covered | Data in scope | Last test | Level | Gap and action |
|---|---|---|---|---|---|---|---|
| T1110.001 Password Guessing | Domain accounts | GMB-DET-031 | Many failures for one account from one source within ten minutes | All 6 domain controllers | None | 1 | Untested; no check for a following success. Rebuild, then test |
| T1110.003 Password Spraying | Domain accounts | None | None | All 6 domain controllers | 2026-10 spraying test: did not fire | 0 | Requirement raised |
| T1543.003 Windows Service | Windows file servers (46) | GMB-DET-038 | New service with its program outside the standard directories | 6 of 46 file servers record the event | Lab test passed | 2 | Head office servers: logging change raised; services placed inside the Windows directory are not caught |

Look at what the first row does. The old map showed T1110 as a single green cell. The rebuilt map splits it into the sub-techniques that matter, shows the one detection that exists as level 1 because it has never been tested, and shows a separate row at level 0 for the sub-technique the detection was never built to catch. Nothing has been built yet; the bank is no better protected than yesterday. But it now knows where it stands, and two backlog items have reasons.

### Rules for keeping a map honest

- **Rows for scopes, not just techniques.** The same technique on workstations and on servers may have different detections, different data and different levels.
- **Count the denominator.** "Data in scope" is a count against the asset inventory: 6 of 46, not "partial".
- **A level needs a date.** A test from two years ago, before a gateway was replaced or a parser changed, is not evidence about today. Decide how old a test can be before a cell drops a level, and write the rule down.
- **Record the ATT&CK version.** Lesson S02-L01 showed ids moving between versions. When ATT&CK changes, re-check the map's ids.
- **Separate planned from built.** A backlog item is not coverage. Show planned work in the "Gap and action" column, never in the level.

## 4. Reading someone else's map

You will be shown coverage maps built by vendors, consultants, previous team members and tools. Read them with five questions.

**1. What does a coloured cell mean?** Ask for the definition. If the answer is "a rule is mapped to it", every coloured cell is at most level 1, whatever its colour.

**2. What is the denominator?** "We cover 140 techniques" or "we cover 62 per cent" needs a "out of what?". All Enterprise techniques? Those relevant to us? Those for which we have the data? A percentage of all ATT&CK techniques mixes techniques that matter to the organisation with techniques that never will, and invites the 100 per cent chase MITRE warns against.

**3. How many rules sit behind each cell, and which procedures do they cover?** One rule for one procedure is one way in, not the technique.

**4. Where would the data come from, and from how much of the scope?** Pick two coloured cells and ask which systems send the data and how many. The answer is often the fastest way to find a cell that should not be coloured.

**5. When was each detection last shown to fire?** If nobody knows, the honest level for every cell is 1.

### Where the misleading numbers come from

Inflated maps are rarely dishonest. They come from understandable shortcuts:

- **Vendor content packs** often arrive with every rule pre-tagged, so the map turns green on the day of installation, before any rule has been tested against the organisation's own data.
- **Broad tags.** A rule tagged with a parent technique colours the whole technique, even though it covers one sub-technique. Session 04 returns to this point when it teaches technique tags in detection logic.
- **Counting rules, not behaviour.** Five rules for one procedure and none for the others still shows one coloured cell, now looking very well covered.
- **Never removing colour.** A detection that has failed silently, been muted or been retired is still tagged in the spreadsheet.

## 5. From map to action

A coverage map is only useful if it changes what the team does. Three uses follow directly from an evidence-based map.

**Feed the backlog.** Every level 0 row for a relevant behaviour is a candidate requirement, already scoped. Every level 1 row is a candidate for testing, which is often cheaper than building something new. Every row where "data in scope" is a fraction is a logging dependency. Map rows and backlog items should point at each other.

**Prioritise with the map.** The existing coverage check in Lesson S02-L04 is a map lookup: if a requirement's behaviour already has a validated row for its scope, it is not new work. If it has a level 1 or 2 row, the requirement is written for the gap.

**Report honestly.** A board or a regulator does not need ATT&CK ids. It needs three statements, which Session 10 develops: what the SOC can currently detect and has shown it can; what it cannot, for the behaviours most relevant to the organisation; and what it would cost (in data, people and time) to change that. An evidence-based map supports all three. A map of tags supports none of them, and the first incident that walks through a green cell will show it.

### Indicator watchlists on the map

Watchlists of hashes, addresses and domains raise a particular question: where do they go on the map? An indicator detection matches the values from one report. It does not detect the technique those values were used for; it detects that one attacker's infrastructure or files, until they change them. Session 01 placed these at the base of the Pyramid of Pain. On a coverage map, record watchlists in their own rows, by source and expiry date, and do not let them raise the level of any technique row. A technique "covered" by a list of last quarter's addresses is a technique with no behaviour detection.

### Keeping the map current

A map is a snapshot, and it starts to go stale the day it is finished. Give it an owner, usually the detection engineering lead, and update it on events, not only on a calendar:

- **A detection is released, changed, muted or retired.** The rows it appears in change level.
- **A test is run.** A pass raises a row to level 2 or 3; a failure drops it, and the failure is itself a backlog item.
- **A data source changes.** A new log source, a replaced device, a parser change or a lost feed changes the "data in scope" column, and may make old test results meaningless.
- **ATT&CK releases a new version.** Re-check the ids in the map against the new version, as Lesson S02-L01 showed.
- **The threat picture changes.** A new report adds rows for behaviours that were not relevant before, or raises the importance of rows already at level 0.

Between events, a quarterly review that samples a few level 2 and level 3 rows and asks for the evidence is a good habit. If the evidence cannot be produced, the row drops a level until it can.

### A short checklist

Before you present a coverage map, check that:

- every row names a scope and an ATT&CK version;
- every level above 0 names the detections and the procedures they cover;
- every level above 1 has a dated test result;
- every level 3 row has a monitored data source and a written response;
- the summary counts levels, for the techniques that matter to the organisation, not coloured cells out of all of ATT&CK.

## Knowledge check

1. A detection tagged T1543.003 fired on a lab test, but its event is recorded by only 6 of the 46 servers in its scope. At what level does the course's scale place it, and how should the map show it?

Answer: Level 2 (tested), because a recorded test made it fire, but it is not validated across the scope. The map should show the scope, "6 of 46 servers record the event" in the data column, and the logging change as the gap and action, so that the partial coverage is visible rather than shown as a full cell.

2. Why does a percentage of "ATT&CK techniques covered" usually mislead, even when every counted rule works?

Answer: Because the denominator mixes techniques that matter to the organisation with many that do not, and a covered technique may be covered for one procedure or one part of the scope. It also invites the 100 per cent chase that MITRE warns against. Counting coverage levels for the relevant techniques, with scope and procedures, is more honest.

3. A rule that was tested and fired eighteen months ago has not been tested since. Its data source was replaced six months ago. Should the map still show it as tested?

Answer: Not without a new test. A test from before the data source changed is no longer evidence that the detection fires today; the cell should drop to level 1 until it is retested, and the data source's health should be checked, because a replaced source is a classic cause of silent failure.

## Key terms

- **ATT&CK Navigator** — A tool offered by MITRE which, in MITRE's description, is used to visualise defensive coverage, red and blue team planning and the frequency of detected techniques.
- **Coverage level** — The course's four-step scale for a coverage map row: 0 none, 1 rule exists, 2 tested, 3 validated, each requiring more evidence than the one below.
- **Coverage map** — A record, usually laid out against ATT&CK techniques, of which attacker behaviours an organisation's detections address, in which scope, and with what evidence that they work.
- **Detection coverage** — The attacker behaviour that an organisation's detections would actually catch, in a stated scope and shown by recorded evidence; a rule existing for a behaviour is not the same as detecting it.
- **Technique tag** — A field or label on a detection or alert that names the ATT&CK technique it detects.
- **Validated coverage** — Coverage confirmed by a recorded test on production systems across the stated scope, with the data source health-checked and the alerts handled by triage with a written response.

## Summary

- A map of technique tags shows where rules exist, not what the SOC would notice. MITRE itself warns against colouring a box for one procedure and against chasing 100 per cent.
- Detection needs a chain to hold: the right procedure, the whole scope, the data, its health, tested logic and an analyst who acts. A tag says nothing about any link.
- Record evidence per technique and scope: detections, procedures covered, data in scope as a count, the last test and a coverage level from 0 (none) to 3 (validated), with the ATT&CK version.
- Read any map by asking what a cell means, what the denominator is, which procedures and how much scope each cell covers, and when each detection last fired.
- **Practical takeaway:** never present a coloured cell you cannot back with a dated test and a count of the systems that send its data; show the gap and the backlog item instead.

## References

- *Get Started* ("How should I not use ATT&CK?" and ATT&CK Navigator), MITRE ATT&CK: https://attack.mitre.org/resources/
- *ATT&CK Navigator*, The MITRE Corporation: https://mitre-attack.github.io/attack-navigator/
- *Terms of Use* (disclaimer on coverage), MITRE ATT&CK: https://attack.mitre.org/resources/legal-and-branding/terms-of-use
- *Brute Force: Password Spraying* (T1110.003), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1110/003/
- *Create or Modify System Process: Windows Service* (T1543.003), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1543/003/
