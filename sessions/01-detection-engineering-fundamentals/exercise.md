# Exercise 01 — Critique five alerts and rank them

## Objectives

By the end of this exercise you will be able to:

- **DE101-S01-O4** Read an existing alert and name its goal, its data source, its likely false positives and its blind spots.
- **DE101-S01-O3** Use the Pyramid of Pain to compare indicator-based and behaviour-based detections.
- **DE101-S01-O5** Describe the properties of a good detection: accurate, resilient, explainable, actionable, affordable to run.

Time: about 53 minutes in class (about 43 minutes of work and 10 minutes of discussion), or about 1 hour on your own.

## Scenario

Gulf Meridian Bank is a fictional UAE bank. Its SOC has 140 scheduled detections, most of them undocumented. The SOC lead, Karim Nassar, has asked the detection engineering team for a written critique of five detections before next month's review, where each one will be kept, rebuilt or retired. He wants to know, for each: what it is really for, what it reads, what it wrongly catches, what it misses, and how it compares with the other four.

You are the detection engineer writing that critique. You have the detection records exported from the SIEM, with the last 30 days of alert counts and the analysts' feedback. You do not have access to the SIEM itself.

## Before you start

- **File:** open `gmb-alerts.csv` from this lesson's resources in a spreadsheet or a text editor. It has one row per detection, five rows in total.
- **Columns:** `alert_id`, `name`, `logic_in_plain_words`, `data_source`, `schedule`, `severity`, `attack_tags` (ATT&CK technique identifiers the owner tagged; blank if none), `documentation` (what is written down about the detection), `alerts_last_30_days`, `alerts_previous_90_days`, `analyst_feedback` (the analysts' own words), `change_notes` (dated changes to the detection and to the systems around it), `created`, `last_modified` and `owner`.
- **Time window:** "last 30 days" is 22 November 2026 to 21 December 2026. "Previous 90 days" is 24 August 2026 to 21 November 2026.
- **Method:** read each row in full, including the feedback and the change notes, compare the rows with each other and the dates with the time window, and apply the seven-step method from Lesson S01-L04 (name, logic in plain words, goal, data source, false positives, blind spots, write it down). Use the Pyramid of Pain from Lesson S01-L03 to place each detection, and the five properties from Lesson S01-L05 to compare them. Everything you need is in the file and the lessons; no SIEM or other tool is required.
- **Ranking rule:** rank the five detections from 1 (the best detection) to 5 (the weakest), judged on the five properties as a whole. A detection that is well designed but currently broken may rank above one that works but is poorly designed, or below it: either is acceptable if your reason says which properties decided it.

## Tasks

1. For each detection, state its **goal** in one sentence: the behaviour it actually catches, based on its logic rather than its name, and why the bank would care about that behaviour. Where the name promises more or less than the logic delivers, say so.
2. For each detection, name its **data source** and the fields or values its logic depends on. Say whether the data appears to be arriving from everything in scope, and what in the file tells you.
3. For each detection, place it on the **Pyramid of Pain** and say whether it is indicator-based or behaviour-based. State what an attacker would have to change for it to miss.
4. For each detection, list its **likely false positives**: the legitimate activity that matches its logic. Use the alert counts and the analyst feedback as evidence where they exist.
5. For each detection, list its **blind spots**: at least two per detection, drawn from the data, from the assumptions behind its constants, and from evasion.
6. Two of the five detections are related to each other. Which two, and what is the relationship? What would you recommend the SOC do about it?
7. **Rank** the five detections from 1 to 5 under the ranking rule above, with a one-sentence reason for each placing that names the property or properties that decided it.
8. For your rank-5 detection, say in two or three sentences whether you would rebuild it or retire it, and why.

If you work in a pair or a small group, agree a group ranking but write your own critique.

### Worksheet

Copy this table into your answer, one row per detection.

| Detection | Goal | Data source | Pyramid level and type | Likely false positives | Blind spots | Rank and reason |
|---|---|---|---|---|---|---|
| GMB-DET-012 | | | | | | |
| GMB-DET-019 | | | | | | |
| GMB-DET-024 | | | | | | |
| GMB-DET-027 | | | | | | |
| GMB-DET-033 | | | | | | |

## What to submit

**The limit.** One answer holds at most 20,000 characters, counting spaces and line ends, and no attachment. Text beyond that is lost, and you may see no warning. Keep yours under 18,000.

Submit everything as text in the **Exercise 01 deliverable** practical, using the template there. For each of the five detections:

- its goal;
- its data source;
- its likely false positives;
- its blind spots;
- its rank, with a one-sentence reason.

Tasks 3, 6 and 8 inform your critique and the class discussion; include their conclusions in your goal, blind spots and rank reasons where they are relevant. Use only the fictional bank in the scenario; do not include real employer names, detections or data.

## References

- David J Bianco, *The Pyramid of Pain*, 2013 (revised 2014), Enterprise Detection & Response blog: https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html
- *MITRE ATT&CK* (Enterprise, v20.1, 2026), The MITRE Corporation: https://attack.mitre.org/
- Lessons S01-L03 (Indicators, behaviours and the Pyramid of Pain), S01-L04 (Reading an existing alert) and S01-L05 (What makes a good detection) in this session.
