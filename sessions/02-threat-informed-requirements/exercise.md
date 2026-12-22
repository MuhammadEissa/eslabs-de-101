# Exercise 02 — A prioritised backlog of ten requirements

## Objectives

By the end of this exercise you will be able to:

- **DE101-S02-O2** Extract detectable behaviours from a threat report.
- **DE101-S02-O3** Write a detection requirement: behaviour, scope, data needed, expected response.
- **DE101-S02-O4** Prioritise a backlog by threat relevance, impact, data availability and effort.
- **DE101-S02-O5** Build and read a coverage map without mistaking "a rule exists" for "we would detect it".

You will also use what Lesson S02-L01 taught about MITRE ATT&CK to map each behaviour.

Time: about 60 minutes in class (50 minutes of work and 10 minutes of discussion), or about 2 hours on your own. If you do not finish all ten requirements in class, finish them before you submit.

## Scenario

Gulf Meridian Bank is a fictional UAE bank. In December 2026 its SOC received two threat reports: one from the regional banks' threat-sharing group about payment fraud through staff mailboxes, and an internal intelligence note about data theft and extortion against other financial firms in the region. The SOC lead, Karim Nassar, has asked the detection engineering team for a prioritised backlog of ten detection requirements drawn from the two reports, to decide what the team builds in the first quarter of 2027.

He has given you the bank's current asset profile, which lists each asset group, how critical it is, what data reaches the SIEM from it, and which existing detections claim to cover it. He wants each requirement written so that the triage team and the data owners can agree it, and each priority explained so that he can defend the order to the bank's management.

You are the detection engineer writing that backlog. You do not have access to the SIEM.

## Before you start

- **Files:** open these five files from this lesson's resources, in a text editor or a spreadsheet.
- `threat-report-a.txt`: threat report A, issued 8 December 2026, paragraphs A1 to A12.
- `threat-report-b.txt`: threat report B (intelligence note GMB-TI-2026-031), dated 15 December 2026, paragraphs B1 to B12.
- `gmb-asset-profile.csv`: Gulf Meridian Bank's asset profile, one row per asset group, 17 rows. Columns: `asset_group_id`, `asset_group`, `description`, `criticality` (Critical, High or Medium, as rated by the bank), `approx_count`, `location`, `internet_facing`, `platform`, `authentication`, `data_in_siem` (what reaches the SIEM today), `data_not_in_siem` (what does not), `existing_detections` (detections that run against this asset group, with their logic in short), `change_history` (dated changes), `owner` and `row_last_verified`.
- `gmb-backlog-template.csv`: the backlog template, with the requirement record fields from Lesson S02-L03, the four factors from Lesson S02-L04, one example row from the Al Noor Health lessons (delete it before you submit) and ten empty rows.
- `gmb-coverage-map-template.csv`: the coverage map template, with the columns of the coverage map record from Lesson S02-L05, one example row from that lesson (delete it before you submit) and ten empty rows.
- **Time window:** the reports describe activity from August to November 2026. The asset profile was verified on 1 December 2026 (one row on 9 December 2026). Treat it as true on the day you write the backlog.
- **Method:** everything you need is in the five files and the lessons; no SIEM or other tool is needed. Work in the template in a spreadsheet, or copy its columns into a text table.
- **Extraction:** use the method in Lesson S02-L02, keeping the reports' paragraph numbers.
- **Requirements:** write each one with the four parts in Lesson S02-L03. Use the asset group names and counts from the profile for scope, and its `data_in_siem` and `data_not_in_siem` columns for the data line.
- **Scoring:** use the course's scheme from Lesson S02-L04, exactly as taught: threat relevance, impact, data availability and effort, each from 1 to 3 using the anchors in that lesson; priority score = 2 × threat relevance + 2 × impact + data availability + effort; bands P1 (15 to 18), P2 (11 to 14), P3 (6 to 10); ties broken by the higher sum of relevance and impact, then by the higher data availability. Where two requirements are still tied after both rules, put them in any order; you do not need to give a reason. Use the bank's own `criticality` ratings for impact.
- **Existing coverage:** before you score, check the `existing_detections` column with the questions from Lesson S02-L05: would that detection notice your requirement's behaviour, across your scope, with the data the profile shows?
- **ATT&CK:** map each behaviour to MITRE ATT&CK v20.1 on attack.mitre.org, and record the technique in the template's working-note column. The mapping helps you check for duplicates and is used in the class discussion; it is marked only where it appears in your coverage map rows.

## Tasks

1. Read both reports in full. List every attacker action as a behaviour statement, with the report paragraph it comes from.
2. For each behaviour, decide whether Gulf Meridian Bank could detect it: does the bank run the system it targets, in the way it was attacked, and would detecting it still be useful? Mark each one *detectable*, *not detectable by us* or *detectable only with data we do not collect*, with the asset profile row that tells you.
3. Map each detectable behaviour to an ATT&CK v20.1 technique or sub-technique, and use the mappings to check that no two of your candidates describe the same behaviour.
4. Choose ten behaviours and write a detection requirement for each: behaviour, scope, data needed (including whether it is collected today) and expected response.
5. For each requirement, check any existing detection the asset profile lists for its scope, and decide whether it would really detect the behaviour. Write the conclusion in the `existing_coverage` column.
6. Score each requirement on the four factors, with a reason for each value that cites the report paragraph or the asset profile row it relies on. Calculate the priority score and band.
7. Put the ten requirements in priority order, applying the tie-break rule, and number them REQ-01 (highest) to REQ-10.
8. List the requirements in your backlog that depend on data the bank does not collect today. You will need this list for the class discussion, and Session 03 returns to it.
9. For each requirement whose scope includes an asset group with a detection in the `existing_detections` column, write one coverage map row in `gmb-coverage-map-template.csv`: the ATT&CK technique with the ATT&CK version, the scope, the existing detection, the data in scope as a count from the profile, the last test (write "none recorded" if the profile records none), the coverage level from 0 to 3 for your requirement's behaviour on the course's scale from Lesson S02-L05, and the gap and action. Use the `procedures_covered` column to work out the level.
10. Karim can fund five new builds this quarter. In two or three sentences, say which five of your ten you would fund and what risk the bank carries by deferring the other five.

If you work in a pair or a small group, discuss your extraction and scores together, but write your own backlog.

## What to submit

**The limit.** One answer holds at most 20,000 characters, counting spaces and line ends, and no attachment. Text beyond that is lost, and you may see no warning. Keep yours under 18,000.

Submit your backlog as text in the **Exercise 02 deliverable** practical, using the template there. For each of your ten requirements, in priority order:

- its behaviour;
- its scope;
- the data needed;
- the expected response;
- its priority score, with the reason;

and also:

- a coverage map row for each requirement whose scope has an existing detection in the profile (task 9);
- the funding line: which five you would fund this quarter and the risk carried by deferring the rest (task 10).

The reason for the score should give the value of each of the four factors and what in the reports or the asset profile supports it. Your conclusion about any existing detection goes in its coverage map row. Tasks 1 to 3 and 8 inform your backlog and the class discussion; you do not submit them separately. Use only the fictional bank in the scenario; do not include real employer names, detections or data.

## References

- *MITRE ATT&CK* (Enterprise, v20.1, 2026), The MITRE Corporation: https://attack.mitre.org/
- *Get Started* ("How should I not use ATT&CK?"), MITRE ATT&CK: https://attack.mitre.org/resources/
- Lessons S02-L02 (Extracting detectable behaviours from a threat report), S02-L03 (Writing a detection requirement), S02-L04 (Prioritising the detection backlog) and S02-L05 (Coverage maps that tell the truth) in this session.
