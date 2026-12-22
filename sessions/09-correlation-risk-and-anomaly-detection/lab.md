# Lab 09 — One risk-based detection and its runbook

## Objectives

By the end of this lab you will be able to:

- **DE101-S09-O1** Combine weak signals into a sequence or correlation detection across sources.
- **DE101-S09-O2** Explain risk-based alerting: attribute risk to entities, alert on accumulated risk, and what that changes for analysts.
- **DE101-S09-O5** Hand over an alert an analyst can act on: enrichment, context, and a triage runbook.

Time: 60 minutes in class, followed by a 10-minute debrief. In class you do Tasks 1 to 3 and plan the runbook; **you finish the runbook (Task 4) at home** before you submit. If you do the whole lab on your own, allow about 2.5 hours. No SIEM is needed.

## Scenario

Gulf Meridian Bank is a fictional UAE bank. Over the last sessions its detection engineer, Rana Saleh, has built four detections that you know:

| Detection | Name | Severity | Taught in | Status this week |
|---|---|---|---|---|
| GMB-DET-061 | Workstation logon outside extended working hours | medium | S04-L03 | Released |
| GMB-DET-062 | Administrative tool started by a user outside IT | medium | S04-L02 | Released |
| GMB-DET-063 | Root scheduled task running from outside the software folders | medium | S06-L02 | Released |
| GMB-DET-064 | Large upload to a destination outside the allow-list | high | S07-L04 | In its two-week trial |

Each one finds a real step of an intrusion. Each one also finds a great deal of ordinary work, and the triage team cannot keep up. GMB-DET-064 has not reached that team at all: it is in its monitored trial, so its alerts go to the review queue that Rana reads (Lesson S05-L05).

SOC lead Karim Nassar has approved a trial of risk-based alerting. For one week, all four detections write their alerts to a file for a trial group of 100 head office workstations and two servers. The alerts of the three released detections go there instead of to the triage queue. Those of GMB-DET-064 go there as contributions to a score, which does not end its own trial. You will build the detection that reads that file and tells the team which users and hosts deserve an investigation. Then you will write the runbook that goes with it.

**The files cannot tell you who is compromised.** They hold alerts, not verdicts. Some of the risk alerts that you raise may have a harmless cause, and nothing in the files settles it. Do not write a verdict. Your job is to apply the rule exactly, to explain the design, and to hand over an alert that lets an analyst find out.

## Before you start

**Files.** Download these from this lesson's resources. The three data files each come as a CSV and as JSON lines with the same content; use whichever suits your tool.

- `gmb9-alerts`: every alert that the four detections raised on the trial group in the week.
- `gmb9-entities`: the users and hosts of the trial group, one row each, with context.
- `gmb9-risk-scores`: the bank's scoring table.
- `sigma-template.txt` and `runbook-template.txt`: templates to fill in.
- `gmb9-daily-downloads` and `gmb9-sequence-sample` belong to the worked detections of Lessons S09-L03 and S09-L01. You do not need them here.

**Time window.** Monday 18 January 2027 to Friday 22 January 2027. All times are UTC, in the column `timestamp_utc`, written `YYYY-MM-DD HH:MM:SS`. Gulf Standard Time is UTC+4. The rows are in time order and the `event_id` values follow the same order.

**What each detection selects.** This is the logic exactly as the bank runs it.

- **GMB-DET-061:** Windows Security event 4624 on a workstation (host name starts `GMB-WKS-`) with LogonType 2 (interactive) or 7 (unlock), before 02:00 or from 16:00 UTC, which is outside 06:00 to 20:00 Gulf Standard Time. Technique T1078.002.
- **GMB-DET-062:** Sysmon event 1 whose program is `mstsc.exe`, `mmc.exe` or `ServerManager.exe`, started by an account that starts with neither `it.support` nor `adm-`. Technique T1021.001.
- **GMB-DET-063:** Windows Security event 4698 for a task in the root of the Task Scheduler Library whose command is not under `C:\Windows\`, `C:\Program Files\` or `C:\Program Files (x86)\`. Technique T1053.005.
- **GMB-DET-064:** A web proxy request from a workstation with `bytes_out` of 5,000,000 or more, to a destination that is not on the bank's allow-list and that fewer than 3 hosts contacted that day. Technique T1567.002.

**Columns.**

- In `gmb9-alerts`, `event_id` is the course's id for one alert, such as `GMB9-ALR-000001`. These are the ids you report. `detection_id`, `detection_name`, `severity`, `mitre_technique` and `data_source` describe the detection. `user` and `host` name who and what the alert is about. The remaining columns are filled in only for the detections they belong to.
- A `user` value of `-` means that the alert names no person: the action was recorded under the computer's own account.
- In `gmb9-entities`, `entity` is the user or host name. `department` for the `adm-` accounts is what the directory records on the account, whatever team its holder works in. `criticality` is the risk trial's own ranking of hosts. It is **not** the asset rating of Session 02, the two can differ, and the rule below does not use it.

**Why the week is noisier than the sample days of earlier sessions.** You may remember these detections finding little or nothing. This is a whole week, with more computers, and the bank has changed. The causes below are common ones. They do not explain every alert, and a cause that fits a detection does not clear any one of its alerts:

- **061:** year-end close in Finance, an evening shift in the contact centre since 4 January, early branch openings for cash deliveries, and IT cover in the evening and at night.
- **062:** on 11 January, remote desktop access to the shared server GMB-RDS01 was opened to every member of staff approved for remote working. Until then it was limited to IT and to some contact centre, audit and treasury staff. On 14 January the help desk published a note that asks staff to open Event Viewer, which runs in `mmc.exe`, and read out an error code. Both came after the detection's two-week trial. This is drift after the trial (Lesson S09-L05).
- **063:** from 13 January, IT's desktop team deployed a new release of NotesSync and four new add-on programs, as per-user and machine-wide installers that run from outside the three approved folders. They did so under a recorded exception to the approved-folders standard of Lesson S06-L02. The exception weakens the assumption behind the detection's folder list. The programs have not yet been excluded from the detection.
- **064:** training videos, print files and supplier files that the allow-list does not cover, and data uploaded by software under the computer account. The detection could not run in the SIEM before 11 January, when change CHG-2027-0007 corrected the proxy's `bytes_out` field that Session 03 found broken. Its two-week trial therefore cannot end before 25 January. The course gives GMB-DET-064 no written release plan of its own. Measured against the kind of limits in Lesson S05-L05, which were set for GMB-DET-062, it is failing: it raises well over five alerts on every day of the week. It is not ready for release as a direct alert until its allow-list has been tuned (Session 08). That is why the detection team feeds it to the risk rule as a contribution during its trial.

**The bank's risk rule.** Apply it exactly as written.

- **Entity.** An entity is one user or one host. Every alert belongs to the user in its `user` column and, separately, to the host in its `host` column. When `user` is `-`, the alert belongs to the host only; `-` is not an entity.
- **Base scores.** GMB-DET-061: 20. GMB-DET-062: 30. GMB-DET-063: 30. GMB-DET-064: 40.
- **Score.** An entity's score is the sum of the base scores of the **different** detections that raised at least one alert on it during the week. A detection counts **once per entity**, however many alerts it raised.
- **Window.** The whole alert file, Monday 2027-01-18 to Friday 2027-01-22.
- **Threshold.** Raise one risk alert for every entity whose score is **80 or more**.
- Users and hosts are scored separately, and their scores are never added together.
- The scoring table also lists two multipliers with `in_use` set to `false`. They were proposed and not adopted. Do not apply them.

## Tasks

### Task 1: build the risk detection

**Spreadsheet method.**

1. Put `gmb9-entities.csv` and `gmb9-alerts.csv` into one workbook as two sheets, and rename the sheets `entities` and `alerts`. Check that `timestamp_utc` is still readable, and that both sheets have all their rows. Freeze the header rows.
2. On the `entities` sheet, use the first four empty columns, one for each detection. With the shipped column order these are I, J, K and L. Type the detection ids `GMB-DET-061` to `GMB-DET-064` into I1 to L1.
3. In I2, count the alerts of that detection on the entity in column A: once on the alerts' `user` column (H) and once on their `host` column (I). Check the letters against your own header row.

```text
=COUNTIFS(alerts!$H:$H,$A2,alerts!$C:$C,I$1)+COUNTIFS(alerts!$I:$I,$A2,alerts!$C:$C,I$1)
```

4. Copy I2 across to L2 and then down to the last entity. No user has the same name as a host, so the two counts never count one alert twice for the same entity.
5. In M1 type `score`, and in M2:

```text
=20*(I2>0)+30*(J2>0)+30*(K2>0)+40*(L2>0)
```

6. In N1 type `alerts`, and in N2 add the four counts: `=SUM(I2:L2)`. In O1 type `detections`, and in O2 count how many of the four are above 0: `=COUNTIF(I2:L2,">0")`. Copy M2 to O2 down.
7. Filter `score` for values of 80 or more.
8. For the evidence, filter the `alerts` sheet by each entity, in the `user` column for a user or in the `host` column for a host. The file is in time order, so the first and last rows shown are the first and last alerts. Clear the filter before the next entity.

**Then:**

1. Write the detection logic in SPL. It must read the alerts, attribute them to users and hosts, count each detection once per entity, apply the scores and the threshold, and end by producing the fields a triage analyst needs, a severity and the ATT&CK technique tags of the detections that contributed. Lesson S09-L02 shows the pattern.
2. Write the detection in Sigma from `sigma-template.txt`: a base rule, or two, that selects the four detections' alerts, and a correlation rule for each kind of entity. Check that each correlation still sees **every** alert that belongs to its kind of entity under the bank's rule, including those whose `user` is `-`. Sigma cannot read the scoring table, so say in the description what your rule selects instead.
3. Apply the bank's rule to the files. For each risk alert record: the entity, its score, the detections that contributed, the number of alerts on the entity, and the `event_id` of its first and last alert. Add the total number of risk alerts.
4. Say which of your risk alerts belong together as one investigation, and why.

### Task 2: compare it with a simple count

A colleague suggests something easier. **The count rule**, for comparison only: raise an entity when it has **3 or more alerts** in the week, whatever the detection. The same entities, the same week, no scores.

Filter your `alerts` column for 3 or more, and record:

1. how many entities the count rule raises, and how many of them the risk rule also raises;
2. of the others, how many have alerts from one detection only, and the largest number of different detections that any of them has.

Then explain in three or four sentences what the count rule measures, what the risk rule measures, and why the difference matters to the triage team.

### Task 3: know the design's limits

1. **Do the scores matter?** Using only the four base scores and the threshold, work out by arithmetic whether the bank's rule selects the same entities as "alerts from three different detections". Say what this means for your Sigma rule.
2. **What can never be raised?** Name the combinations of detections that can never reach 80, and say what kind of intrusion the rule will therefore never show anyone. Then read the four detections' logic again: which of them can fire on a server, and what is the highest score that a server can reach?
3. **Move the threshold.** Filter `score` for 70 or more, and record how many entities would be raised in total. Then clear that filter, filter `detections` for 2 or more, and record how many entities the rule "two or more different detections" would raise. Are the two results the same, and what do the scores do here that they did not do in question 1? What would the bank gain and lose by moving to 70, and what evidence would you want before you made it?
4. **The window.** Explain in one or two sentences what a rule that adds up each calendar day separately would miss.

### Task 4: write the runbook

In class, fill in the first steps and the decisions. Finish the rest at home.

Write the triage runbook for your **risk detection**, using `runbook-template.txt`. It is not a runbook for the four separate detections. Aim for 600 to 900 words. It must contain:

1. the fields that the alert carries and what they mean;
2. the first steps in order, each with a question, a place to look, and what to do with each answer;
3. for each of the four contributing detections, the question that an analyst must answer, and where to look;
4. the conditions for escalating now, for containing, and for closing as harmless;
5. what to record, and what to do when a new alert arrives for the same entity.

Use these facts about the bank:

| Fact | Detail |
|---|---|
| Where the events are | Workstation security events in `gmb_wineventlog_ws`; server security events in `gmb_wineventlog`; Sysmon in `gmb_sysmon`; web proxy in `gmb_proxy`; Microsoft 365 audit in `gmb_m365` |
| Files on a host | The EDR console shows a program's path and file hash, and can isolate the host |
| Not in the SIEM | Shift rotas and leave records (ask the line manager); change records (in the bank's change system) |
| Containment for a risk alert | Responders isolate a host through the EDR console and the identity team disables an account. **Both need the shift lead's agreement.** Under Session 02's requirements, a triage analyst may isolate a workstation when the documented response of a specific detection says so. That rule still stands. A risk alert is an accumulation of alerts, not a confirmed behaviour, so it needs the shift lead |

If your runbook tells the analyst to compare with colleagues, it must say what that comparison can and cannot show (Lesson S09-L05).

**Try it.** Choose **one** risk alert from Task 1. List its contributing alerts in time order, in UTC and in Gulf time. Then, following your own runbook, write the first three checks an analyst would make on this alert, and what each possible answer would lead to. Do not write a verdict.

## What to submit

**The limit.** One answer holds at most 20,000 characters, counting spaces and line ends, and no attachment. Text beyond that is lost, and you may see no warning. Keep yours under 18,000.

Submit one answer through the practical "Lab 09 deliverable" on the platform:

1. **The logic in SPL**, one command per line, ending with the triage fields, a severity and the ATT&CK technique tags.
2. **The Sigma rules**, copied from your filled-in template.
3. **The result on the course dataset**: the number of risk alerts, and for each one the entity, its score, the contributing detections, the number of alerts and the `event_id` of the first and last alert; and which of them belong together.
4. **The comparison** from Task 2: the four numbers and your explanation.
5. **A short justification** (about 200 to 300 words): the assumption behind the scores, the threshold, the window and counting once per entity, and your answers to Task 3.
6. **The runbook**, without the template's instruction lines, and your three checks for one risk alert.

The SPL is marked as written logic. You do not need to have run it, and you do not need Splunk for any part of the lab. Splunk Enterprise Security is not needed either.

## If you have Splunk

This section is optional. Everything above can be completed from the files alone, and the correct answers are the same whichever path you use.

- Load `gmb9-alerts.json` into an index named `de101` with the source type `de101:alerts`. These are course names. Take each event's time from `timestamp_utc`, which is UTC in the format `%Y-%m-%d %H:%M:%S`. Check that the number of events equals the number of rows in the file.
- Upload `gmb9-entities.csv` as a lookup table and give it a lookup definition named `gmb9_entities`, so that your search can add the department and the other context.
- The alerts already have a field named `host`. Splunk has a default field with the same name, which may hold the name of the computer you loaded the file from. Before you trust a result, check that `host` shows names such as `GMB-WKS-DXB-049`. If it does not, load the column under another name, such as `alert_host`, and use that name in your search.
- Set the time range from 18 January 2027 00:00:00 UTC up to, but not including, 23 January 2027 00:00:00 UTC.
- If your search gives a different result from your spreadsheet, treat the difference as a finding: work out which entity is in one result and not in the other, and which method applied the bank's rule correctly.

## References

- *Sigma correlation rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md
- *mvexpand* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/mvexpand
- *stats* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/stats
- *COUNTIFS function*, Microsoft Support, Microsoft: https://support.microsoft.com/en-us/excel/functions/countifs-function
- *Valid Accounts: Domain Accounts* (T1078.002), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1078/002/
- *Remote Services: Remote Desktop Protocol* (T1021.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1021/001/
- *Scheduled Task/Job: Scheduled Task* (T1053.005), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1053/005/
- *Exfiltration Over Web Service: Exfiltration to Cloud Storage* (T1567.002), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1567/002/
