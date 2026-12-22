# Lab 08 — Measure and tune a noisy detection

## Objectives

By the end of this lab you will be able to:

- **DE101-S08-O3** Measure quality: true and false positives, precision, recall, and what each costs the SOC
- **DE101-S08-O4** Tune with evidence: scope the exclusion, record the reason, set a review date

Time: about 90 to 100 minutes of work in all, of which 60 are in class, followed by a 10-minute debrief. In class you do Tasks 1 to 3 and start Task 4; you **finish Tasks 4 and 5 as homework** before Session 09. Working alone from the start, allow about 2.5 hours. No SIEM is needed.

## Scenario

Gulf Meridian Bank is a fictional UAE bank. One of its inherited detections is **GMB-DET-045, Scheduled task tool used (schtasks.exe)**, severity medium. It was written in April 2026, after scheduled tasks were used for persistence in incidents at the bank. The analyst who wrote it has left. Nobody has measured it or tuned it, and the bank does not count it as coverage, because everyone agrees that it is too noisy.

Its logic is one line: any Sysmon event 1 (process creation) whose `Image` ends with `\schtasks.exe`. It runs every 15 minutes over the previous 15 minutes and raises one alert per host, user and parent process in each run. It is meant to find a task being created or changed by someone who should not.

Rana Saleh, the bank's detection engineer, does not want to retire it on a feeling. She asks you to measure it, tune it, and show the figures before and after. Karim Nassar, the SOC lead, has set one condition: **the tuned detection must keep every true positive.**

## Before you start

**Files.** Download these from this lesson's resources. Each data set comes as a CSV and as JSON lines with the same rows; use whichever suits your tool.

- `gmb8-alerts.csv` and `.json`: one row per alert, with the analyst's record: `disposition`, `minutes_to_triage`, `related_alert_id` and `analyst_note`.
- `gmb8-events.csv` and `.json`: the Sysmon events behind the alerts. `alert_id` says which alert an event belongs to. An alert can have more than one event.
- `gmb8-ir-timeline.csv` and `.json`: the incident response team's timeline for its cases in the same 30 days, including the log of a red team exercise. The team did not always work from an alert, so `related_alert_id` is often empty.
- `sigma-template.txt`: a Sigma rule template to copy.
- `tuning-record-template.txt`: a blank record for your measures and exclusions.
- `test-record-template.txt` belongs to Lesson S08-L02. You do not need it here.

**Time window.** Alerts raised from 22 November to 21 December 2026, 30 days. All times are UTC, written `YYYY-MM-DD HH:MM:SS`.

**Where the data comes from.** The head office workstation group, the core data centre servers and the domain controllers. Branch workstations and the other member servers do not run Sysmon.

**What an event shows.** The command that was run, not whether it succeeded. Microsoft's page for `schtasks create` says "Only Administrators can schedule tasks, regardless of the value of the /ru parameter." Do not write that a command worked because you see it started.

**What the `disposition` column holds.** The bank's queue has one field for the outcome of an alert, and the file keeps it as the analysts left it. Lesson S08-L03 keeps two facts apart: the disposition an analyst records, and the **measurement class** (of concern or not of concern) that you work out to measure the detection. The table says which class each label gives when you count the record as it stands. The label `true_positive` in this column covers intruders and the red team together, because the queue had nowhere to note the difference.

| Label in the column | What the bank's analysts used it for | Class as recorded |
|---|---|---|
| `true_positive` | A command to create or change a scheduled task, run by an intruder or by the red team acting as one | Of concern |
| `benign_true_positive` | The bank's own work | Not of concern |
| `false_positive` | The bank's own work. The bank's analysts used this label and `benign_true_positive` for the same thing, so neither is an error on the bank's own work | Not of concern |
| `duplicate` | The same activity as the alert in `related_alert_id` | The same side as that alert |
| `no_action` | Closed without a decision | Not of concern |

**The counting rule.**

1. Count alerts, not events.
2. Every alert is on one side of one line: of concern or not of concern. Only alerts of concern count as true positives. All the others count against the detection, as false positives, because an analyst spent time and there was nothing to respond to.
3. **As recorded:** take each alert's class from its label as it stands, by the table above.
4. Red team activity counts as of concern here, because it stands in for an intruder and shows whether the detection would see one. It is still authorised activity: in Session 01's terms its disposition is "benign true positive", and counting it does not change that. Lesson S01-L05 noted that a team must choose how to count authorised tests and write it down: this is the choice for this lab.
5. **As reviewed:** an alert is of concern if one of its events matches a timeline row whose `activity` is `Scheduled task command run`, unless that case's closing row says it was the bank's own work. Every other alert is not of concern.
6. A timeline row **matches** an event when the event's `host` equals the row's `host`, its `timestamp_utc` equals the row's `timestamp_utc`, and its `CommandLine` equals the row's `detail`, all as written. If your spreadsheet shows the times in another format after opening the files, import the time columns as text, or compare in the JSON files with a text editor. The alert that matches is the one in that event's `alert_id`.
7. A **class correction** is an alert whose reviewed class differs from its class as recorded. An alert that turns out to be of concern **counts as** a true positive in the reviewed measures. An alert that turns out not to be of concern counts as a false positive. You are changing how the alert is counted. You are not relabelling it: the `disposition` column stays as it is, because the lab's file is a fixed extract that you do not edit; in a live queue, the analyst would also correct a disposition that is wrong.
8. Do not re-sort alerts between `benign_true_positive`, `false_positive` and `no_action`. They have the same class, it changes no measure, and it is not a class correction.

**The measures.**

| Measure | How to work it out |
|---|---|
| Precision | True positives divided by all alerts, as a percentage with one decimal |
| Alert volume | Alerts divided by 30 days |
| Recall estimate | Known instances that raised an alert, divided by all known instances. The known instances are the timeline rows with activity `Scheduled task command run`, without cases closed as the bank's own work. Always give both counts with the percentage |
| Analyst time | The sum of `minutes_to_triage`, in hours with one decimal |

**The tuning rule.** A tuning is a list of changes. A change either narrows the logic or excludes something. An event is dropped if it fails a logic change or meets every condition of an exclusion. An alert goes away only when all its events are dropped. Every exclusion states its exact conditions, its scope, the reason with evidence, the blind spot it opens and a review date. The tuned detection must keep every reviewed true positive.

**Method without a SIEM.** Work on copies of the files, because you will delete rows.

- *Count the labels.* In `gmb8-alerts.csv`, make a pivot of `disposition` with Count of `alert_id`. For the duplicates, look up the disposition of `related_alert_id`.
- *Match the timeline.* For each `Scheduled task command run` row of `gmb8-ir-timeline.csv`, filter `gmb8-events.csv` by `host` and compare `timestamp_utc` and `CommandLine`. The matching row's `alert_id` is the alert.
- *Find the causes.* In `gmb8-events.csv`, make a pivot with `ParentImage` and `User` as rows and a distinct count of `alert_id`. Accounts of the same kind differ only in their number, such as `fin.analyst01` and `fin.analyst02`: add their rows together. If your spreadsheet has no distinct count, delete the rows with a repeated `alert_id` in another copy of the file first, then count. Then read the `CommandLine` values in each group.
- *Tune.* In a copy of `gmb8-events.csv`, filter for the rows a change drops, using the text filters "contains", "does not contain", "begins with" and "equals", on more than one column where the exclusion has more than one condition. **Before you delete anything, look for the `alert_id` of each true positive in the filtered rows. If one is there, the change is too broad.** Then delete the filtered rows. When every change has been applied, the alerts left are the different `alert_id` values in the rows that remain.
- *Add up the time.* For the alerts left, look up `minutes_to_triage` in `gmb8-alerts.csv` and add it up.

## Tasks

1. **Measure the detection as recorded** (9 minutes, in class). Using the dispositions as they stand, give the number of alerts, true positives and false positives, the precision, the alert volume and the analyst time.
2. **Review the record** (17 minutes, in class). Match the timeline to the events. List every class correction: the `alert_id`, the recorded label, how the alert counts as reviewed (true positive or false positive), and why. Give the same measures as reviewed. Then give the recall estimate with both counts, name the known instances that raised no alert by their `entry_id`, and say why each was missed.
3. **Find the causes of the noise** (14 minutes, in class). Sort the alerts that are not of concern into causes. For each cause worth acting on, give its number of alerts and how you recognise it. If you find a true positive inside a group, name it and do not count it as noise.
4. **Tune the detection** (20 minutes in class, about 20 at home). In class, choose your first changes, check them against the true positives and write the full record for two exclusions. Finish the rest at home. Write your list of changes in the order you apply them. Check each one against the true positives before you accept it. For every exclusion, complete the five statements: exact conditions, scope, reason with evidence, blind spot, review date. Write the tuned logic in SPL and as a Sigma rule.
5. **Measure again and defend it** (about 10 minutes, at home). Give the same measures after tuning, on the same 30 days, and the `alert_id` of every true positive kept. Say what happened to the recall estimate and why. Then name one broad exclusion that you considered and rejected, how many alerts it would remove, and which true positives it would lose.

There is more than one good tuning. Yours is judged on the evidence, on the scope of each exclusion and on whether every true positive survives, not on reaching a particular number. Stop when another exclusion would cost more than it saves, and say why you stopped there.

## What to submit

**The limit.** One answer holds at most 20,000 characters, counting spaces and line ends, and no attachment. Text beyond that is lost, and you may see no warning. Keep yours under 18,000.

Submit the practical "Lab 08 deliverable" with:

- **Before:** the measures as recorded and as reviewed (alerts, true positives, false positives, precision, alert volume, analyst time), with every class correction: the `alert_id`, the recorded label, how it counts as reviewed, and why.
- **The causes of the noise**, each with its number of alerts and how you recognise it.
- **The tuned logic** in SPL and in Sigma, and for each exclusion its exact conditions, scope, reason with evidence, blind spot and review date.
- **After:** the same measures after tuning, and the `alert_id` of every true positive kept.
- **One broad exclusion you rejected**, with the true positives it would lose.
- **The recall estimate** before and after, with both counts, the instances that raised no alert, and why each was missed.

The SPL is marked as written logic. You do not need to have run it.

## If you have Splunk

This section is optional. Everything above can be completed from the files alone, and the correct answers are the same whichever path you use.

- Load the three JSON files into an index named `de101`, with the source types `de101:alerts` for `gmb8-alerts.json`, `de101:sysmon` for `gmb8-events.json` and `de101:ir` for `gmb8-ir-timeline.json`. These are course names, not source types created by a Splunk add-on. See Splunk's own documentation on getting data in for how to upload a file and set its index and source type.
- Take each event's time from `raised_utc` in the alerts file and from `timestamp_utc` in the other two. Both are UTC in the format `%Y-%m-%d %H:%M:%S`.
- If you loaded the Session 04 or Session 06 Sysmon files into the same index and source type, limit the time range to 22 November to 21 December 2026 and check that your event count equals the number of rows in `gmb8-events.csv`.
- The files have a field named `host`, which is also the name of a Splunk default field. After loading, check that searching for one host from the file returns its rows.
- If your search gives a different result from your spreadsheet, treat the difference as a finding: work out which alert is in one result and not in the other, and which method applied the rules above correctly.

## References

- *Scheduled Task/Job: Scheduled Task (T1053.005)*, ATT&CK v20.1, MITRE: https://attack.mitre.org/techniques/T1053/005/
- *schtasks commands*, Windows Server documentation, Microsoft Learn: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks
- *schtasks create*, Windows Server documentation, Microsoft Learn: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create
- *Sysmon*, Sysinternals, Microsoft Learn: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
