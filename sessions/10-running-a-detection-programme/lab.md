# Capstone — A detection pack for Al Noor Health

## Objectives

By the end of this capstone you will be able to:

- **DE101-S10-O1** Define programme metrics that cannot be gamed easily: validated coverage, alert quality, time to detect, backlog age.
- **DE101-S10-O5** Report to leadership: what we can detect, what we cannot, and what it would cost to change that.

The capstone also uses the main skills of Sessions 02 to 09: requirements and priorities, the data audit, detection logic in SPL and Sigma, documentation, testing, tuning and correlation.

**This is a take-home assessment.** Two hours in class cover the briefing, a start on the data audit and the backlog together, and a clinic where you can ask questions. You finish the pack at home. **It is due two weeks after the session.**

The whole pack is about **eight hours of work: two in class and about six at home**, over the two weeks. That is an estimate: nobody has timed it. It assumes a spreadsheet and no scripts, and it uses the times that earlier sessions give for the same kind of work where they give one. As a guide:

| Work | Minutes | Where the figure comes from |
|---|---|---|
| Reading the brief, the reports, the profile and the inventory | 30 | Estimate |
| 1. Backlog, eight rows | 40 | Session 02's exercise |
| 2. Data audit, four findings and a change request | 35 | Session 03's lab |
| 3. Five detections: logic and run 15, Sigma rule 15, judging and record 15 each | 225 | Sessions 04, 05 and 08 |
| 3. One full ADS document | 20 | Session 05's lab |
| 4. Tuning record for one detection | 30 | Session 08's lab |
| 5. Coverage map | 20 | Estimate |
| 6. Leadership report | 40 | Estimate |
| Putting the pack together, cutting it to length and checking it | 20 | Estimate |
| **Total** | **460, or about 7 hours 40 minutes** | |

Plan for the full eight hours, and spread them: the first detection usually takes longest. If one part takes twice its time, submit what you have and say what is missing. A complete, modest pack is worth more than three perfect detections.

The final exam is separate and is not part of these hours.

## Scenario

Al Noor Health is a fictional hospital group in the UAE, with hospitals in Abu Dhabi and Al Ain. You are its detection engineer for this assignment. Two reports have arrived in one week. One describes data theft and encryption at hospital groups in the region. The other, from Al Noor's own threat intelligence lead, describes the takeover of staff cloud accounts at health organisations.

Al Noor's leadership has asked three questions. What would we see if this happened to us? What would we miss? What would it cost to change that?

You have the two reports, a profile of the systems, an inventory of the logs, and one working week of events. Your answer is a detection pack: the evidence, and one page that a hospital director can read.

Session 02's exercise, Session 03's lab and the Al Noor examples of earlier lessons are good models for the form of each part. The data and the reports here are new. Score every behaviour again from this evidence, even where an earlier lesson scored a similar one.

## Before you start

**Files.** Download these from this lesson's resources.

| File | What it is |
|---|---|
| `anh-threat-report-a.txt`, `anh-threat-report-b.txt` | The two reports, with numbered paragraphs |
| `anh-asset-profile.csv` | Al Noor's asset groups, ratings and existing detections, one row each |
| `anh-log-inventory.csv` | The log sources: what is recorded, from how many systems, and what is not |
| `anh-process` | Program starts: workstations from the EDR agent, clinical application servers from Windows event 4688 |
| `anh-logon` | Windows events 4624 and 4625 from the clinical application servers |
| `anh-signin` | Entra ID sign-ins |
| `anh-m365-audit` | The Microsoft 365 unified audit log |
| `anh-cloudtrail` | Management events of the AWS account |
| `anh-activity-record.csv` | Changes, tests, travel, leave, rosters and service desk calls. **Do not open it yet** |
| `pack-template.txt` | The form that you fill in and submit, with a budget for each part |
| `ads-template.txt`, `sigma-template.txt`, `leadership-page-template.txt` | What each section of the ADS document needs, the form of a Sigma rule, and the leadership page |

Each of the five event files comes as CSV and as JSON lines, with the same `event_id` values. Each is an extract: a sample of workstations and staff, and not the whole organisation. The column names are the course's flat versions of the sources' own names.

**Time window.** Monday 25 to Friday 29 January 2027, whole days in UTC. All times in the files are UTC, in `timestamp_utc`, written `YYYY-MM-DD HH:MM:SS`. Gulf Standard Time is UTC+4.

**The environment.**

- The clinical network is 10.40.0.0/16. IT administration workstations are in 10.12.0.0/16, office workstations in 10.16.0.0/16, and the imaging network is 10.44.0.0/16.
- Al Noor's own internet addresses are 203.0.113.20 and 203.0.113.21. Staff at home sign in from 192.0.2.0/24. `Location` is a two-letter country code.
- In `anh-signin`, `ResultType` 0 is a success. In this file, 50074 means that the user did not pass the second factor, and 50126 means a wrong password. The file holds one row for each missed prompt.
- The deployment agent, `C:\Program Files\AnhDeploy\agent.exe`, sends encoded PowerShell to every computer each day.
- Al Noor's SIEM licence allows 200 GB of logs a day. The inventory gives the daily volume of each source.
- In AWS, the role `anh-identity-automation` creates access keys for other users as its normal work.

**Course choices, to check in your own logs before you write a rule on them:** the meaning of the two sign-in codes and the one row for each missed prompt; the `RecordType` numbers on inbox rule rows in `anh-m365-audit`; the `errorCode` value `AccessDeniedException` in `anh-cloudtrail`.

**The order of work.** Write and run each detection **before** you open the activity record, and note what it raised. Then use the record to judge the alerts. The record is evidence for triage. It is not a way to find the activity, and a detection written from the answer proves nothing.

**The counting rule.**

1. Judge each alert as **of concern** or **not of concern**. An alert is of concern when the activity it shows was not Al Noor's own approved work, or was a planned purple team test of that behaviour.
2. Use the activity record as evidence. It is not complete, and an entry missing from it proves nothing alone.
3. When the files cannot settle an alert, mark it **unsettled** and name what you would check. That is a good answer, not a failure. Keep unsettled alerts in the total and show how many there are.
4. Precision is the alerts of concern divided by all alerts. Give both counts.
5. State what one alert is, for example one event, or one account and hour.

**Working without a SIEM.** You do not need Splunk. A spreadsheet is enough.

- *A rule on single events.* Use filters, and a helper column where you need one. Filters in most spreadsheets ignore letter case; check yours.
- *A count in an hour.* Add a column that joins the account and the first 13 characters of `timestamp_utc`, and make a pivot on it.
- *A sliding window.* Sort by account and time, turn the time into a real date-time column, and use `COUNTIFS`.
- *A number of different values*, such as hosts. Remove duplicates in a copy before the pivot.
- **Delete rows in a copy; do not only filter them, before a pivot.** A pivot usually counts the hidden rows too.
- Import `timestamp_utc` as text if your spreadsheet changes the format.

If you prefer a script in any language, use it, and say so in the record.

**Mark what you have not run.** Write SPL and Sigma as finished logic. If you have not run the SPL or converted the Sigma rule, say so. Nobody loses marks for that.

**Gaps count.** Where the inventory shows that the data for a behaviour is missing or partial, record the gap, its effect and the change to request. A gap reported honestly earns the marks for that row. A detection claimed over missing data does not.

**Your own work.** Do the pack alone. You may discuss methods with others, but not results. Use only Al Noor Health and the files given: no real names, employers, rules or logs.

## Tasks

### Task 1: the prioritised backlog

Read both reports. Take out the behaviours that a detection could look for, and leave indicators and background aside. Score them all in your working file. Then put the **eight highest** into the pack, one row each: scope, source paragraph, ATT&CK technique, existing coverage, the four factor values and one short reason for each. The reasons for relevance, impact and data name a report paragraph, an asset group or a log source. The reason for effort names the work.

Use the Session 02 scheme without changes:

- priority score = 2 × relevance + 2 × impact + data availability + effort, each from 1 to 3;
- bands P1 15 to 18, P2 11 to 14, P3 6 to 10;
- ties: the higher sum of relevance and impact first, then the higher data availability.

Check each behaviour against the asset profile: does Al Noor run that system, how is it rated, and what covers it now? Say in one line what you left out, with the reason.

### Task 2: the data audit

For each behaviour on the backlog, find the log source in the inventory. Is the behaviour recorded? From how many of the systems in scope? With the facts that the logic needs? Work through them all, and put only the **four findings that matter most** into the pack: what the inventory shows, the effect on which behaviour, and the action. At most one of the four may be a source that is complete.

Then write **one logging change request** for the gap that matters most to your backlog. If the audit changes a data availability score, change it in Task 1.

In class, start Tasks 1 and 2 together. The first one tells you what to look for in the inventory, and the second corrects your scores.

### Task 3: five detections

Choose **five behaviours** from your backlog that the files let you test. Take the priority into account, and say why you chose these five. **At least one of the five must combine more than one event or more than one file**, for example a count, a sequence or several signals about one account.

For each one, fill in the short record of the pack template:

1. State the requirement: what it should select, on which systems or accounts, and what one alert is.
2. Write the detection in **SPL**. End it with the fields an analyst needs.
3. Write it in **Sigma**, from `sigma-template.txt`. Where Sigma cannot express the logic, add a description that says what the rule selects instead.
4. Give each threshold, window, list and path its reason, and name one blind spot and one false positive.
5. Run the logic on the files, by filter, pivot or script. Record what it raised, with the first `event_id` of each alert or group. Check one **near miss**: activity that is close to the behaviour and must not alert.
6. Only then open the activity record and judge the alerts. If you tuned the detection, give the counts before and after.

**A blind spot** is an action or a system that your rule, as written, would not raise. **A false positive** is a kind of legitimate activity that meets every condition of the rule. A reader must be able to check both from your conditions or the log inventory.

Then write the full **ADS document, all nine sections, for one of the five**. You choose which. `ads-template.txt` says what each section needs. Its Validation section asks for counts only; the `event_id` values stay in the record.

If a detection raises nothing, or raises hundreds of alerts, find out why before you go on. Check the logic first, and then the data. The version you submit may still raise work that is not of concern, as long as you show it.

### Task 4: the tuning record

Take **one** of your five, tune it with evidence, and write the full record. Give the figures before and after, the exact conditions of each change, the reason, the blind spot it opens and a review date with an owner. Show that every alert of concern survives. Record one easy exclusion that you **rejected**, and what it would have lost or hidden.

If you find a false positive that you cannot exclude safely, keep it and document it.

### Task 5: the coverage map

Write one line for each of your eight backlog rows, whether you built a detection or not. Give the systems or accounts that send the data, of those in scope, the last test, the level from 0 to 3, why it is not higher, and the next step. A test on a week of sample files is a test of the logic. Think about which level that supports.

### Task 6: the leadership report

Write one page of at most 350 words for Al Noor's leadership, from `leadership-page-template.txt`: the decision you need, what we can detect and what shows it, what we cannot, and what it would cost to change that. Every count of behaviours, alerts, systems or accounts comes from your own pack. Costs, days and dates are new on this page: mark each as an estimate or a proposal, or say which file it comes from.

End the page with **two programme metrics** from Lesson S10-L01 that leadership should follow. For each, give today's value as counts, or say that it cannot be measured yet and what is missing. Say how it could be gamed, and name the second number that would show it.

## What to submit

The Al Noor Health pack: backlog, data audit, five documented and tested detections (each given in SPL and in Sigma), a tuning record, a coverage map and a one-page leadership report.

**The form.** Fill in `pack-template.txt`, delete the lines that start with `#`, and paste the whole pack into the **Capstone deliverable** practical as one answer. You cannot attach files.

**The limit.** One answer holds at most **20,000 characters**, counting spaces and line ends. Text beyond that is lost, and you may see no warning. That is the only hard limit. Aim for **18,000**. The template gives each part a budget:

| Part | Characters, at most |
|---|---|
| 1. Backlog, with the title lines | 2,150 |
| 2. Data audit | 1,250 |
| 3. Five detections and one ADS document | 11,000 |
| 4. Tuning record | 700 |
| 5. Coverage map | 1,000 |
| 6. Leadership report | 1,900 |
| **Total** | **18,000** |

Write in notes. The budgets are a guide: a part that runs over loses no marks, as long as the whole pack fits. **A detection record of 1,900 to 2,100 characters is normal**, and about half of it is the SPL and the Sigma rule. The ADS document takes about 1,400. In ordinary short sentences, Part 3 can reach about 12,000, and the 2,000 characters between the target and the limit are there for that. To count, use a text editor or a word processor that shows characters with spaces, or put the text into cells and use `LEN`. Many tools leave out the line ends, so add one character for each line, about 300 in all.

**Your working files stay with you.** Keep your spreadsheets, scripts, full backlog and notes until you have your mark. They are not submitted and not marked, but you will want them if your instructor asks how you reached a count.

**Before you submit,** check that:

- every behaviour has the same name in every part;
- every exclusion has a reason and a blind spot;
- alerts that you could not settle are marked unsettled, with what you would check;
- at least one detection combines more than one event or more than one file;
- the pack says which SPL and Sigma you have not run or converted;
- after pasting, the last line in the box is END OF PACK.

Your instructor marks the pack on the published rubric, out of 100. The pass mark is 70. You need no particular choice of five behaviours to pass, or to earn full marks.

## If you have Splunk

This part is optional and earns no extra marks. Load the JSON lines files into the index `de101` with the source types `de101:anh_process`, `de101:anh_logon`, `de101:anh_signin`, `de101:anh_m365` and `de101:anh_cloudtrail`, and take `_time` from `timestamp_utc` as UTC. These names are the course's suggestion. Set the time range of your search to the week of the files. The course has not run any search for this lab in Splunk, so compare your results with a filter or a pivot.

## References

- MITRE, *ATT&CK Enterprise Matrix*, content v20.1 at the time of writing (Dec 2026): https://attack.mitre.org/matrices/enterprise/
- SigmaHQ, *Sigma Specification*, v2.1.0: https://github.com/SigmaHQ/sigma-specification
- Palantir, *Alerting and Detection Strategies Framework*: https://github.com/palantir/alerting-detection-strategy-framework
