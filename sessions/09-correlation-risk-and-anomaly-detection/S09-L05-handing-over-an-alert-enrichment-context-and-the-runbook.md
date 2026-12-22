# S09-L05 — Handing over an alert: enrichment, context and the runbook

## Overview

A detection is finished only when somebody who did not write it can act on its alert at three in the morning. This lesson covers the last step of the work: what an alert must carry, how to add context without hiding what is missing, and how to write a triage runbook whose steps lead to a decision. It also shows two pieces of ordinary advice that can close a real case by mistake.

## Learning objectives

- **DE101-S09-O5** Hand over an alert an analyst can act on: enrichment, context, and a triage runbook

## 1. The alert is a handover

A **handover** passes a piece of work from one person to another, together with what the second person needs to continue. An alert is exactly that. You, the engineer, know why the detection exists, what it assumes and what usually sets it off. The analyst sees one line in a queue. Whatever you do not hand over, they must work out again, every time, under pressure.

Look at two versions of the same alert.

> **Version 1.** Anomalous download activity detected. User: ops.user. Severity: medium.

> **Version 2.** ops.user downloaded 164 files from SharePoint and OneDrive on Wednesday 20 January. Normal for this user: 13 a day, never more than 15 in nine working days. Limit: 31. Operations department, standard account, assigned workstation known. Runbook: "Unusual number of downloads".

The logic behind the two is the same. With the first, the analyst starts by finding out what "anomalous" means. With the second, they start with the question that matters: why did this person need 164 files?

A useful test is to give the alert alone to a colleague, with no explanation, and ask them three questions. What happened? Why does it matter? What would you do first? Where they hesitate, something is missing.

For a risk alert (Lesson S09-L02) this matters even more. The analyst receives a conclusion, "this score is high", built from several alerts that they have not seen. If the alert does not carry the parts, the first twenty minutes go into finding them.

## 2. What an alert must carry

Lesson S04-L04 introduced triage fields. Here is the fuller list, arranged by the question each item answers.

| Question | What the alert carries | Common mistake |
|---|---|---|
| Who or what? | The user or host, and which of the two it is | A user name with no way to tell a person from a service account |
| What was seen? | The values that met the condition, and the condition itself | "Threshold exceeded", with neither number |
| When? | First and last event, in UTC and in local time | The time the search ran, instead of the time of the event |
| How sure are we? | The limit, the history or the score, and the parts of the score | A bare score |
| How important is it? | Department, type of account, privileged or not, how critical the host is | Importance mixed into the severity, so nobody can tell which one changed |
| Where do I look next? | The identifiers of every contributing event, and the names of the sources | A link that opens an empty search |
| What do I do? | The name of the runbook | A link to a folder of documents |

Two of these deserve a comment.

**Show both times.** Events are recorded in UTC and people live in local time. In the Gulf, 21:00 UTC on Monday is 01:00 on Tuesday. An analyst who converts by hand at the end of a night shift will sometimes convert the wrong way.

**Keep severity and importance apart.** Severity says how urgent the behaviour is. The importance of the user or host is context. If you mix them into one number too early, the analyst cannot see whether the alert is high because something serious happened, or because it happened to somebody senior.

There is a limit in the other direction too. An alert with sixty fields is as hard to read as one with three. Put first what is needed for the first decision, and leave the rest one click away.

## 3. Enrichment: adding context safely

**Enrichment** means adding context to an alert, either when the detection runs or afterwards. You have used lookups for this since Session 04: an identity lookup adds the department and the account type, and an asset lookup adds the owner and the importance of a host.

| When to add it | Good for | Weakness |
|---|---|---|
| When the detection runs | Facts that should be frozen as they were at that time: the user's department, the history, the limit | The search is slower, and the fact may already be out of date in the lookup |
| When the analyst opens the alert | Facts that change quickly: is the account still active, is the host online, are there new alerts? | It depends on another system being available at that moment |

Whichever you choose, four rules keep enrichment honest.

1. **Missing must look missing.** If the lookup has no row for a user, the alert must say "not found in the identity list". An empty field looks like "nothing special", and an account that nobody has listed is one of the more interesting kinds.
2. **Say how old it is.** A list exported once a quarter does not know about the person who joined last week. Put the date of the list in the documentation and refresh it on a schedule.
3. **Say whose opinion it is.** A column called `criticality` may hold a business rating, a project's own ranking or an old guess. In the lab, for example, the context file has a `criticality` column that is the risk trial's own ranking of hosts. It is not the asset rating used in Session 02, and the two can differ for the same desk. The risk rule in the lab does not use it.
4. **Never let enrichment decide silently.** "Skip it if the user is in IT" is not context. It is an exclusion, and it belongs in the logic, where Session 08 taught you to scope it, record it and review it.

## 4. The anatomy of a runbook

A **triage runbook** is a short set of written steps that takes an analyst from an alert to a decision. "Short" is part of the definition. If it does not fit on two pages, it will not be read at the moment it is needed.

A heading line gives its title, owner, version and review date. Seven parts follow:

1. **Purpose.** One sentence: what behaviour this alert is about, and what it is not.
2. **What the alert carries**, and what each number means.
3. **First steps**, in order, with the cheapest and most decisive first.
4. **Questions for each kind of evidence:** what to ask, and in which source to look.
5. **Decisions:** when to escalate now, who may contain and how, and when it may be closed.
6. **What to record.**
7. **If another alert arrives** for the same user or host: normally it joins the open case, and the runbook says so.

### A step is a question with consequences

The most common weakness in a runbook is a step that sounds like an instruction and contains no way forward. Compare:

| Weak step | Useful step |
|---|---|
| Check whether the logon is suspicious | Ask the person's line manager by phone whether they were working at that time. Yes, and the manager can say why: go to step 4. No, or nobody knows: escalate |
| Investigate the destination | Search the proxy log for every request from this host to the destination in the last 7 days. First contact today: find out what was sent. Regular contact: ask the department what it uses the site for |
| Look at the process | Find the program's path and file hash on the host. Known to the software team, and the hash matches: note it and continue. Otherwise: treat the program as unknown and escalate |

Each useful step names a **question**, a **place to look**, and **what to do with each answer**. If two different answers lead to the same next step, the question is not needed for the decision, and you can remove it.

### Order

Put first the check that is quick and can change the whole decision. A phone call to the person takes two minutes and may settle the matter. A review of a week of proxy traffic takes an hour. Put last the work that is only needed for the report.

For a risk alert there are two extra steps at the very start. See whether a user and their own workstation were raised together, and join them into one investigation. Then **read all the contributing alerts in time order** before you study any one of them. Reading them detection by detection hides the story.

## 5. A worked runbook

Here is a complete example, for the download detection of Lesson S09-L03.

**Unusual number of downloads** (owner: detection engineering; version 1; review in three months)

**Purpose.** One account downloaded far more files in a day than it normally does. This may be an account in the wrong hands, or a person collecting files they should not take. It may also be a new task. The alert does not tell these apart.

**The alert carries** the user, the department, the day, the number of downloads, the user's own median and limit, and the row's identifier.

**First steps**

1. Open the audit log for this user and day. Which sites and folders did the files come from? *One project or team folder:* note it and continue. *Many unrelated folders, or folders of other departments:* go to "Escalate now".
2. Which addresses and which client were used? *The usual workstation and office address:* continue. *An address never seen for this user:* go to "Escalate now".
3. Did the downloads follow a change, such as a new role, a leaver's handover or a migration? Ask the line manager by phone. *Yes, and the folders match that task:* go to step 4. *No, or the manager does not know:* phone the user. *The user did it and gives a work reason:* ask the manager or the owner of the files to confirm that reason, then go to step 4; if nobody confirms it, escalate. *The user did not do it, or cannot be reached within an hour:* escalate.
4. Where did the files go next? Look for large uploads in the proxy log, new external sharing links and removable media in the hours that followed. *None found:* it may be closed under the rule below. *Any found:* escalate.

**Escalate now** if any one of these is true: the user says it was not them; the address or the device is unknown; the files came from places the job does not need; the files left the bank.

**Containment.** Suspending the account or its sessions is done by the identity team, on the shift lead's decision.

**Close** only when the folders, the address and the reason have each been checked and agree with each other.

**Record** the verdict, who confirmed the reason and how, and whether the limit or the peer group should change.

**If another alert arrives** for this user while the case is open, add it to the case and repeat step 4.

Read it again as an analyst who has never seen the detection. Every step can be done with something that exists, and every step says what happens next.

## 6. Four traps

### "Others have it too"

A runbook often says: compare with colleagues. It is good advice for choosing the next question, and dangerous advice for closing an alert.

Imagine that an unfamiliar program starts on a workstation. You search for its name and find it on a dozen other desks. It must be a normal roll-out, so you close the alert. But an attacker who wants to be overlooked will use a name that everybody already has, and an attacker who takes over a computer may use the software that is already there. The search has shown that the **program is common**. It has not shown that **this start of it**, on this computer, at this hour, was the user's own doing.

So write the step with its limit: *Compare with colleagues to understand what the program or the destination normally is. Do not close on this step. A common name, a common destination or a common tool clears nobody.* The limit is not theory. In a real case, the attacker's steps and the innocent ones may match on every name in the alert.

What would clear it? Something tied to this person, this computer and this time: a change record that names them, a file hash that matches the approved release, or the person's own confirmation on the phone.

### Asking the wrong person

If the account may be in someone else's hands, a chat message or an email to that account asks the intruder. Use the phone number in the staff directory, or walk to the desk. Do not use a number given in a reply from the account.

### An explanation for part of it

A risk alert contains a VPN sign-in from abroad and a new forwarding rule in the same person's mailbox. An approved travel request explains the sign-in. It is tempting to say "she is travelling" and close everything, although the request says nothing about the mailbox. **A risk alert may be closed as harmless only when every contributing alert has an explanation that has been checked.** If one is not explained, the case is open.

### Containing too quickly, or too slowly

Containment protects the organisation and also interrupts somebody's work. The runbook must say who may order it.

At Gulf Meridian Bank there are two different rules, and both are right. When a detection finds a specific, confirmed behaviour, its documented response may let the triage analyst isolate a workstation at once, as in the requirement records of Session 02. A risk alert is different. It is an accumulation of alerts, not a confirmed behaviour. So for a risk alert, isolating a host (by the responders, through the EDR console) and disabling an account (by the identity team) both need the **shift lead's agreement**. Write the name of the role and a telephone number, not only "get approval".

## 7. Testing the runbook, and learning from it

**Test it like a rule.** Take three past alerts: one real, one harmless and one unclear. Ask an analyst who did not write the runbook to work through each, using only the runbook and the alert. Time it. Every question they have to ask you is a missing line. If all three end in "close", or all three in "escalate", the steps are not separating anything.

**Send the results back.** Closing notes are the best source of tuning ideas that a SOC has. The bank's trial of risk-based alerting, which you will use in the lab, gives two examples of what those notes reveal.

- GMB-DET-062 reports an administrative tool started by someone outside IT. On 11 January 2027, after the detection's two-week trial had ended, remote desktop access to a shared server, until then limited to IT and a few other teams, was opened to every member of staff approved for remote working. Many people who are not in IT now start that tool as part of an ordinary day. On 14 January the help desk published a note that asks staff to open Event Viewer and read out an error code; Event Viewer runs inside another of the tools that the detection watches. The detection has not become wrong. The environment moved. This is **drift** after the detection's trial, and it does not mean that the trial was done badly.
- GMB-DET-063 reports scheduled tasks that run from outside the three folders where the bank installs software. From 13 January 2027, after this detection's trial had ended too (its trial days were 29 December 2026 to 11 January 2027, and the decision to release it came on 12 January), the desktop team deployed a new release of one program and four new add-ons, as per-user and machine-wide installers that run from other folders. They had a recorded exception to the approved-folders standard. The exception is legitimate, and it weakens the assumption that the detection's list of folders rests on: on these computers, a program outside the folders can now be the bank's own.

Neither cause explains every alert of its detection. A known change tells you why there are more alerts, not that the one in front of you is harmless.

In both cases the analyst's note should lead to a decision by the detection's owner: exclude narrowly with a reason and a review date, change the logic, or accept the noise and let risk scoring absorb it. Doing nothing is also a decision, but it is one that the analysts pay for.

**Give it an owner and a date.** A runbook that names a team that no longer exists is worse than none, because it is trusted. Review it when the detection changes, when a source or a contact changes, and at least as often as the detection itself.

## Knowledge check

1. A runbook for "new forwarding rule in a mailbox" contains the step: "Email the user and ask whether they created the rule. If they say yes, close." Find two faults and rewrite the step.

Answer: Whoever controls the mailbox can answer the email, and a yes alone is not checked against anything. Rewrite: phone the user on the number in the staff directory and ask who the forwarding address belongs to. If they did not create it, or the address is not one the business can explain, escalate. If they did, check that forwarding is allowed before closing.

2. An alert shows an empty "account owner" field. The analyst takes it to mean that the account is unimportant. What should the detection have done?

Answer: Shown that the lookup found nothing, for example "owner: not found in the identity list". A missing row can mean a new, forgotten or unauthorised account, which makes it more interesting and not less. The empty value should lead to a step in the runbook.

3. You test a new runbook with three past alerts, and all three end in "escalate", including one that was a planned change. What do you change?

Answer: Add or improve the step that recognises a planned change: where the change records are, what must match (the person, the system and the time), and what still has to be checked afterwards. A runbook whose steps cannot separate a known harmless case from a real one is not helping with the decision.

## Key terms

- **Context** — The information added to an alert, beyond the matching events, that an analyst needs to judge it, such as who owns the account and how critical the system is.
- **Drift** — A change in the data or the environment, gradual or simply not announced to the detection's owner, that makes a baseline, a model or a rule fit less well than when it was built.
- **Enrichment** — Adding context to an alert, either when the detection runs or afterwards.
- **Handover** — Passing work to another person together with what they need to continue it without asking.
- **Severity** — The urgency a detection assigns to an alert, which decides how quickly and by whom it is handled.
- **Triage runbook** — A short set of written steps that takes an analyst from an alert to a decision, saying what to ask, where to look and what each answer leads to.

## Summary

- An alert is a handover. It must say who, what, when, how sure, how important, where to look next and what to do.
- Enrichment must show what is missing, how old it is and whose opinion it holds, and it must never decide silently.
- A runbook step is a question, a place to look, and a next action for each answer. Quick and decisive checks come first.
- Comparing with colleagues shows that something is common. It never clears a case. Every contributing alert needs its own checked explanation.
- **Practical takeaway:** give your runbook and one past alert to somebody who has never seen the detection, and say nothing. What they ask you is what is missing.

## References

This lesson describes the course's own method and the fictional bank's own rules; it makes no claim about a product. For the techniques behind the bank's four detections, see:

- *Remote Services: Remote Desktop Protocol* (T1021.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1021/001/
- *Scheduled Task/Job: Scheduled Task* (T1053.005), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1053/005/
- *Data from Cloud Storage* (T1530), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1530/
