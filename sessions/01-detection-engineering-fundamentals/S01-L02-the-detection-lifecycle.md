# S01-L02 — The detection lifecycle

## Overview

Most bad detections are not badly written. They were never given a clear requirement, never checked against the data, never tested, or never looked at again after release. A lifecycle is the defence against all four. This lesson walks through the eight stages this course uses, from requirement to retirement, with the question each stage answers and the evidence it leaves behind, so that you can tell at a glance which stage an unhealthy detection skipped.

## Learning objectives

- **DE101-S01-O2** Explain the detection lifecycle: requirement, data, logic, documentation, test, release, tune, retire

## 1. Why detections need a lifecycle

Palantir's Incident Response Team published its Alerting and Detection Strategy (ADS) framework in 2017 after a familiar experience. Its README describes "a lack of rigor around the creation, development, and implementation of an alert", which "led to sub-optimal alerts going to production without documentation or peer-review". Over time some of those alerts "gained a reputation of being low-quality, which led to fatigue, alerting apathy" and extra engineering effort. The **Alerting and Detection Strategy (ADS) framework** is Palantir's open documentation template for detections, with nine sections that must be completed before a detection goes into production. Session 05 teaches it in full.

Kyle Bailey's Detection Engineering Maturity Matrix describes the same problem from the other side. At its lowest level, a detection function has no defined workflow, "No backlog or prioritization of known gaps", and "Little or no active maintenance or monitoring of existing detection."

Both point at the same cure: treat a detection as something with a life, and decide in advance what has to be true before it moves from one stage to the next. The **detection lifecycle** is the sequence of stages a detection passes through from the first statement of need to its retirement, each with a defined output. This course uses eight stages:

1. Requirement
2. Data
3. Logic
4. Documentation
5. Test
6. Release
7. Tune
8. Retire

This eight-stage list is the course's own model. Other teams draw the lifecycle with more stages, fewer stages or different names, and no standard defines one correct version. What matters is not the number of boxes but that each stage has a question, an output and someone who checks the output before the detection moves on.

## 2. The lifecycle at a glance

```text
  1 REQUIREMENT --> 2 DATA --> 3 LOGIC --> 4 DOCUMENTATION --> 5 TEST --> 6 RELEASE
        ^              ^          ^                                          |
        |              |          |                                          v
        |              +----------+------ 7 TUNE <------- alerts and feedback
        |                                    |
        +---- new or changed threat          v
                                         8 RETIRE (when no longer needed or no longer able to work)
```

*Course diagram.* The arrows back from Tune matter as much as the forward ones. Tuning often sends a detection back to its logic, sometimes back to its data, and occasionally reveals that the requirement itself was wrong.

| Stage | Question it answers | Output | Gate before moving on |
|---|---|---|---|
| 1 Requirement | What behaviour must we notice, where, and why? | A written requirement with scope and expected response | The SOC lead agrees it is worth building and has a priority |
| 2 Data | Does our data record that behaviour, from every system in scope? | A data check: source, fields, coverage, gaps | The data exists, or a logging change is raised and the requirement waits |
| 3 Logic | What exactly do we search for? | The query or rule, with an assumption for every constant | It runs, and its results on historical data have been read |
| 4 Documentation | Can someone else triage and maintain this? | Goal, strategy, blind spots, false positives, response | A reviewer who did not write it understands it |
| 5 Test | Does it fire on the behaviour and stay quiet on normal activity? | Recorded test results that someone else can repeat | True-positive test passes; expected noise is measured |
| 6 Release | How does it reach production safely? | A reviewed change, a trial period, a rollback plan | Review approved; trial results acceptable |
| 7 Tune | Is it still working, and is its noise justified? | Recorded exclusions with scope, reason and review date | Each change is tested and does not remove true positives |
| 8 Retire | Is it still needed, and can it still work? | A retirement record with the reason | The owner and SOC lead agree; coverage impact is recorded |

The rest of this lesson takes each stage in turn, using one running example from Gulf Meridian Bank.

## 3. Requirement and data

### Stage 1: requirement

A **detection requirement** is a written statement of the behaviour a detection must notice, the systems it covers, the data it needs and the response expected when it fires. It is written before any logic, in plain language, so that people who will never read the query can agree with it.

At Gulf Meridian Bank, a post-incident review found that an attacker had installed a Windows service on a file server to keep access after a reboot. Nothing alerted. The detection engineer, Rana Saleh, writes this requirement:

> Notice when a new Windows service is installed on any Gulf Meridian Bank server and the service's program file is outside the Windows directory and the Program Files directories. Scope: all Windows servers, head office and data centre. Data needed: Windows service installation events from those servers. Expected response: the triage analyst confirms with the server owner whether the installation was a planned change; if not, escalate to incident response within 30 minutes.

Notice what it contains and what it leaves out. It names a behaviour, not a tool: it does not say "detect the attacker's tool", which would stop working the moment the attacker renamed the file. It sets a scope the bank can check. It says what happens next, which forces a conversation with the triage team before anything is built. It names the data it needs in general terms (service installation events), but not a product, a query or a field name; those belong to later stages.

The requirement also gets a priority. Session 02 teaches how to score priority from threat relevance, impact, data availability and effort. For now, note that a requirement without a priority competes with everything else in the backlog and usually loses.

### Stage 2: data

A requirement is a promise you can only keep if the data records the behaviour. The **data source** is the system or log that records the activity a detection needs, such as a Windows event log, an endpoint agent, a proxy or a cloud audit log. The data stage answers four questions:

1. **Which source records the behaviour?** For service installation, Microsoft documents Windows Security event 4697, "A service was installed in the system". Its fields include `ServiceName`, `ServiceFileName`, `ServiceType`, `ServiceStartType`, `ServiceAccount` and `SubjectUserName`.
2. **Is it switched on?** Microsoft lists event 4697 under the audit subcategory Audit Security System Extension, a policy setting that, in Microsoft's description, "determines if audit events related to security system extensions are generated", and recommends Success auditing for it on domain controllers, member servers and workstations. A server whose audit policy does not enable that subcategory does not generate the event, and no detection can see it.
3. **Does it reach the SIEM from every system in scope?** Rana checks how many Windows servers sent any 4697 event in the last 30 days, and compares that with the bank's server inventory.
4. **Are the fields there and correct?** She checks that `ServiceFileName` is populated and parsed as a single field, not split at a space in the path.

Rana finds that the data centre servers send 4697 events but about forty head office servers, built from an older image, do not have the audit subcategory enabled. She has three honest options: build the detection for the data centre now and record head office as a blind spot; raise a logging change and wait; or do both. She does both, and writes the gap into the requirement so that nobody believes head office is covered. Session 03 teaches how to write that logging change request.

A **blind spot** is a situation in which a detection will not fire even though the behaviour it targets is happening, because of missing data, an assumption in the logic or an evasion. The data stage is where most blind spots are first found, and the cheapest place to find them.

## 4. Logic and documentation

### Stage 3: logic

**Detection logic** is the query or rule that selects the events a detection should alert on. At this stage the requirement is translated into precise conditions against real field names. Rana's logic, in words:

- select Windows Security events with event ID 4697;
- where `ServiceFileName` does not begin with the Windows directory or either Program Files directory;
- for hosts in the bank's server list;
- report the host, `ServiceName`, `ServiceFileName`, `ServiceAccount` and `SubjectUserName`.

Each constant has an assumption she writes down:

- **The directory list** assumes that legitimate software at the bank installs services from the Windows or Program Files directories. Rana checks that by reading every 4697 event from the last 90 days. She finds one exception: the backup agent installs its service from a folder on the D: drive. That becomes a documented exclusion, scoped to that exact path, rather than a reason to widen the directory list.
- **The server list** assumes the asset inventory is current. If it is not, new servers are a blind spot. She notes it.

Before moving on, she runs the logic against the last 30 days and reads every result. It returns four events, three of which are the backup agent before her exclusion, and one a software deployment that the change calendar confirms. That is the expected noise: low, explained and with a known response. Session 04 teaches how to write this logic in SPL, and Session 05 how to express it in Sigma.

### Stage 4: documentation

**Detection documentation** is the written record that lets someone other than the author understand, triage and maintain a detection: at least its goal, how it works, its blind spots, its expected false positives and the response. It is written now, while the reasoning is fresh, not after release when the author has moved on.

The test of good documentation is simple: could a triage analyst who has never seen the detection decide what to do with an alert at 03:00 using only what is written? For Rana's detection that means stating, in a few lines each:

- **Goal:** notice persistence through a new Windows service on servers.
- **How it works:** event 4697 where the service program is outside the standard directories.
- **Blind spots:** head office servers without the audit subcategory; services installed from inside the Windows directory; services created by modifying an existing service rather than installing a new one; servers missing from the inventory.
- **False positives:** planned software installs from non-standard paths; check the change calendar.
- **Response:** confirm with the server owner; escalate within 30 minutes if not a planned change.

Writing the blind spots down is the most important line. An undocumented blind spot becomes an unknown gap; a documented one becomes a backlog item. The ADS framework, taught in Session 05, gives this a fuller structure with nine sections.

## 5. Test and release

### Stage 5: test

**Detection testing** is running a detection against known activity to show that it fires when the targeted behaviour occurs and does not fire on normal activity, and recording the result so that it can be repeated. Reading 30 days of history in stage 3 tells you about noise. It does not prove the detection fires on an attack, because there may have been no attack in those 30 days.

Rana runs a test on a lab server: she installs a harmless service whose program file sits in a temporary folder, in the way the attacker did. She records what she did, the time, the host, and whether the detection fired. It does. She also installs a service from Program Files and confirms it does not fire. Both results go into the detection's record, so that anyone can rerun the same test after a future change.

Two kinds of test are worth separating early, because Session 08 builds on them. Testing the **rule** asks whether the logic is correct for the events it sees. Testing the **pipeline** asks whether the events reach the logic at all, from the systems that matter. A rule can pass every test in the lab and still see nothing in production because the production servers do not send the event.

### Stage 6: release

**Release** is the controlled move of a detection into production: review by someone other than the author, a monitored trial period, and a plan for rolling it back. At Gulf Meridian Bank, release has three steps:

1. **Review.** A colleague checks the detection against the team's checklist: requirement linked, constants explained, blind spots and false positives written, test recorded.
2. **Trial.** The detection runs for two weeks, raising alerts into a review queue that the detection engineer reads, not into the analysts' main queue. If it is noisier than expected, it goes back to stage 3 before anyone is paged.
3. **Production.** After the trial, it raises alerts for the triage team at its agreed severity. The change is recorded with its date, so that if alert volume jumps or the SIEM slows down, everyone can see what changed.

A **rollback** is the step that returns the system to its previous state if a release causes harm; for a detection, usually disabling it or restoring the previous version. Planning it before release, not during an incident, is the point. Session 05 covers release in a detection-as-code workflow.

## 6. Tune and retire

### Stage 7: tune

**Tuning** is changing a detection after release, based on evidence from its alerts, to reduce false positives or close blind spots without losing the true positives it exists to catch. It is the longest stage of a detection's life and the one most often done badly, because the pressure to tune comes from tired analysts and the easiest change is the widest exclusion.

An **exclusion** is a condition added to a detection so that it does not alert on specific, known-benign activity. A good exclusion has three properties:

- **A narrow scope.** Exclude the backup agent's exact service path on the hosts where it runs, not every service on those hosts, and not the whole D: drive.
- **A recorded reason.** "Backup agent service, confirmed with the infrastructure team on 2 December 2026."
- **A review date.** Software changes; an exclusion that was right last year may now hide an attacker who has learned to use the same path.

Tuning is also how blind spots get closed. Once the head office logging change is done, the detection's scope is widened and the blind spot removed from its documentation. If an incident later shows that attackers modified an existing service rather than installing a new one, that is a new requirement, and the cycle starts again at stage 1.

Tuning includes noticing when a detection goes quiet. A detection that raised one or two alerts a month and then raises none for two months has either become perfect or stopped working. The second is more likely. A **silent failure** is a detection that stops working, because its data stopped arriving, a field changed or the logic broke, without raising any error, so it appears healthy while detecting nothing. The tune stage includes checking for it. Session 08 teaches health checks that catch it automatically.

### Stage 8: retire

**Retirement** is the deliberate removal of a detection from production, with a recorded reason, because it is no longer needed, no longer able to work, or replaced by a better one. Teams that never retire anything end up with hundreds of detections nobody understands, some of which have not fired in years.

Good reasons to retire a detection:

- **The threat or the system has gone.** The detection watched a remote access product the bank decommissioned last year.
- **It has been replaced.** A newer, broader detection catches everything this one does and more. Keeping both doubles the alerts for every true positive.
- **It can no longer work and will not be fixed.** Its data source has been switched off for good.

Bad reasons to retire a detection:

- **"It never fires."** A detection for a rare, serious behaviour should rarely fire. Check that it still works with a test before deciding it is useless.
- **"It is too noisy."** That is a tuning problem first. Retire only if tuning cannot make it useful.

Retirement is recorded like any other change: the date, the reason, who agreed, and what coverage is lost. If the retired detection was the only one covering a behaviour, the gap goes on the backlog.

## Knowledge check

1. A Gulf Meridian Bank detection for new Windows services raised two or three alerts a month for a year, and none in the last ten weeks. The triage lead says "Good, it means nobody is installing anything odd." What should the detection's owner check, and at which stage of the lifecycle does this belong?

Answer: The owner should check whether the detection is still receiving data: whether servers are still sending the event, whether the fields still parse, and whether a test still makes it fire. A sudden drop to zero is a possible silent failure. This belongs to the tune stage, which includes checking that a released detection still works.

2. An analyst proposes to stop a noisy detection firing by excluding every alert from the host group "IT-Admin-Servers". Why is that a weak exclusion, and what would a better one look like?

Answer: Its scope is far too wide: it hides every future alert from those hosts, including an attacker who uses them. A better exclusion names the specific benign activity (for example one service path, or one service account doing one scheduled job), records the reason, and sets a review date.

3. Why does the lifecycle put a data stage before the logic stage, rather than writing the logic and then seeing what it finds?

Answer: Because logic can only find what the data records. Checking the data first shows whether the behaviour is logged, switched on and collected from every system in scope. It finds blind spots before effort goes into logic, and stops a detection being released that cannot see part of its scope.

## Key terms

- **Alerting and Detection Strategy (ADS) framework** — Palantir's open documentation template for detections, with nine sections that must be completed before a detection goes into production.
- **Blind spot** — A situation in which a detection will not fire even though the behaviour it targets is happening, because of missing data, an assumption in the logic or an evasion.
- **Data source** — The system or log that records the activity a detection needs, such as a Windows event log, an endpoint agent, a proxy or a cloud audit log.
- **Detection documentation** — The written record that lets someone other than the author understand, triage and maintain a detection: at least its goal, how it works, its blind spots, its expected false positives and the response.
- **Detection lifecycle** — The sequence of stages a detection passes through from the first statement of need to its retirement, each with a defined output; this course uses requirement, data, logic, documentation, test, release, tune and retire.
- **Detection logic** — The query or rule that selects the events a detection should alert on.
- **Detection requirement** — A written statement of the behaviour a detection must notice, the systems it covers, the data it needs and the response expected when it fires.
- **Detection testing** — Running a detection against known activity to show that it fires on the targeted behaviour and not on normal activity, and recording the result so it can be repeated.
- **Exclusion** — A condition added to a detection so that it does not alert on specific, known-benign activity; it should have a narrow scope, a recorded reason and a review date.
- **Release** — The controlled move of a detection into production: review by someone other than the author, a monitored trial period and a rollback plan.
- **Retirement** — The deliberate removal of a detection from production, with a recorded reason, because it is no longer needed, no longer able to work, or replaced.
- **Rollback** — The step that returns a system to its previous state if a release causes harm; for a detection, usually disabling it or restoring the previous version.
- **Silent failure** — A detection that stops working, because its data stopped arriving, a field changed or the logic broke, without raising any error, so it appears healthy while detecting nothing.
- **Tuning** — Changing a detection after release, based on evidence from its alerts, to reduce false positives or close blind spots without losing the true positives it exists to catch.

## Summary

- The course's lifecycle has eight stages: requirement, data, logic, documentation, test, release, tune and retire. Each has a question, an output and a gate.
- Requirements name a behaviour, a scope, the data needed and a response, never a product, a query or a field name. The data stage checks the behaviour is logged, enabled, collected and parsed before any logic is written.
- Documentation and testing are part of building the detection, not extras after it. Release includes review, a trial period and a rollback plan.
- Tuning is evidence-based and narrow, and includes checking for silent failure. Retirement is a recorded decision, not neglect.
- **Practical takeaway:** when a detection misbehaves, ask which stage it skipped. Noisy detections usually skipped testing or were tuned badly; silent ones were never checked after release; confusing ones were never documented.

## References

- *Alerting and Detection Strategy Framework*, 2017, Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework
- Kyle Bailey, *Detection Engineering Maturity Matrix*, 2021, updated 2022: https://detectionengineering.io
- *Audit Security System Extension*, Microsoft Learn (Windows security auditing reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-system-extension
- *4697(S): A service was installed in the system*, Microsoft Learn (Windows security auditing reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697
