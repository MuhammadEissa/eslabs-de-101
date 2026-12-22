# S01-L01 — What a detection engineer does

## Overview

You already work with detections every day: you triage what they raise, you close what they get wrong and you notice what they miss. Detection engineering is the work of owning those detections, from the first idea to the day one is switched off. This lesson defines the role, shows what a detection engineer produces, and places the role beside the four jobs it works with most closely: alert triage, threat hunting, incident response and SIEM engineering.

## Learning objectives

- **DE101-S01-O1** Describe what a detection engineer does and where the role sits beside triage, hunting, response and SIEM engineering

## 1. About this course

DE 101 is a professional-level course for people who already work in or near a SOC. It assumes you can read Windows and Linux logs, explain a basic attack chain and write a simple filter-and-count search in some SIEM. It does not explain what an alert is or how a SIEM stores events. It does define every detection engineering term the first time it uses it, because many of these words are used loosely at work and the course needs them to mean one thing.

The course follows one idea through ten sessions: a detection is a piece of engineering with a requirement, an input, a design, documentation, tests, a release and a maintenance plan. Session 01 sets out the role, the lifecycle and the quality bar. Sessions 02 and 03 turn threat knowledge into requirements and check that the data exists. Session 04 teaches detection logic in SPL, Splunk's Search Processing Language, and Session 05 expresses the same logic in Sigma, a vendor-neutral rule format, and manages it as code. Sessions 06 and 07 apply all of this to endpoint, identity, network and cloud data. Session 08 tests and tunes; Session 09 combines weak signals into stronger ones; Session 10 runs a detection programme and ends with a capstone for Al Noor Health, a fictional hospital group in Abu Dhabi.

Two points about how the course works:

- **Every lab and exercise is completed from the files provided, without a SIEM.** Each dataset comes as JSON lines and as a flat CSV of the same events, so a spreadsheet or a text editor is enough. Lessons still show SPL, and Labs 04 to 09 and the capstone have an optional section for learners who have their own Splunk. The marks never depend on whether you used it.
- **The course does not prepare you for a vendor or certification exam.** It teaches a method that works in any SIEM. Where a product feature appears, it is there to make the method concrete, not to teach the product.

The examples are set in two fictional organisations: **Gulf Meridian Bank**, a UAE bank whose SOC you will meet throughout this session, and Al Noor Health. Neither is a real organisation, and the people in them are invented.

## 2. From triaging alerts to owning them

Start with the words. A **detection** is a defined piece of logic that runs against security data to find a specific behaviour or condition, together with the information an analyst needs to act on what it finds: its purpose, its assumptions, its expected noise and its response. An **alert** is a single result raised by a detection for an analyst to review. The difference matters. When an analyst says "that alert is rubbish", they usually mean the detection is: it fired on the wrong thing, or it fired without telling them why it mattered.

**Detection engineering** is the discipline of designing, building, testing, documenting, releasing and maintaining detections so that the organisation reliably notices the attacker behaviour it cares about. A **detection engineer** is the person who does that work and is accountable for the quality of the detections they own.

**Detection content** is the collective name for an organisation's detections and the material that supports them, such as lookups, allow-lists, documentation and test data. When people talk about "content" in a SOC, this is usually what they mean.

The shift from analyst to engineer is a shift in what you are responsible for:

| | As a triage analyst | As a detection engineer |
|---|---|---|
| Unit of work | One alert | One detection, and every alert it will ever raise |
| Main question | "Is this alert malicious?" | "Will this detection fire when it should, stay quiet when it should, and tell the analyst what to do?" |
| Time horizon | Minutes to hours | Months to years, until the detection is retired |
| Evidence of good work | A correct, documented verdict | A detection with a stated goal, known blind spots, a measured false-positive rate and a passing test |
| What failure looks like | A missed or mis-closed alert | A detection that fires on everything, or silently on nothing |

The table uses words that recur in every session, so here is how this course uses them. A **true positive** is an alert raised on the activity the detection was built to find. A **false positive** is an alert raised on activity that is not what the detection was built to find, usually legitimate activity that happens to match the logic. A **blind spot** is a situation in which a detection will not fire even though the behaviour it targets is happening, because of missing data, an assumption in the logic or an evasion. **Tuning** is changing a detection after release, based on evidence from its alerts, to reduce false positives or close blind spots without losing the true positives it exists to catch, and an **exclusion** is a condition added to a detection so that it does not alert on specific, known-benign activity; it should have a narrow scope, a recorded reason and a review date. Lessons S01-L02 and S01-L04 develop each of these.

A useful way to see the change: a triage analyst works on the output of a detection, a detection engineer works on the detection itself. Both need to understand attacks and data. The engineer also needs to think about how the detection behaves across thousands of events it has not yet seen, including the events that look malicious but are not, and the malicious events that do not look the way the author expected.

### What a detection engineer produces

The output of detection engineering is not "a search". A search is one part of it. A detection that is ready to run in production at Gulf Meridian Bank has at least these parts:

1. **A requirement**: what behaviour should be noticed, on which systems, and why it matters to the bank.
2. **A data check**: which log source records that behaviour, whether it reaches the SIEM from every system in scope, and which fields the logic depends on.
3. **The logic**: the query or rule, with a stated assumption behind every threshold, time window and list.
4. **Documentation**: the goal, how the logic works, its blind spots, its expected false positives and the response an analyst should take.
5. **A test**: evidence that the logic fires on the behaviour it targets and does not fire on normal activity.
6. **An owner and a review date**: a named person who answers for it, and a date on which someone checks it still works and is still needed.

If any part is missing, the detection is not finished. It may still run, and it may even raise useful alerts, but nobody can say how well it works or what it misses. Lesson S01-L02 turns this list into a lifecycle.

## 3. What the work looks like in a week

Job titles vary. Some organisations call this work "use case development", "content engineering", "SIEM content" or "detection and response engineering". The activities are more consistent than the titles. Here is an illustrative week for Rana Saleh, the detection engineer in Gulf Meridian Bank's SOC. It is a composite written for this course, not a description of any real team.

- **Monday: backlog review.** Rana and the SOC lead go through the detection backlog, the prioritised list of detections the team intends to build or fix. A threat intelligence summary about attacks on regional banks has added two items. A post-incident review from last month has added a third: an attacker used a remote administration tool that no detection noticed.
- **Tuesday: data check.** Before writing anything for the remote administration tool, Rana checks whether endpoint process events from the bank's branch workstations actually reach the SIEM. They do for head office, but about a third of branch machines send nothing. She raises a request with the SIEM engineering team rather than writing a detection that would only see part of the estate.
- **Wednesday: logic and testing.** For a different backlog item, Rana writes and runs the logic against thirty days of historical data to see how often it would have fired, reads every result, and adjusts one threshold with a written reason.
- **Thursday: tuning from triage feedback.** The triage team has closed more than two hundred alerts from one detection as "known admin activity". Rana reads a sample, finds that almost all come from two named service accounts doing scheduled maintenance, and proposes a narrow exclusion for those accounts on those hosts, with a review date. She does not exclude the whole host group, which would also hide an attacker using those hosts.
- **Friday: review and release.** A colleague reviews Rana's new detection against the team checklist. It goes live in a monitored trial for two weeks before it starts paging anyone at night.

Three things stand out. First, writing logic is a minority of the week. Most of the effort goes into making sure the data is there, the logic is right, the noise is understood and the analyst knows what to do. Second, the work is fed by other teams: threat intelligence, incident response and triage all put items into the backlog. Third, the detection engineer is accountable for the detection's whole life, including the dull parts.

## 4. Where the role sits

Detection engineering sits among four neighbouring jobs. In a large SOC each may be a separate team; in a small one, the same three people may do all five. The roles are defined by the work, not by the job title, so it helps to be precise about each. The definitions below are this course's own; no standard we know of defines the five roles as a set, and teams draw the boundaries differently.

**Alert triage** is the first review of an alert to decide whether it needs further investigation, can be closed as benign, or should be escalated as an incident. The triage analyst works on single alerts against a time target, using the context the detection provides.

**Threat hunting** is a proactive, hypothesis-led search through existing data for attacker activity that current detections did not catch. A hunter starts from a question ("If an attacker were using stolen VPN credentials, what would we see?") and searches without waiting for an alert.

**Incident response** is the coordinated work of containing, investigating, eradicating and recovering from a confirmed security incident, and learning from it. The incident responder works on one incident at a time and needs evidence quickly.

**SIEM engineering** is the work of building and running the platform that collects, parses, stores and searches security data: onboarding log sources, keeping parsers and field extractions correct, managing storage and search performance, and keeping the platform healthy.

Detection engineering takes inputs from all four and gives outputs back to them:

| Neighbour | What it gives detection engineering | What detection engineering gives it |
|---|---|---|
| Alert triage | Verdicts and feedback on every alert: which were true, which were noise and why | Detections with context and a response, and tuning that reduces noise without hiding attacks |
| Threat hunting | Queries that found something, and hypotheses that proved useful; candidates for new detections | Coverage information: what is already detected, so hunts go where detections are not |
| Incident response | Post-incident findings: what the attacker did, and what was not noticed or noticed late | Earlier, clearer alerts, and detections for the techniques seen in real incidents |
| SIEM engineering | Data: new log sources, fixed parsers, consistent field names, health monitoring | Data requirements: which sources and fields the detections need, and how important each one is |

Two of these boundaries cause most confusion.

**Hunting and detection engineering** overlap because both write searches. The difference is what happens to the search afterwards. A hunt is run by a person, once or for a campaign, and the person reads the results. A detection runs on a schedule without a person, so it must be precise enough that its results are worth an analyst's time every time it fires. A good hunt often becomes a detection, but only after it has been tested, documented and tuned. Copying a hunting query into the scheduler unchanged is one of the commonest ways a noisy detection is born.

**SIEM engineering and detection engineering** overlap because both care about data. The SIEM engineer owns the pipe: whether events arrive, parse and are searchable. The detection engineer owns what the detections do with them. When a log source changes format and a detection goes quiet, both are involved: the SIEM engineer fixes the parsing, and the detection engineer should have noticed the silence. This is a **silent failure**: a detection that stops working, because its data stopped arriving, a field changed or the logic broke, without raising any error, so it appears healthy while detecting nothing. Lessons S01-L02 and S01-L05 return to it.

### When one person does several jobs

In a small SOC, one analyst may triage in the morning, hunt in the afternoon and write a detection on Friday. That is normal and workable, as long as the person knows which job they are doing at the time. The risk is that each job's standards slip into the others. A triage analyst under time pressure tunes a detection by excluding whatever made the alert noisy today; a hunter promotes a query to production without testing it. The safeguard is simple: when you change a detection, you follow the detection engineering process, whatever your job title is that day.

## 5. Where the role came from, and how frameworks describe it

Detection engineering is younger as a named job than the work itself. Kyle Bailey's Detection Engineering Maturity Matrix, first published in 2021, opens with the observation that "Detection engineering has long been a function of the incident response team", and that it has since become a dedicated and more clearly defined role in many security operations teams. The matrix is a self-assessment that describes the people, process, technology and detection content of a detection function at three levels (Defined, Managed, Optimized). Session 10 uses maturity models properly; for now, the point is that the role grew out of responders writing alerts for what they had seen, and became a job of its own as organisations realised that alerts need an owner.

Workforce frameworks have not yet caught up with the title. The **NICE Framework**, the United States National Institute of Standards and Technology (NIST) framework that describes cybersecurity work as work roles with tasks, knowledge and skills, is at Components v2.2.0 (April 2026) at the time of writing (Dec 2026). It has no work role named for detection engineering, and no work role description in v2.2.0 contains the word "detect". This course maps detection engineering to the nearest roles:

| NICE work role (v2.2.0) | NIST description | How it relates |
|---|---|---|
| PD-WRL-001 Defensive Cybersecurity | "Responsible for analyzing data collected from various cybersecurity defense tools to mitigate risks." | The primary mapping: detection engineering is analysis of defence data, turned into durable logic |
| PD-WRL-006 Threat Analysis | "Responsible for collecting, processing, analyzing, and disseminating cybersecurity threat assessments." | Related: the source of many detection requirements |
| PD-WRL-003 Incident Response | "Responsible for investigating, analyzing, and responding to network cybersecurity incidents." | Related: the role detection engineering grew out of, and a major customer of its output |

The mapping is the course's own judgement, not a NIST statement. It is useful when you write a job description, plan training or explain the role to a manager who uses the NICE Framework.

## 6. What makes the role hard

Three tensions run through the whole course. Naming them now helps you recognise them later.

**Sensitivity against noise.** Every detection trades the chance of missing an attack against the cost of raising alerts on normal activity. Make the logic broad and you catch more variations of the attack, and more administrators. Make it narrow and the analysts thank you, until the attacker changes one detail. There is no setting that removes the trade-off; there is only a choice you can explain. Lesson S01-L05 gives the vocabulary for that choice.

**What you can see against what you need to see.** A detection can only find what the data records. If command-line logging is off on a server, no detection can see a malicious command line on that server, however clever the logic. Detection engineers spend a surprising amount of time on data, and Session 03 is devoted to it.

**Building new against keeping the old working.** New detections are visible and rewarding. Checking that last year's detections still fire after a log source changed is invisible until it fails. A detection engineer is judged as much by the second as by the first.

A short Gulf Meridian Bank example ties these together. The SOC lead, Karim Nassar, asks Rana for "a detection for ransomware". Rana does not start writing a search. She asks: which ransomware behaviour, on which systems, seen in which data, with what response? Is the aim to catch the encryption itself, by which time damage is done, or the earlier steps, such as an attacker stopping backup services or deleting shadow copies? Does the bank's endpoint data record service changes on file servers? What should the analyst do at 03:00 when it fires? By the end of the conversation, "a detection for ransomware" has become three precise requirements, one of which cannot be built until a logging gap is fixed. That conversation is detection engineering as much as the logic that follows.

## Knowledge check

1. A threat hunter at Gulf Meridian Bank finds a query that surfaced real attacker activity during a hunt. She asks for it to be scheduled every fifteen minutes as a detection, unchanged. What should happen first, and why?

Answer: It should go through the detection engineering process first: a stated requirement, a data check, testing against normal activity to measure its noise, documentation with blind spots and a response, and review. A hunting query is read by the person who ran it; a scheduled detection raises alerts for analysts who did not write it, so it must be precise and explained.

2. A log source changes format after an upgrade and a detection stops raising alerts. Which role fixes the parsing, and which role should have noticed that the detection went quiet?

Answer: SIEM engineering fixes the parsing, because it owns collection and field extraction. The detection engineer who owns the detection should have noticed the silence, because a detection's owner is accountable for it continuing to work.

3. Why does the course map detection engineering to the NICE work role PD-WRL-001 Defensive Cybersecurity rather than to a detection engineering role?

Answer: Because NICE Framework Components v2.2.0 has no detection engineering work role. Defensive Cybersecurity, described as analysing data from cybersecurity defence tools to mitigate risks, is the nearest fit. The mapping is the course's judgement, not NIST's.

## Key terms

- **Alert** — A single result raised by a detection for an analyst to review.
- **Alert triage** — The first review of an alert to decide whether it needs further investigation, can be closed as benign, or should be escalated as an incident.
- **Blind spot** — A situation in which a detection will not fire even though the behaviour it targets is happening, because of missing data, an assumption in the logic or an evasion.
- **Detection** — A defined piece of logic that runs against security data to find a specific behaviour or condition, together with the information an analyst needs to act on what it finds: purpose, assumptions, expected noise and response.
- **Detection backlog** — The prioritised list of detections a team intends to build, fix or review.
- **Detection content** — An organisation's detections and the material that supports them, such as lookups, allow-lists, documentation and test data.
- **Detection engineer** — The person who designs, builds, tests, documents, releases and maintains detections and is accountable for the quality of the detections they own.
- **Detection engineering** — The discipline of designing, building, testing, documenting, releasing and maintaining detections so that the organisation reliably notices the attacker behaviour it cares about.
- **Exclusion** — A condition added to a detection so that it does not alert on specific, known-benign activity; it should have a narrow scope, a recorded reason and a review date.
- **False positive** — An alert raised on activity that is not what the detection was built to find, usually legitimate activity that happens to match the logic.
- **Incident response** — The coordinated work of containing, investigating, eradicating and recovering from a confirmed security incident, and learning from it.
- **NICE Framework** — NIST's framework that describes cybersecurity work as work roles with tasks, knowledge and skills; Components v2.2.0 (April 2026) at the time of writing.
- **SIEM engineering** — The work of building and running the platform that collects, parses, stores and searches security data, including onboarding log sources and keeping field extractions correct.
- **Sigma** — A vendor-neutral, open format for writing detection rules that can be converted into the query language of many SIEMs.
- **Silent failure** — A detection that stops working, because its data stopped arriving, a field changed or the logic broke, without raising any error, so it appears healthy while detecting nothing.
- **SPL (Search Processing Language)** — The query language of Splunk.
- **Threat hunting** — A proactive, hypothesis-led search through existing data for attacker activity that current detections did not catch.
- **True positive** — An alert raised on the activity the detection was built to find.
- **Tuning** — Changing a detection after release, based on evidence from its alerts, to reduce false positives or close blind spots without losing the true positives it exists to catch.

## Summary

- A detection is logic plus the information needed to act on it; an alert is one result of a detection. Detection engineering owns the detection, triage owns the alert.
- A finished detection has a requirement, a data check, logic with stated assumptions, documentation, a test, an owner and a review date.
- Detection engineering takes feedback from triage, findings from hunting and incident response, and data from SIEM engineering, and gives each something back.
- NICE Framework v2.2.0 has no detection engineering work role; the course maps it to PD-WRL-001 Defensive Cybersecurity, with Threat Analysis and Incident Response as related roles.
- **Practical takeaway:** when someone asks you for "a detection for X", answer with questions first: which behaviour, on which systems, in which data, with what response.

## References

- *NICE Framework Current Versions* (Components v2.2.0, 2026), National Institute of Standards and Technology: https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center/nice-framework-current-versions
- *NICE Framework work role: Defensive Cybersecurity* (v2.2.0), CISA National Initiative for Cybersecurity Careers and Studies: https://niccs.cisa.gov/workforce-development/nice-framework/work-roles/defensive-cybersecurity
- Kyle Bailey, *Detection Engineering Maturity Matrix*, 2021, updated 2022: https://detectionengineering.io
- *Sigma specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification
