# S02-L04 — Prioritising the detection backlog

## Overview

Two threat reports can yield thirty candidate requirements, and a detection team may build four or five well in a quarter. Something has to decide which come first, and if nothing is written down, the decision is made by whoever shouts loudest or by whichever item looks easiest. This lesson gives the course's method for prioritising a detection backlog by four factors (threat relevance, impact, data availability and effort), shows how to score with reasons that someone else can check, and practises re-prioritising when the facts change.

## Learning objectives

- **DE101-S02-O4** Prioritise a backlog by threat relevance, impact, data availability and effort

## 1. Why the backlog needs an explicit order

Session 01 defined the **detection backlog** as the prioritised list of detections a team intends to build, fix or review. The important word is *prioritised*. Kyle Bailey's Detection Engineering Maturity Matrix describes the lowest level of a detection function as one with "No backlog or prioritization of known gaps". Many SOCs have a backlog; fewer have a priority order that anyone could explain.

An unprioritised backlog fails in predictable ways:

- **The easiest items get built.** They are quick, they make the numbers look good, and they are often the least important.
- **The newest items get built.** Whatever the latest report or the latest incident raised jumps the queue, whether or not it matters more than what was already waiting.
- **Items with missing data are forgotten.** A requirement that cannot be built until a logging change is made drops to the bottom and stays there, even if it is the most important thing on the list.
- **Nobody can say no.** Without a stated order, every new request is equally urgent, and the team cannot explain why it is not doing something.

A written priority, with reasons, fixes all four. It also gives the SOC lead something to defend upwards: "we are building these five this quarter, for these reasons, and these are the risks we are carrying meanwhile".

## 2. The four factors

The course scores each requirement on four factors, each from 1 to 3. The factors come from this session's objective; the scale, the anchors below and the formula in section 3 are **the course's own scheme**, not a published standard. Teams use many other schemes. What matters is that the factors are stated, each value has a reason, and the result can be challenged.

### Threat relevance

**Threat relevance** is how likely it is that the behaviour will be used against this organisation, judged from current threat reporting and from whether the organisation runs the systems the behaviour targets, in the way that was attacked.

| Score | Anchor |
|---|---|
| 3 | Reported recently against organisations like ours (our sector or region), and we run the targeted system in the way it was attacked, with nothing that clearly reduces our exposure |
| 2 | Reported, and we run the system, but something reduces our exposure (a control the report says was missing is in place here, or the system is not exposed in the way the attack needed), or the evidence is weak (one victim, old, or second-hand) |
| 1 | We do not run the targeted system, or the behaviour is not in current reporting about organisations like ours |

The second half of the anchor is what most teams leave out. A behaviour reported against every bank in the region is not relevant to a bank that does not run the targeted product. A behaviour that succeeded because an account had no MFA is less relevant where MFA is in place, and more relevant where the same kind of account still has none.

### Impact

**Impact** is how much harm the organisation would suffer if the behaviour succeeded unnoticed, judged from the criticality of the systems in scope and from how directly the behaviour leads to the attacker's goal.

| Score | Anchor |
|---|---|
| 3 | On an asset group rated Critical, the behaviour directly enables the attacker's main goal (fraud, data theft, destruction, or the loss of recovery or of the ability to see), or gives an outsider authenticated access to the internal network or staff accounts |
| 2 | On an asset group rated High, or an enabling step (credential theft, persistence, movement) towards a Critical one |
| 1 | On Medium or lower assets only, or an early or reconnaissance step whose harm is indirect |

Use the organisation's own criticality ratings, from the asset inventory, rather than your feeling about which systems matter. If the ratings are wrong, raise it, but do not quietly score around them.

### Data availability

**Data availability** is whether the data the requirement needs is collected today, from the whole scope, with the facts the logic depends on.

| Score | Anchor |
|---|---|
| 3 | Collected today from the whole scope, with the facts the logic needs |
| 2 | Collected from part of the scope, or collected but missing a fact or enrichment the logic needs, or its health is in doubt after a recent change |
| 1 | Not collected: a logging change is needed first |

This factor is judged from the asset inventory and the requirement's data line, not from the full data check, which Session 03 teaches. Expect to revise it after that check.

### Effort

**Effort** is how much work the detection will take to build, test and tune to an acceptable level of noise. It is scored so that *less* effort gives a *higher* number.

| Score | Anchor |
|---|---|
| 3 | A single-event condition with a short, stable allow-list |
| 2 | A threshold, a sequence or a baseline, or a few lookups that already exist |
| 1 | Needs new enrichment or reference data that does not exist yet, or heavy tuning against routine legitimate use |

## 3. The score

The priority score combines the four factors:

> **Priority score = 2 × threat relevance + 2 × impact + data availability + effort**

Scores run from 6 to 18. Relevance and impact count double because they decide whether a requirement matters at all; data availability and effort decide how soon it can be done. The course groups scores into three bands:

| Band | Score | Meaning |
|---|---|---|
| P1 | 15 to 18 | Build this quarter, or raise the logging change now so that it can be built |
| P2 | 11 to 14 | Build next, once the P1 items are done or blocked |
| P3 | 6 to 10 | Keep in the backlog; review when the threat picture or the data changes |

Four rules go with the formula.

**Check existing coverage before you score.** If a current detection already meets the requirement, across the whole scope, with a test and a monitored data source, the requirement is not new work: record it as covered and move on. If a detection exists but covers only part of the behaviour or part of the scope, write the requirement for the gap, and score the gap. Lesson S02-L05 shows how to judge whether existing coverage is real.

**A low data score is not a reason to forget a requirement.** A requirement can be P1 with a data availability of 1. That means "raise the logging change now", not "build it later". The data factor lowers the score enough to let buildable work go first, but not enough to bury something that matters.

**Break ties deliberately.** When two requirements have the same score, put first the one with the higher sum of relevance and impact; if that is also equal, put first the one with the higher data availability, because it can be built sooner. Write the tie-break down.

**Give a reason for every value.** "Relevance 3" is not a reason. "Relevance 3: report A, paragraph 5, three banks in the region last quarter; we run the same mail service" is. The reason is what lets the SOC lead, a reviewer or your successor check the score, and what tells you when to change it.

## 4. Scoring a backlog: worked example

Al Noor Health's detection engineer has four requirements from the October 2026 sector note (Lessons S02-L02 and S02-L03). The hospital group's asset inventory rates clinical workstations High and finance and procurement workstations Medium; the EDR agent reports from all workstations, but registry change data reaches the SIEM from only about half of them; file reads are not recorded; email gateway logs are collected, but without the attachment type.

| Requirement | Relevance | Impact | Data | Effort | Score | Band |
|---|---|---|---|---|---|---|
| ANH-REQ-010 Spreadsheet application starts PowerShell with an encoded command | 3 | 2 | 3 | 2 | 15 | P1 |
| ANH-REQ-012 New program in a profile folder set to start at logon | 3 | 2 | 2 | 2 | 14 | P2 |
| ANH-REQ-013 Browser password store read by a program that is not a browser | 3 | 2 | 1 | 2 | 13 | P2 |
| ANH-REQ-011 External email with a spreadsheet attachment to finance or procurement | 3 | 1 | 2 | 1 | 11 | P2 |

The reasons, as the engineer recorded them:

- **ANH-REQ-010.** Relevance 3: two hospital groups in the region, October 2026, the same office software and the same kind of workstation as ours. Impact 2: the step that gets code running on workstations, rated High (clinical) and Medium (finance); it enables everything after it. Data 3: process creation with parent and command line from all workstations. Effort 2: some administration scripts start PowerShell with encoded commands, so it needs a baseline and an allow-list. Score 15.
- **ANH-REQ-012.** Relevance 3 and impact 2, as above; persistence is an enabling step. Data 2: registry changes reach the SIEM from about half the workstations. Effort 2: a two-event sequence; software installers create Run key entries, so it needs an allow-list. Score 14.
- **ANH-REQ-013.** Relevance 3 and impact 2. Data 1: file reads are not recorded, so a logging change is needed first. Effort 2. Score 13. Raise the logging question now, because the score is close to the P1 line and the logging change will take time.
- **ANH-REQ-011.** Relevance 3. Impact 1: email delivery is the earliest step, and most such emails are genuine invoices. Data 2: gateway logs are collected but without the attachment type. Effort 1: finance receives hundreds of genuine spreadsheet invoices a week, so tuning would be heavy. Score 11.

Two things in this table are worth noticing. First, every item has the same relevance, because they all come from the same report about the same kind of organisation; within one report, the other three factors do most of the ordering. Second, the item at the bottom is the one most people would build first, because "phishing" is what the report's headline was about. The score puts it last for stated reasons: it fires on normal business, and later steps in the same intrusion can be seen more cleanly.

Within P2, ANH-REQ-012 and ANH-REQ-013 are close. A reviewer who thinks registry data from half the workstations is too little to be useful might score ANH-REQ-012's data as 1 and bring the two level. That is a legitimate disagreement, and the written reasons make it a short conversation rather than a long one.

## 5. Using the score well

A scoring scheme is a tool for a conversation, not a replacement for one. Five habits keep it honest.

**Score the requirement, not the technique.** Two requirements under the same ATT&CK technique can have very different scores: one on Critical systems with good data, one on Medium systems with none. Popularity of a technique in public reporting is not, on its own, relevance to you.

**Do not let effort lead.** Effort carries the least weight in the formula for a reason. A backlog ordered by effort produces many quick detections and leaves the hard, important ones untouched. A cheap item can still be done early when it is nearly tied with others; that is what the tie-break and the bands are for.

**Separate the score from the build order.** The score says what matters most. The build order also depends on who is available, what is blocked by a logging change and what can share work. It is fine to build a P2 item while a P1 item waits for its data, as long as the P1 item's logging change has been raised.

**Re-score when the evidence changes.** A new report, a new data source onboarded, a control added or removed, a detection that turns out not to work: each changes one factor. Record the change and the date. A backlog scored once and never again is a list of last quarter's opinions.

**Watch for gaming.** If everyone learns that impact 3 gets their request built, everything becomes impact 3. The anchors are there to stop that: impact is tied to the asset inventory's ratings, relevance to the report and the systems you run, data to what is collected. A reason that does not cite evidence should be challenged.

### When the factors disagree

Most real disagreements are about one factor, and the reasons make them visible. Typical ones:

- *"Relevance should be lower: our system is not the product the report names."* Check the report. If it names a product you do not run, the anchor gives 1. If it does not name the product, 2 or 3 is defensible, depending on whether your system is exposed in the same way.
- *"Data should be 3: the logs are in the SIEM."* Check that they come from the whole scope and carry the facts the logic needs. A source that arrives from a third of the scope scores 2.
- *"Effort should be 3: it is only one event."* Check how often the event happens legitimately. One event that legitimate administration produces a thousand times a day is effort 1, whatever the logic looks like.

## Case

Gulf Meridian Bank's SOC lead, Karim Nassar, reviewed part of the detection backlog in October 2026. Five items from that review are below, with the factor values agreed at the time. The bank's asset inventory rates the card management system Critical, the cloud tenant administration accounts Critical, branch workstations Medium and data centre servers High.

| Item | Behaviour (short) | Relevance | Impact | Data | Effort | Score |
|---|---|---|---|---|---|---|
| GMB-REQ-031 | New local administrator account created on a branch workstation | 2 | 1 | 2 | 3 | 11 |
| GMB-REQ-034 | Removable drive on a teller workstation receives many files in a short time | 1 | 2 | 1 | 2 | 9 |
| GMB-REQ-036 | One card operations account changes the limits on many cards within an hour | 2 | 3 | 3 | 2 | 15 |
| GMB-REQ-039 | Data centre servers send DNS queries with very long, random-looking names | 1 | 2 | 1 | 1 | 8 |
| GMB-REQ-040 | An administrator role is granted to an account in the bank's cloud tenant | 2 | 3 | 1 | 3 | 14 |

This week three things changed:

- The regional threat-sharing group issued a flash report: two banks in the region lost card funds after card limits were raised overnight from a compromised card operations account, followed by cash withdrawals abroad within hours.
- The cloud tenant's administrative audit log was onboarded to the SIEM yesterday, from every subscription the bank owns.
- Branch IT confirmed that a policy now blocks all removable storage on teller workstations, with exceptions approved for two named workstations per branch.

Karim can fund two new builds this quarter.

1. Re-score the items affected by the three changes. For each, say which factor changed, its new value, and the evidence you are relying on.
2. Which two items would you recommend Karim funds, and what would you tell him about the risk carried by the items he does not fund?
3. An analyst proposes deleting GMB-REQ-039 from the backlog because it has the lowest score. What would you check, and what would you recommend instead?

## Knowledge check

1. A requirement scores relevance 3, impact 3, data availability 1 and effort 2. What is its score and band, and what should the team do this week?

Answer: 2 × 3 + 2 × 3 + 1 + 2 = 15, band P1. The data is not collected, so the team cannot build it yet: it should raise the logging change now, so that the requirement can be built as soon as the data arrives, and build buildable work meanwhile.

2. Two requirements both score 15. One has relevance 3 and impact 3 with data 1 and effort 2; the other has relevance 3 and impact 2 with data 3 and effort 2. Which goes first under the course's tie-break, and why?

Answer: The first, because the tie-break puts the higher sum of relevance and impact first (6 against 5). Data availability is used only if that sum is also equal. In practice the second may be built while the first waits for its logging change, but the first is the higher priority.

3. Why is effort given the lowest weight in the formula?

Answer: Because ordering a backlog by effort fills it with quick, cheap detections and leaves the important, harder ones unbuilt. Effort decides how soon something can be done, not whether it matters; the bands and the tie-break let a cheap item go early when it is close to the others.

## Key terms

- **Data availability** — A prioritisation factor: whether the data a requirement needs is collected today from the whole scope, with the facts the logic depends on (course scale 1 to 3).
- **Effort** — A prioritisation factor: how much work a detection will take to build, test and tune; scored so that less effort gives a higher number (course scale 1 to 3).
- **Impact** — A prioritisation factor: how much harm the organisation would suffer if the behaviour succeeded unnoticed, judged from asset criticality and how directly the behaviour leads to the attacker's goal (course scale 1 to 3).
- **Priority band** — The course's grouping of priority scores: P1 (15 to 18), P2 (11 to 14) and P3 (6 to 10).
- **Priority score** — The course's combined priority for a requirement: 2 × threat relevance + 2 × impact + data availability + effort, from 6 to 18.
- **Threat relevance** — A prioritisation factor: how likely the behaviour is to be used against the organisation, judged from current reporting and from whether it runs the targeted systems in the way that was attacked (course scale 1 to 3).

## Summary

- A backlog without a stated order gets built by ease, novelty or volume; a written priority with reasons can be explained, defended and changed.
- The course scores four factors from 1 to 3 (threat relevance, impact, data availability, effort) with stated anchors, and combines them as 2R + 2I + D + E, from 6 to 18, in bands P1, P2 and P3. The scheme is the course's own.
- Check existing coverage first and score only the gap; a low data score means "raise the logging change now", not "forget it"; break ties by relevance plus impact, then data.
- Every value needs a reason that cites evidence: the report paragraph, the inventory rating, the data collected. Re-score when the evidence changes.
- **Practical takeaway:** prioritise with written reasons, so that a disagreement becomes a check of one factor's evidence rather than an argument about the whole list.

## References

- Kyle Bailey, *Detection Engineering Maturity Matrix*, 2021, updated 2022: https://detectionengineering.io
- *Get Started* ("How should I not use ATT&CK?"), MITRE ATT&CK: https://attack.mitre.org/resources/
