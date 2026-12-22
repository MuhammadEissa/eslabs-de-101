# S10-L02 — Maturity Models and a Twelve-Month Roadmap

## Overview

A maturity model gives a team an outside view of how it works, and a sensible order for improving. This lesson introduces two published models for detection engineering, shows how to assess a team against one with evidence, and turns the result into a twelve-month roadmap that a small team could really finish.

## Learning objectives

By the end of this lesson you will be able to:

- **DE101-S10-O2** Assess maturity against a published detection engineering maturity model and set a 12-month roadmap.

## 1. What a maturity model is for

A **maturity model** is a published description of how a kind of work develops, in named steps from improvised to well run, against which a team can compare itself. The metrics of Lesson S10-L01 ask what the programme achieves. A maturity model asks how it works, and so whether last quarter's result is likely to happen again.

It is good for three things:

- **Finding what you do not see.** Every team is used to its own habits. A list written by somebody else asks about the things nobody in the room has mentioned.
- **Choosing an order.** Some improvements depend on others. Automatic tests need rules in version control. Measuring precision needs a counting rule. A model puts the foundations first.
- **Talking to people outside the team.** "We have no version control for our rules, and a published model puts that at the bottom" is easier to discuss than "we need to work better".

It is bad for three others. It does not tell you whether you would detect an intruder: a tidy team can run well-documented rules for the wrong threats. It is not a certificate, and nobody outside will check your score. And it is a poor way to compare two organisations, because each assesses itself in its own way.

## 2. Two published models

### The Detection Engineering Behavior Maturity Model

Elastic Security Labs published the **Detection Engineering Behavior Maturity Model (DEBMM)** on 6 September 2024, written by Mika Ayenson, Terrance DeJesus and Samir Bousseaden. It is the model this course uses. Its scope is stated on the page: the discussion "is focused on search-based detection rules typically used in SIEM". That fits this course well, and it also means that the model does not judge your triage, your endpoint product or your machine learning.

The model has two dimensions, and people often mix them up. The first is a **tier**: how advanced the kind of work is. There are five:

| Tier | Name | What this tier adds, in the course's own words |
|---|---|---|
| 0 | Foundation | A standard way to write and keep rules, a plan for them, and threat modelling |
| 1 | Basic | A baseline of rules for the main threats, managed as a set, with good data, regular threat reviews and tests before release |
| 2 | Intermediate | Continuous tuning, written gaps, and internal testing of the rules that are running |
| 3 | Advanced | Looking for what was missed, validation by outsiders, and cover for advanced techniques |
| 4 | Expert | Hunting that feeds the rules, and a high degree of automation |

Each tier is made of **criteria**, the separate practices you assess. Tier 2, for example, has three: tuning and reducing false positives, documenting gaps, and internal testing.

The second dimension is the **level** at which you carry out one criterion. There are five again: Initial, Repeatable, Defined, Managed and Optimized. For each level the page describes both the state of the rules and the activity that keeps them that way, often with a percentage. So a full statement names all three: "Tier 0, structured approach to rules, level Repeatable".

Elastic says that the tiers build on each other, but does not insist on a strict order. The page notes that it is "possible, and sometimes necessary, to attempt the behaviors of a higher tier in addition to the behaviors of your current tier." It also warns that "rushing through the maturity model without proper budget and staff can lead to burnout and worsen the situation." Keep that second sentence for the roadmap.

### The Detection Engineering Maturity Matrix

You have met the older one since Session 01. Kyle Bailey's Detection Engineering Maturity Matrix was published in April 2021 and last updated in September 2022. It is a single table with three levels, Defined, Managed and Optimized, across four categories: People, Process, Technology and Detection. It has rows for leadership support, for the make-up of the team and for what an alert is like for the person who receives it, so it looks beyond the rules themselves. Its page now carries a note from the author that it "needs to be updated to include AI".

Elastic names Bailey's matrix as the model most closely related to its own, and says that the DEBMM builds on it.

**A trap for anyone who uses both.** The two share level names and use them differently. In Bailey's matrix, *Defined* is the **lowest** of three levels: the column under it includes no backlog and little maintenance. In the DEBMM, *Defined* is the **middle** of five and describes a standard process that is followed. "We are at Defined" is a poor result in one model and a decent one in the other. Always name the model beside the level.

Neither page states a licence, so this course describes the models and links to them, and does not copy their tables. Read the originals before you assess. They are free, and each takes about an hour or less.

## 3. How to assess honestly

An assessment is worth its evidence. Seven rules keep it useful:

1. **Fix the scope first.** Assess one set of rules: all the detections in the SIEM, or only the cloud ones. The model itself allows a ruleset to be split into categories such as one cloud provider.
2. **Ask for evidence, not opinion.** For each criterion, write down the record that shows the level: a repository, a test record, a meeting note, a count. If the team was asked and has no record, give the lower level.
3. **Judge the whole set, not the newest rule.** Four beautiful new rules do not make 140 old ones documented.
4. **Write "not known" when you do not know.** Use it when nobody has been asked yet, because a record may still exist. It is a finding, and usually a cheap one to fix: somebody has to count.
5. **Two people assess separately, then compare.** Talk about the criteria where you differ by a level or more. The conversation is often worth more than the score.
6. **Do not average.** A team at Managed for version control and Initial for testing is not "Defined on average". It has a strong wall next to an open door. Report each criterion, and let the weakest foundation lead the plan.
7. **Treat the page's percentages as a guide.** Elastic says that each organisation needs "to define the ideal for its specific context". They are one team's suggestions, not a measured standard.

The seventh deserves an example, because the percentages can mislead. One level of the tuning criterion is described by how far the false positive rate fell over recent quarters. A team that has already tuned well has little left to remove, and would score badly for its own success. The gaps criterion counts how many gaps are documented and communicated, so an honest team with a long list scores above one that claims to have none. That is right, but only if you read it as a sign of honesty and not as a target to reach.

Lesson S10-L01's question belongs here too: how could I raise this score without improving detection? Writing documents that nobody reads would do it. So would testing only the easy rules. A maturity level is one more programme number, and it can be gamed like the rest.

## 4. A worked assessment

Here is part of an assessment of Gulf Meridian Bank, using only what this course has told you. It covers four criteria. A real one would cover them all.

**Tier 0: structured approach to rule development and management.** *Evidence.* When Rana Saleh joined, fewer than 20 of 140 scheduled detections were documented. That is at most 19 of 140, or 13.6 per cent. New rules follow an ADS document, a metadata policy and a review checklist (Session 05). *Judgement.* For this criterion the page describes level Repeatable with the words "less than 20% of rules have complete documentation". The new process is far better than that, but it covers a handful of rules. The set as a whole is **Repeatable**. The next level needs a standard process with half or more of the rules aligned to it.

**Tier 1: managing and maintaining rulesets.** *Evidence.* SOC lead Karim Nassar has decided that every detection moves into the repository `gmb-detections`, and that nothing enters without review. The course does not say how many of the 140 have moved. *Judgement.* **Not known, and countable in ten minutes.** The decision points towards a high level. The level depends on the count. Writing "Managed" here because the plan is good would be the commonest mistake in any assessment.

**Tier 2: testing and validation, internal.** *Evidence.* GMB-DET-027 was tested on 2 October 2026. The administrative tool detection, GMB-DET-062, had a production test on 4 January 2027. GMB-DET-012 has never fired since it was created in October 2025, and its record holds no test. *Judgement.* A few tests, some recent, and at least one detection with none. By rule 2, GMB-DET-012 counts as untested. Nobody has counted the tests of the other detections yet, so the level is a range: **Initial to Repeatable**. The count of tested rules is again the missing fact.

**Tier 3: external validation.** *Evidence.* One red team exercise, from 1 to 17 December 2026, and a penetration test, known only from four alerts of GMB-DET-031 that analysts closed as "pentest" (Lesson S01-L04). The course gives no report or findings for the test. *Judgement.* For level Repeatable the page describes "1 external validation exercise per year, such as a red team exercise or third-party assessment". The bank has that. To claim more, it would have to show what the penetration test covered, and most of the findings from both closed within a quarter. **Repeatable.**

| Criterion | Level | Confidence | Next fact needed |
|---|---|---|---|
| Structured approach (Tier 0) | Repeatable | High | None |
| Managing rulesets (Tier 1) | Not known | Low | How many of the 140 are in the repository |
| Internal testing (Tier 2) | Initial to Repeatable | Medium | How many rules have a test record, with dates |
| External validation (Tier 3) | Repeatable | High | How many of the exercise's findings are closed |

What does it say? The bank did something from Tier 3, a red team exercise, while Tier 0 is still unfinished. Under the model that is allowed, and the exercise was useful. But the plan should not begin with a second exercise. It should begin with 121 or more undocumented detections and two counts that nobody has made.

Notice also what an assessor did not write: "the bank is at Tier 1". One word for the whole programme hides everything that matters in the table.

## 5. From assessment to roadmap

A **roadmap** is a dated plan of outcomes, in order, each with an owner, what it depends on and the evidence that will show it is done. A list of projects without those is a wish list.

### Work out the capacity first

Most roadmaps fail on arithmetic. Say how much time there is before you say what will be done.

Suppose, for this example, that the bank's detection engineer can keep 20 working days a quarter for improving the programme, beside building and tuning detections. That is the course's assumption, and not a fact about the bank. Suppose too that documenting one old detection takes 1.5 hours. Then 121 detections take 181.5 hours, which is almost 23 working days of eight hours: more than a whole quarter for one line of the plan.

So the order matters. Review first and retire what is dead (Lesson S10-L03 shows how), and then document what remains. Every detection retired before it is documented saves an hour and a half. A team that starts to document at number one and goes on to number 140 pays full price for rules it will remove in the summer.

### Choose few outcomes

Four habits produce a plan that survives:

- **Foundations before showpieces.** Finish the weakest low-tier criterion first, unless a threat says otherwise.
- **Outcomes, not activities.** "Every P1 detection has a valid test record" can be checked. "Improve testing" cannot.
- **One big outcome a quarter, two at most.** Incidents, leave and audits take the rest.
- **Something visible early.** The first quarter needs a result that people outside the team can see, or the second will not be funded.

### An example

This is a draft written for this lesson. Nothing in it has been approved at the bank, and the owners are the course's suggestion, given as roles.

| Quarter | Outcome | Owner | Evidence that it is done | Depends on |
|---|---|---|---|---|
| 1 | Every detection has a named owner, or is retired; the two missing counts are made | SOC lead | Register with no empty owner field; retirement records | Shift leads and system owners answering |
| 2 | Every remaining detection is in the repository; every P1 detection has an ADS document | Detection engineer | The repository matches the SIEM in the monthly comparison | Quarter 1 |
| 3 | Every P1 detection has a test record less than six months old; health checks run on every source they use | Detection engineer | Test records; one check for each source, made to fire once on purpose | Quarter 2; a test account and approval |
| 4 | Findings of the December exercise are closed or on the backlog with a reason; second assessment with the same evidence rules | SOC lead | Findings list with states; the two assessments side by side | Red team's report |

Then add the two lines that most roadmaps leave out:

- **What we will not do this year, and what that means.** For example: "No machine learning, and no hunting programme. Cover for advanced techniques will not improve this year."
- **What would change the plan.** For example: "A new P1 requirement from an incident goes first, and the Quarter 3 outcome moves to Quarter 4."

Put the cost beside each outcome in days, data and money, as Lesson S10-L05 explains. A plan whose cost is hidden will be approved quickly and then blamed on you.

### Check the plan against the metrics

Finally, connect the roadmap to the four metrics of Lesson S10-L01. The quarter 3 outcome should move validated coverage. The retirements of quarter 1 should reduce analyst hours. If a line of the plan would move none of the four, ask why it is there. There may be a good answer, such as an audit requirement, but it should be written down.

## 6. Keep the assessment alive

Repeat the assessment once a year with the same scope, the same evidence rules and, if you can, the same two people. A change in who assesses can move a score by a level with no change in the work.

Expect some levels to fall. The team shrinks, a new cloud platform arrives with no detections, a test expires. Elastic's page says as much: "Organizations may experience fluctuations in their maturity level depending on the frequency and accuracy of assessments." A fall that you report yourself, with its cause, builds more trust than four years of steady progress that nobody believes.

Do not aim for the top. The highest level of most criteria assumes automation that a team of three neither needs nor can maintain. Decide for each criterion which level is **enough for you**, write the reason, and stop there. A small hospital group that is honestly at Defined for documentation, testing and gaps is in better shape than a large company with an expensive claim to be Expert.

Models change too, so note the date of the version you used. Both pages are living web pages: read them again before each assessment.

## Knowledge check

1. A hotel group's report says: "Our detection function is now at Defined." Why can you not tell whether that is good, and what would you ask?

Answer: Two published models use the word for different steps. In Bailey's matrix Defined is the lowest of three levels; in the DEBMM it is the third of five. Ask which model was used, for which criterion, for which set of rules, and what evidence supports it.

2. An assessor gives a team Managed for documentation because its five newest rules are excellent. The other 85 have no documents. What rule was broken, and what would you write?

Answer: Judge the whole set, not the newest rules. Five of 90 is 5.6 per cent. The level must describe the ruleset as it is, near the bottom, with a note that the new process is sound and what share it covers.

3. A roadmap for a two-person team lists eleven projects for the first quarter. Name two things to do before anyone discusses the projects themselves.

Answer: Work out how many days the two people really have after operations, and estimate each project in days. Then keep one or two outcomes that finish the weakest foundation and can be shown to be done, and list what will not be done and what that means.

## Key terms

- **Maturity model** — A published description of how a kind of work develops, in named steps from improvised to well run, against which a team can compare itself.
- **Detection Engineering Behavior Maturity Model (DEBMM)** — Elastic Security Labs' model of September 2024, with five tiers of practice and five levels at which each practice is carried out.
- **Detection Engineering Maturity Matrix** — Kyle Bailey's model of 2021, updated in 2022, with three levels across people, process, technology and detection.
- **Criterion** — One separate practice that a maturity model asks you to assess, such as internal testing.
- **Roadmap** — A dated plan of outcomes, in order, each with an owner, what it depends on and the evidence that will show it is done.

## Summary

- A maturity model describes how a team works. It does not show whether an intruder would be detected.
- The DEBMM has five tiers of practice, and five levels for each criterion. Bailey's older matrix has three levels, and the word Defined means different things in the two.
- Assess the whole ruleset with evidence, write "not known" where nobody has been asked yet, and report each criterion instead of an average.
- Start the roadmap with capacity. Choose one or two checkable outcomes a quarter, foundations first, and say what will not be done.
- **Practical takeaway:** this week, make the two counts that nearly every team lacks: how many of your detections have a named owner, and how many have a test record from the last six months.

## References

- Elastic Security Labs (M. Ayenson, T. DeJesus, S. Bousseaden), *Elastic releases the Detection Engineering Behavior Maturity Model*, 6 September 2024: https://www.elastic.co/security-labs/elastic-releases-debmm
- Kyle Bailey, *Detection Engineering Maturity Matrix*, 2021, updated 2022: https://detectionengineering.io
