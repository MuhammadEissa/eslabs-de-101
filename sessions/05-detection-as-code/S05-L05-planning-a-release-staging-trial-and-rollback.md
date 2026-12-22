# S05-L05 — Planning a release: staging, trial and rollback

## Overview

A reviewed rule that passes every check can still flood the triage queue on its first morning, slow the SIEM down, or fire on nothing because production data differs from the test events. Release is the stage that finds out safely. This lesson turns Session 01's three release steps into a plan you can write before a change is merged: where the detection runs first, what is measured during its trial, when it is allowed into production, and exactly how it is taken back out if something goes wrong.

## Learning objectives

- **DE101-S05-O5** Plan a release: staging, a monitored trial period, rollback

## 1. Release in the lifecycle

Session 01 defined **release** as the controlled move of a detection into production: review by someone other than the author, a monitored trial period and a rollback plan. At Gulf Meridian Bank it has three steps: a colleague reviews the detection against the team's checklist; the detection runs for two weeks, raising alerts into a review queue that the detection engineer reads, not into the analysts' main queue; and after the trial it raises alerts for the triage team at its agreed severity, with the change recorded and dated. The gate out of the stage is "review approved; trial results acceptable".

Lessons S05-L03 and S05-L04 covered the review and the checks. This lesson covers what happens after the merge, and the plan that governs it. The scheme below, with its names, measures and exit criteria, is this course's own. It follows Session 01's lifecycle; it is not taken from a published standard, and teams use many variations.

A **release plan** is a short written plan, agreed before a change is merged, that says where the new or changed detection will run first, what will be measured during its trial and for how long, the criteria for moving it into production, the conditions that trigger a rollback, and how the rollback is done and by whom. In the bank's repository it is written in the pull request's description, so the reviewer approves the plan together with the change.

The plan has to exist before the merge because every decision in it is easier to make calmly. During a flood of alerts at 08:00, nobody should be working out which version to go back to.

## 2. Staging

**Staging**, as this course uses the word for detections, is running a new or changed detection on production data with its results sent somewhere only the detection engineering team sees, so that it can be measured without paging the triage team. At the bank that is the review queue from Session 01.

Staging is different from the checks of Lesson S05-L04, and from testing on sample events, in one way that matters: it is the first time the detection meets the real volume, the real field values and the real noise of the whole scope. Three things often appear only there:

- **Volume.** A rule that selected nothing on a test day selects dozens of events on the day a new piece of software is rolled out.
- **Field values.** A field the test events always filled is empty on a fifth of production events, or a source names the account differently.
- **Cost.** A search that ran in seconds on sample data reads millions of events on its real schedule. Session 04 showed how to read a search's cost from Splunk's Search Job Inspector: `scanCount`, the number of events read, and `runDuration`, how long it took.

Some teams also keep a separate test environment: a SIEM instance or index loaded with recorded or simulated events, where a converted query is run before it goes near production. That is useful for checking that the converted query runs at all and matches the test events; Session 08 builds on it. It does not replace staging, because its data is not production's.

**What staging is not.** Staging is not "production, but we will look at the alerts more carefully". If staged alerts reach the triage team's queue, the triage team is doing the trial. And staging is not optional for small changes. A one-line change to an exclusion can remove true positives silently, which is the hardest failure to notice.

## 3. The monitored trial period

A **monitored trial period** is a fixed period during which a staged detection's results and running costs are measured against criteria written in advance, ending in a recorded decision to release it, extend the trial or withdraw it. At the bank the default is two weeks, as Session 01 described; the plan may set a longer period for a detection whose behaviour depends on monthly cycles, such as month-end finance work.

**What to measure.** The course's list for a trial, each with the question it answers:

| Measure | Question | How it is collected |
|---|---|---|
| Alerts per day | Is the volume close to what the author expected? | Count of results in the review queue each day |
| Disposition of each alert | How many would have been true positives, benign true positives, false positives? | The detection engineer reads every staged alert and records a disposition, as Session 01 defined it |
| Precision | Of the staged alerts, what proportion were true positives? | True positives divided by true positives plus false positives (Session 01) |
| Data health | Did the events the detection needs keep arriving from the whole scope? | Count of hosts sending the source each day, against the asset list (Session 03) |
| Search cost | Does each run stay within its budget? | `scanCount` and `runDuration` from the Search Job Inspector for a sample of runs (Session 04) |
| Validation in production | Does the Validation test from the ADS document fire in production? | Run the positive test once during the trial, on a production system in scope, with the change recorded |

The last measure matters most for detections that are expected to be silent. Lesson S05-L02's administrative-tools detection selected nothing on the course's sample day. A trial that sees zero alerts for two weeks has measured volume, cost and data health, but has not shown that the detection works. Running its positive test once in production during the trial does.

**Exit criteria.** The plan states, before the trial starts, what result lets the detection into production. A reviewer checks that each criterion is a number or a yes-or-no question, not a feeling. For example:

- The alert rate stayed within the expected range stated in the plan, or every alert beyond it has a written reason.
- Every staged alert has a disposition, and every false positive either has a fix merged or is accepted in the ADS document's False Positives section.
- Data arrived from at least the agreed share of the scope on every day.
- No run exceeded the cost budget.
- The positive validation test fired in production, and the result is recorded in the ADS Validation section.

If a criterion is not met, the plan says what follows: extend the trial once with a stated reason, or withdraw the detection and return it to the logic stage. The trial ends with a recorded decision, not by being forgotten.

**After the trial.** The detection moves to production: its alerts go to the triage team at the agreed severity, its Sigma `status` moves from `experimental` towards `test` or `stable` as the evidence justifies, and the release is tagged in the repository. The triage team gets a short release note: what the detection looks for, what an alert looks like, the first response steps from the ADS document, and who to ask.

## 4. Rollback

Session 01 defined a **rollback** as the step that returns a system to its previous state if a release causes harm; for a detection, usually disabling it or restoring the previous version. A rollback plan answers four questions before the release:

**What triggers it.** Conditions written as numbers or plain facts, for example: alerts in an hour above a stated level; a run longer than a stated time, or a SIEM performance complaint traced to the search; a true positive that the previous version caught and the new one missed; a mistake found in the logic after merge.

**Who decides.** One named role. At the bank, the detection engineer may roll back on any trigger without asking; the SOC lead is told the same day. Anyone in the SOC may ask for a rollback.

**How it is done.** For a new detection, rollback is disabling it in the SIEM. For a changed detection, it is restoring the previous version. In a detection-as-code workflow that means two steps. The change is reverted in the repository: `git revert` records "some new commits to reverse the effect of some earlier commits", so the history keeps both the change and its reversal. And the previous version is deployed again from the repository, the same way any release is deployed. The plan names the tag of the version to return to, so nobody has to search for it. One detail matters when the change arrived as a merge: Git's documentation says "Usually you cannot revert a merge because you do not know which side of the merge should be considered the mainline", and its `-m` option names the parent to treat as the mainline. It also warns that reverting a merge "declares that you will never want the tree changes brought in by the merge", so a later fix must be brought in as new commits. The plan should say which commit is reverted and how.

**How the rollback is checked.** A rollback is itself a change and can go wrong. After it, someone confirms that the previous version is running and producing its normal results, or that the disabled detection has stopped, and records the rollback, its reason and its time.

Two rules keep rollbacks honest. Never fix forward under pressure: if a release is causing harm, go back first and fix the logic calmly on a new branch. And never roll back by editing the detection directly in the SIEM: the repository would then describe a detection that is not running, which is the silent drift Lesson S05-L03 warned about.

## 5. Releasing a change to an existing detection

Releases also carry changes to existing detections: a threshold, an exclusion, a new field after a data change. Such changes carry a risk that new detections do not, because the existing version already produces alerts someone relies on.

The safest way to stage a change is to run the new version beside the old one for the trial period, both reading the same data, the old one still alerting the triage team and the new one into the review queue. At the end of each day, compare their results:

| Result | What it means | What to do |
|---|---|---|
| Both alerted | The change kept this alert | Nothing |
| Only the old version alerted | The change removed this alert | Check its disposition: a false positive removed is the goal; a true positive removed is a reason to stop |
| Only the new version alerted | The change added this alert | Read it: is it the behaviour the change was meant to catch? |

Session 01 warned that the easiest tuning change is the widest exclusion. Comparing old and new versions is how a trial catches it: every alert that only the old version raised is listed, and each one has to be explained. Session 08 returns to measuring tuning changes in detail.

## 6. A release plan for the administrative-tools detection

Here is the plan Rana Saleh writes in the pull request for the detection from Lessons S05-L02 and S05-L03. Every number in it is the plan's own assumption, stated as one.

| Part | Plan |
|---|---|
| Change | New detection: administrative tool started by a user outside IT (rule, ADS document, tests) |
| Staging | Deployed after merge as a scheduled search whose results go to the detection engineering review queue only |
| Trial period | Two weeks, the bank's default; no monthly cycle is expected to affect it |
| Expected volume | Zero to two alerts a week. Assumption: the course's sample day had no non-IT starts; contractors and service desk sessions are rare. To be confirmed by the trial |
| Measures | Alerts per day with dispositions; data health: Sysmon hosts reporting each day against the 1,240 head office workstations and the servers in scope; cost of each run; one production run of the positive validation test |
| Exit criteria | No more than five alerts in the two weeks, each with a disposition; every false positive fixed or documented; Sysmon reporting from at least 95% of in-scope hosts each day; positive test fired in production and recorded |
| Rollback triggers | More than five alerts in one day; a run cost complaint; a mistake found in the logic |
| Rollback | Disable the scheduled search; revert the change in `gmb-detections` (a merge commit needs `git revert`'s mainline option, `-m`; see below); record the reason in the pull request |
| Decision | Rana Saleh decides; the SOC lead, Karim Nassar, is told the same day |
| After the trial | Alerts to the triage team at medium; Sigma status reviewed; release tagged; release note to the triage team with the ADS Response section |

Read it as a reviewer. Each criterion is a number or a fact someone can check. The silent-detection problem is handled by the production validation test. The 95% data-health figure is a choice, not a measurement, and the plan should say so in its review notes; if the trial shows a lower normal level, the criterion is changed in writing, not quietly ignored.

## 7. Common release mistakes

The habits below are ways a release can fail. Each has a simple counter-measure that belongs in the plan.

**No expected volume.** "Let's see how noisy it is" means there is no number to compare the trial with, so any result looks acceptable. Write the expected range before the trial, with its assumption, even if the assumption is a guess. A guess that turns out wrong is useful evidence; no guess is none.

**A trial nobody reads.** Staged alerts that nobody opens for two weeks prove nothing. The plan names who reads the review queue and how often; at the bank it is the detection engineer, daily.

**Exit by calendar.** The trial ends and the detection goes live because two weeks have passed, not because the exit criteria were met. The end of a trial is a decision that someone records, with the measures beside it.

**Rollback that has never been tried.** A plan that says "revert if needed" without naming the version to return to, or the person allowed to do it, fails when it is needed. Name the tag and the role, and make sure the person on shift knows both.

**Releasing several changes at once.** If three detections and a pipeline change go live together and alert volume doubles, nobody can tell which caused it. Release changes separately, or at least stage them so that their results can be told apart.

**Forgetting the triage team.** A detection that appears in the queue without a release note gets closed as noise. The note costs ten minutes and carries the ADS document's Goal and Response to the people who will act on the alerts.

**Treating a pipeline change as harmless.** A change to the bank's pipeline file changes how every rule converts. It needs the conversion check from Lesson S05-L04 on all rules, and its own staging.

## Knowledge check

1. A colleague proposes skipping the trial for a one-line change that only adds an exclusion, because "it can only reduce alerts". Why is that the wrong conclusion?

Answer: Reducing alerts is exactly the risk: an exclusion that is too wide removes true positives silently, and nobody notices a missing alert. A trial that runs the old and new versions side by side lists every alert only the old version raised, so each removed alert can be checked.

2. A new detection is expected to be silent, and during its two-week trial it raised no alerts. Which trial measure is still needed before release, and why?

Answer: Running its positive validation test in production. Zero alerts shows the volume is acceptable but not that the detection works on production data; only a known true positive firing shows that the data, the fields and the logic all work together.

3. Why should a rollback be done through the repository rather than by editing the detection in the SIEM?

Answer: Editing in the SIEM leaves the repository describing a version that is not running, so the history and the next release are wrong. Reverting the commit and redeploying the previous version keeps the repository, the SIEM and the record of what happened in agreement.

## Key terms

- **Monitored trial period** — A fixed period during which a staged detection's results and costs are measured against criteria written in advance, ending in a recorded decision to release, extend or withdraw it.
- **Release** — The controlled move of a detection into production: review by someone other than the author, a monitored trial period and a rollback plan.
- **Release plan** — A short written plan, agreed before a change is merged, that sets out the staging, the trial measures and exit criteria, the rollback triggers, and how and by whom a rollback is done.
- **Rollback** — The step that returns a system to its previous state if a release causes harm; for a detection, usually disabling it or restoring the previous version.
- **Staging** — Running a new or changed detection on production data with its results sent only to the detection engineering team, so that it can be measured without paging the triage team.

## Summary

- A release plan is written and reviewed before the merge: staging, trial measures, exit criteria, rollback triggers, the rollback method and who decides.
- Staging runs the detection on production data into a review queue; it is the first time the detection meets real volume, field values and cost.
- A monitored trial measures alerts and their dispositions, precision, data health, search cost, and a production run of the validation test, against criteria fixed in advance.
- Rollback goes through the repository: revert the commit, redeploy the previous tagged version, confirm and record it.
- **Practical takeaway:** before you merge any change, write down the number of alerts you expect, the result that would make you roll back, and the tag you would roll back to.

## References

- *git-revert*, Git documentation, git-scm.com: https://git-scm.com/docs/git-revert
- *git-tag*, Git documentation, git-scm.com: https://git-scm.com/docs/git-tag
- *View search job properties*, Splunk Enterprise 10.9 Search Manual, Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/manage-jobs/view-search-job-properties
- *Sigma rules specification* (status values), v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *Alerting and Detection Strategies Framework*, Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework
