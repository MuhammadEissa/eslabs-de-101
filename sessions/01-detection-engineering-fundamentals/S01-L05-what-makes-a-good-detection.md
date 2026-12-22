# S01-L05 — What makes a good detection

## Overview

Two detection engineers can look at the same detection and disagree about whether it is any good, and without a shared vocabulary the argument becomes one of taste. This lesson gives the course's quality bar: a good detection is accurate, resilient, explainable, actionable and affordable to run. For each property it gives a definition, the evidence that shows it and the questions a reviewer asks, so that "good" becomes something you can check.

## Learning objectives

- **DE101-S01-O5** Describe the properties of a good detection: accurate, resilient, explainable, actionable, affordable to run

## 1. Why a shared quality bar

Lesson S01-L04 ended with a written critique of an inherited detection. A critique is only useful if the person reading it agrees on what "good" means. At Gulf Meridian Bank, before Rana Saleh introduced a quality bar, review comments looked like "looks fine", "too noisy?" and "I'd do it differently". None of them could be acted on.

The five properties in this lesson are the course's quality bar. Each is a question a reviewer can answer with evidence:

| Property | The question | Typical evidence |
|---|---|---|
| Accurate | When it fires, is it right, and when the behaviour happens, does it fire? | Alert dispositions; test results |
| Resilient | Does it keep working when the attacker or the environment changes? | Pyramid placement; data health checks; test reruns |
| Explainable | Can someone other than the author say why it fired and what it misses? | Readable logic; documentation; assumptions for every constant |
| Actionable | Does each alert lead to a clear decision by the analyst? | Severity, context and response; disposition times |
| Affordable to run | Are its costs in search, data and analyst time justified by what it catches? | Search run time; data volume; alerts multiplied by triage time |

The properties pull against each other, which is why naming them matters. The last section of this lesson looks at the tensions.

## 2. Accurate

An **accurate** detection raises alerts on the behaviour it targets and rarely on anything else, and fires when that behaviour happens. Those are two different measurements, and both matter.

**Precision** is the proportion of a detection's alerts that are true positives: true positives divided by all alerts (true positives plus false positives). It answers "when it fires, how often is it right?". It is measured from alert dispositions.

**Recall** is the proportion of real occurrences of the targeted behaviour that the detection catches: true positives divided by true positives plus false negatives. It answers "when the behaviour happens, how often do we notice?". It cannot be measured from the alert queue, because false negatives never appear there. It is estimated by testing the detection against simulated activity and by checking it against incidents found some other way.

A worked example. In the last 30 days, Gulf Meridian Bank's detection GMB-DET-031 from Lesson S01-L04 raised 212 alerts. None was an attack. If the 4 authorised penetration-test alerts are counted as true positives, because the logic found exactly the behaviour it describes, precision is 4 ÷ 212, just under 2 per cent. Counted the stricter way, as alerts that needed a response, precision is zero. Either way, an analyst who receives an alert from this detection is right to expect nothing. That is why teams decide in advance how they count benign true positives, and write the decision down. Session 08 makes this a standard measurement.

Recall for the same detection is unknown until it is tested. Rana runs a password-spraying test against a lab account set, one attempt per account. GMB-DET-031 does not fire once. For that behaviour, measured recall is zero. Note what this shows: GMB-DET-031 was never built to catch spraying, so the test exposes a coverage gap for the bank, not a failure of the detection's stated goal. The fix is a separate requirement, not a looser threshold.

**Fidelity** is a looser everyday term for how far an alert can be trusted to mean what it says, often used as shorthand for high precision. You will hear it at work; this course uses precision and recall when it needs a number.

Two practical points about accuracy:

- **Precision is cheap to improve, recall is expensive.** It is easy to make a detection precise by making it narrow. Each narrowing step removes false positives and, often silently, some true positives too. That is why every tuning change in Lesson S01-L02 is tested against the true positives before release.
- **Accuracy is local.** A detection that is precise at one bank can be noisy at another, because the legitimate activity that resembles the attack is different. Imported content is never accurate until it has been measured in your environment.

## 3. Resilient

A **resilient** detection keeps working when the attacker changes their tools or values, and when the environment changes its data. These are two different threats to a detection, and a good detection engineer guards against both.

### Resilience against the attacker

This is the Pyramid of Pain from Lesson S01-L03. A detection that depends on a hash, an address or a file name is broken by a trivial change; one that depends on a behaviour the attack needs survives it. The reviewer's question is the one from that lesson: what would the attacker have to change for this to miss? If the answer is one value, the detection is not resilient, however precise it is today.

Resilience against the attacker also depends on how the logic is written. A detection that targets a behaviour but recognises only one written form of a command line, one exact path or one process name has lower resilience than its goal suggests. Session 04 teaches the common logic errors that cause this, and Session 06 how to choose the most resilient observable for a technique.

### Resilience against the environment

Detections also break without any attacker involved:

- a log source is upgraded and a field is renamed;
- a parser change splits a field that used to be one value;
- a device is replaced, and the new one sends its logs somewhere else;
- an audit policy is reset when servers are rebuilt from an image;
- an asset list or lookup the detection depends on stops being updated.

In each case the logic still runs, finds nothing and reports nothing. This is the silent failure introduced in Lesson S01-L02. A resilient detection has a way to notice it. At its simplest, that is a **data health check**: a scheduled search that alerts when a data source the detection depends on stops arriving, falls well below its normal volume, or stops populating a field the logic uses. Bailey's maturity matrix describes the lowest level of maturity as one where "Log outages and detection errors/failures are not alerted on or well known." Session 08 teaches health checks and regression tests in full.

The evidence for resilience is therefore of two kinds: a pyramid placement with the reason, and a record that the data the detection depends on is monitored and the detection's test has been rerun since its last change.

## 4. Explainable

An **explainable** detection is one whose logic, purpose and limits can be understood by someone other than its author: an analyst can see why it fired, and a reviewer can see what it assumes and what it misses. Explainability matters for three people:

- **The triage analyst**, who needs to know why this alert fired and why that matters, without reading the query.
- **The reviewer**, who needs to check the logic is right, which they cannot do if they cannot follow it.
- **The next owner**, who will inherit the detection when the author moves on, as Rana inherited 140 detections with almost no documentation.

What makes a detection explainable:

1. **Readable logic.** Short, ordered conditions with meaningful field names, not a single dense query that only its author can follow. If the logic needs a paragraph of explanation, it may need simplifying.
2. **A stated assumption for every constant.** "Threshold 20 failures in 10 minutes" is not explainable. Another organisation, which uses the same threshold, records it this way: "Threshold 20 in 10 minutes, because in a 90-day sample no legitimate user or service account in our organisation exceeded 12, and the tested attack tool made 30 attempts in that window." That is explainable. The assumption also tells the next owner when to change the constant: when the sample no longer holds.
3. **Documentation.** The goal, the strategy, the blind spots, the false positives and the response, as in Lesson S01-L02. The blind spots are the most important part, because they are the part nobody can deduce from the alerts.
4. **An alert that explains itself.** The alert carries a short description of what was detected and why it matters, and shows the specific values that caused it to fire.

Explainability is also what makes an honest coverage report possible. If nobody can say what a detection misses, nobody can say what the organisation is exposed to. Session 02 returns to this with coverage maps.

## 5. Actionable

An **actionable** detection is one whose alerts each lead the analyst to a clear decision and a defined next step. A detection can be accurate, resilient and explainable and still fail here: if the analyst does not know what to do with a true positive, the detection has found the attack and the SOC has still not responded.

An actionable alert has four things:

- **A calibrated severity.** Severity reflects what a true positive would mean for the organisation and how confident the alert is, not how alarming the name sounds. A detection whose "high" alerts are almost always benign, like GMB-DET-031, damages the meaning of "high" for every other detection.
- **Context.** The information the analyst would otherwise search for by hand: for an account, its owner and whether it is a person or a service; for a host, its role and criticality; whether the activity has been seen on that entity before.
- **A response.** At least one written line saying what to check and what to do. For example: "Confirm with the server owner whether this was a planned change; if not, isolate the host and escalate to incident response."
- **An owner.** A named person or team who answers questions about the detection and receives feedback when it misbehaves.

The cost of detections that are not actionable is **alert fatigue**: the gradual loss of attention that sets in when analysts handle many alerts that rarely matter, so that real attacks are closed or missed with the noise. Palantir's ADS README describes the result of low-quality alerts as "fatigue, alerting apathy". The analyst comment from Lesson S01-L04's Case, "Same as always. Can we turn this off?", is what alert fatigue sounds like.

One test of actionability: look at how long analysts take to close a detection's alerts, and what they write. Very fast closures with the same reason every time show that the alert carries no decision; analysts have learned to dismiss it. Long, inconclusive investigations show that the alert lacks context or a response.

## 6. Affordable to run

A detection that is **affordable to run** has costs that are justified by what it catches. The costs come in three kinds, and all three are real.

**Search cost.** Every scheduled detection consumes SIEM capacity each time it runs. The cost grows with how much data it reads (the time range and the sources), how often it runs, and how expensive its operations are. A detection that runs every five minutes over 24 hours of data is reading the same events 288 times a day. Every scheduled search shares the same capacity, so one expensive detection makes the others more expensive too. Session 04 teaches how to estimate a search's cost and when to use accelerated data instead of raw events.

**Data cost.** A detection may need a data source the organisation does not yet collect. Collecting it has a price: licence or storage volume, network load, and the work of onboarding and parsing it. Session 03 teaches how to state that cost in a logging change request, so that the decision to collect is made on evidence.

**Analyst cost.** Every alert costs analyst time. A rough measure is the number of alerts multiplied by the average time to triage each one. For GMB-DET-031: 212 alerts in 30 days at about six minutes each is around 21 hours of analyst time a month, roughly three working days, spent on a detection that found nothing. Analyst time is the scarcest resource in most SOCs, and it is the cost most often ignored.

Affordable does not mean cheap. A detection for a rare, serious behaviour can justify an expensive search, a new data source and a few minutes of analyst time per alert. A detection that costs three analyst-days a month and has never found anything cannot. The judgement is always cost against what the detection is expected to catch, which is why the requirement in Lesson S01-L02 states why the behaviour matters.

## 7. The properties in tension

The five properties do not all point the same way, and most detection decisions are trade-offs between them:

- **Accuracy against resilience.** Matching a known hash is perfectly precise and not at all resilient. Matching the behaviour is resilient and less precise. The usual answer is the layered approach from Lesson S01-L03: both, each for its own job.
- **Resilience against affordability.** A detection that allows for every way of writing a command line, across all endpoints, every five minutes, may be resilient and expensive. Reducing the frequency or the scope saves cost and opens a blind spot, which must then be documented.
- **Precision against recall.** Every exclusion improves precision and risks recall. The rule from Lesson S01-L02 applies: narrow scope, recorded reason, review date, and a test that the true positives still fire.
- **Explainability against cleverness.** A dense, clever query may catch more variations and be impossible to review. If a reviewer cannot follow it, it is not finished.

There is no detection that scores perfectly on all five. A good detection is one where the trade-offs were made on purpose and written down.

### A reviewer's checklist

Gulf Meridian Bank's SOC now uses these questions in every detection review. You will use the same properties in the Session 01 exercise.

| Property | Reviewer's questions |
|---|---|
| Accurate | What is its measured precision, and how were benign true positives counted? Has it been tested for recall, and against what? |
| Resilient | What would the attacker have to change for it to miss? Is its data source monitored for silence and missing fields? When was its test last rerun? |
| Explainable | Can I restate the logic in two sentences? Does every constant have an assumption? Are the blind spots written down? |
| Actionable | Is the severity justified by the evidence? Does the alert carry the context and response an analyst needs? Who owns it? |
| Affordable to run | How long does it take to run, how often, over how much data? How many analyst hours a month does it consume, and what has it caught? |

## Knowledge check

1. A detection raised 40 alerts last month. Analysts confirmed 10 as true positives and closed 30 as false positives. What is its precision, and what can you say about its recall from these numbers alone?

Answer: Precision is 10 ÷ 40, which is 25 per cent. Nothing can be said about recall from these numbers, because recall needs the false negatives, which never appear in the alert queue. It has to be estimated by testing against simulated activity or comparing with incidents found by other means.

2. A detection for unusual service installations is precise, documented and has a response, but its data source is a log that has been switched off on a third of the bank's servers since a rebuild. Which property is weakest, and what control would have caught the problem?

Answer: Resilience, specifically resilience against changes in the environment: the detection is silently blind on those servers. A data health check that alerts when the source stops arriving from hosts that should send it, or falls well below normal volume, would have caught it.

3. Why is "affordable to run" judged against what a detection is expected to catch, rather than as an absolute cost?

Answer: Because a detection for a rare, serious behaviour can justify a high search, data or analyst cost, while a cheap-looking detection that consumes days of analyst time and catches nothing cannot. The requirement's statement of why the behaviour matters is what the cost is weighed against.

## Key terms

- **Accurate** — Of a detection: raises alerts on the behaviour it targets and rarely on anything else, and fires when that behaviour happens; measured by precision and recall.
- **Actionable** — Of a detection: each alert leads the analyst to a clear decision and a defined next step, through calibrated severity, context, a response and an owner.
- **Affordable to run** — Of a detection: its search cost, data cost and analyst cost are justified by what it is expected to catch.
- **Alert fatigue** — The gradual loss of attention that sets in when analysts handle many alerts that rarely matter, so that real attacks are closed or missed with the noise.
- **Data health check** — A scheduled check that alerts when a data source a detection depends on stops arriving, falls well below its normal volume, or stops populating a field the logic uses.
- **Explainable** — Of a detection: its logic, purpose and limits can be understood by someone other than its author, through readable logic, stated assumptions and documentation.
- **Fidelity** — An everyday term for how far an alert can be trusted to mean what it says, often used as shorthand for high precision.
- **Precision** — The proportion of a detection's alerts that are true positives: true positives divided by true positives plus false positives.
- **Recall** — The proportion of real occurrences of the targeted behaviour that a detection catches: true positives divided by true positives plus false negatives.
- **Resilient** — Of a detection: keeps working when the attacker changes tools or values and when the environment changes its data.

## Summary

- The course's quality bar has five properties: accurate, resilient, explainable, actionable and affordable to run. Each is a question with evidence.
- Accuracy is two measurements: precision from dispositions, recall from testing. Narrowing a detection raises precision and can silently lower recall.
- Resilience means surviving both attacker change (the Pyramid of Pain) and environment change (silent failure, caught by data health checks).
- Explainable detections have readable logic, an assumption for every constant and written blind spots; actionable ones have calibrated severity, context, a response and an owner. Cost includes analyst time.
- **Practical takeaway:** review every detection against all five properties, and write down the trade-off wherever two of them pull against each other.

## References

- *Alerting and Detection Strategy Framework*, 2017, Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework
- Kyle Bailey, *Detection Engineering Maturity Matrix*, 2021, updated 2022: https://detectionengineering.io
- David J Bianco, *The Pyramid of Pain*, 2013 (revised 2014), Enterprise Detection & Response blog: https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html
