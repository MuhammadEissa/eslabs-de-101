# S09-L04 — Machine learning or a simple baseline?

## Overview

Many security products now say that they use machine learning, and many managers ask why the SOC does not. This lesson gives you a way to answer. It explains what a learned model does that a baseline does not, where that helps, where it costs more than it gives, and what evidence you should ask for before you let either of them decide what an analyst sees.

## Learning objectives

- **DE101-S09-O4** Say when machine learning helps and when a simple baseline is better, and what each needs to be trusted

## 1. What the words mean

In the detections of this course, a person wrote the logic. Even in the baseline of Lesson S09-L03, a person decided to count downloads per day, to use the median, and to multiply by six. Only the two numbers for each user came from data.

**Machine learning (ML)** means that more of the logic itself comes from data. A program is given many examples and works out a **model**: a set of calculations that turns the fields of a new event into an answer, such as a score between 0 and 1. A person still chooses the data, the fields and the kind of model. But nobody wrote the rule, and often nobody can read it.

Two kinds matter in security work.

| Kind | Learns from | Typical question | Security example |
|---|---|---|---|
| **Supervised learning** | Examples that people have already labelled, such as "phishing" and "not phishing" | Which group does this new item belong to? | Classifying emails, files or web addresses |
| **Unsupervised learning** | Examples without labels | Which items are unlike the rest? | Unusual behaviour of users and hosts |

**User and entity behaviour analytics (UEBA)** is the name for products that build a profile of each user and host and report departures from it. Microsoft's documentation says that UEBA in Sentinel "uses machine learning to build dynamic behavioral profiles for users, hosts, IP addresses, applications, and other entities". Notice how close that is to the last lesson: a baseline per entity, compared with the entity's own past and with its peers. The product does it for many behaviours at once, and works out the peer groups itself.

So the choice is not between two different worlds. It is a line with a fixed threshold at one end, a baseline in the middle and a learned model at the other end. As you move along it, the logic can fit more complicated patterns, and it becomes harder to explain, to test and to repair.

Some tools sit between the named points. Splunk has a command, `anomalydetection`, that "identifies anomalous events by computing a probability for each event and then detecting unusually small probabilities". It builds that probability from how often each field value occurs. No attack was ever shown to it. It knows "rare", and nothing else.

## 2. When a simple baseline is better

Start here, because it is the more common case. Choose the simple method when one or more of these is true.

- **You can name the behaviour in one sentence.** "This account downloaded far more than it usually does." If one number and one comparison describe what you are looking for, a model adds cost without adding sight.
- **An exact rule exists.** Somebody added a user to the domain administrators group. There is nothing to learn: list the groups that matter and alert on every change.
- **You must explain each alert.** An analyst will telephone a colleague, or a manager will receive a report about a member of staff. "The limit was 31 and this was 164" can be checked by anybody. "The model gave 0.93" cannot.
- **You have little history.** A model that watches forty features needs far more examples than a median does.
- **The environment changes often.** After a move to a new system, a baseline can be rebuilt in a morning. A model has to be trained and tested again.
- **Nobody will own it.** A baseline with a wrong constant is a line in a repository. A model that has slowly become wrong needs someone with the skill and the time to notice.

There is another reason, and it is about learning in the ordinary sense. Building a simple baseline teaches you your data. You find the service account that downloads everything, the department that contains two different jobs, the week when the source stopped. Every one of those discoveries is needed before a model can work either.

A good habit: **a model must beat the simple baseline on the same data, or you do not need the model.**

## 3. When machine learning helps

ML earns its cost when the pattern is real, but too complicated or too large for a person to write down.

- **Many weak features, none of them decisive.** Whether an email is phishing may depend on the sender's history, the wording, the links, the time and the layout together. Nobody can write a rule with four hundred conditions and keep it up to date.
- **A large supply of labelled examples.** Millions of emails and files have been labelled over the years, by analysts, by users and by automatic analysis. Supervised learning uses exactly that, which is why it suits mail filtering and malware classification.
- **Too many entities or combinations to baseline by hand.** Which twenty colleagues are most like this one? Which of ten thousand service accounts behave alike? Grouping similar things is work that suits a computer.
- **Ordering, not deciding.** A model that puts 500 alerts in a sensible order is useful even when it is often wrong, because people still look at the list. A model that silently closes alerts must be right almost every time.

Notice who has the data in the second point. A mail provider can see attacks on many thousands of customers. Your SOC may have thirty confirmed incidents. That is not enough to teach a supervised model anything about intrusions in general. It is a good reason to use a vendor's trained model for email, and a good reason to be careful with a promise that a product will "learn your attacks".

## 4. What each needs to be trusted

Trust does not come from the method. It comes from evidence that you, or somebody whose evidence you have seen, checked the right things.

| Question | Simple baseline | Learned model |
|---|---|---|
| What is normal based on? | Which days, which peers, any known incident inside them | Which data it was trained on, how old it is, and whether it resembles yours |
| How long before it works? | Until there are enough days for the median | The product's stated learning period, and what it does meanwhile |
| Why did it fire? | The value, the limit and the history | The features that contributed most, in words an analyst can use |
| How was it tested? | On days outside the baseline, with a known bad case | On data it was not trained on, from your environment, with known bad cases |
| What happens as things change? | Old days leave the window | **Drift**: when is it retrained, by whom, and who compares the results before and after? |
| Can someone influence it? | An attacker inside the history shifts the limit | The same, on a larger scale: patient activity can teach a model that it is normal |
| How will you know it stopped? | A health check on the source and on the number of tested entities | The same, and a regular test with an example it should catch |

### Learning periods are blind periods

Microsoft documents one honest example. In Microsoft Entra ID Protection, the detection "unfamiliar sign-in properties" compares a sign-in with the user's history. New users are in a "learning mode" in which the detection is turned off while the algorithm learns their behaviour. The page gives a minimum duration of five days, and says that a user can return to learning mode after a long period of inactivity.

That is a sensible design, and it is also a blind spot with a date on it. A new employee in their first week and an old account that wakes up after months are both interesting to an attacker. For any product, ask the same question: which entities are not being watched today, and can I list them?

### Rare events defeat accurate models

Suppliers often describe a model with one percentage. Here is why that number tells you little. The figures are invented.

A bank has 500,000 logons a day. Ten of them are an attacker's. A model correctly reports 9 of the 10, and is wrong about only 1 per cent of the ordinary ones. That sounds excellent.

- Attacker logons reported: 9.
- Ordinary logons reported: 1 per cent of 499,990, which is about 5,000.
- Precision: 9 out of about 5,009, or **0.18 per cent**.

An analyst would open more than 500 alerts to find one that matters. The model is not bad. The attack is rare, and a small share of a very large number is still a large number. This is the **base rate** problem: how often something really happens decides how much an alert about it means. It applies to baselines and rules too, but vendors' percentages hide it best.

So ask for two numbers, in your own environment: **how many alerts a day**, and **how many of those were worth an analyst's time**.

### An anomaly is a question

Microsoft's own page on anomalies in Sentinel says that they "don't necessarily indicate malicious or even suspicious behavior by themselves", and that "they are notoriously noisy." Unusual is not the same as harmful, and harmful is not always unusual: an attacker who uses a stolen account slowly, during working hours, may look completely normal.

This is where the lesson meets the rest of the session. An anomaly makes a poor alert and a useful risk event. Give it a modest score, let it accumulate with other signals, and call an analyst when several different things point at the same user or host. A sequence can use it as well, as one of its steps.

## 5. A decision you can defend

When someone proposes an ML detection, or asks why you have not built one, write the answer as a short record. It takes half an hour and it prevents years of argument.

1. **The behaviour**, in one sentence, with its ATT&CK technique.
2. **The simplest thing that could work**, and its result on your data: alerts a week, known cases caught, minutes of work.
3. **What the simple method misses** that matters, with an example.
4. **What the model adds**, measured on the same data and the same cases.
5. **What it needs**: data, history, licence, a person to own it.
6. **How an analyst will act on it**: the reason shown, the first question to ask, the runbook.
7. **How it will be checked**: the regular test, the date of review, and what result would make you switch it off.

If line 3 is empty, stop there. If line 4 cannot be filled in because the supplier will not let you test, that is an answer too.

For the download behaviour of Lesson S09-L03 the first lines might read like this. *Behaviour:* one account collects far more files in a day than it normally does (T1530). *Simplest method:* the user's own median and MAD; one flag in 150 user-days, the known odd day caught, about a quarter of an hour of work. *What it misses that matters:* slow collection just under the limit, and an account that reads unusual **places** without reading more files. That third line is a good one, because it names something a model might add: which sites a person normally uses, in combination with how much and when. Now there is a real question to test, instead of a preference for one tool or the other.

Two traps to avoid while filling it in. Do not compare a tuned model with an untuned baseline; give both the same week of care. And do not judge either of them only on the alerts it raised. Ask also about the known cases that it did not raise, because those are the ones nobody will show you.

## Case: two ways to watch patient records

Al Noor Health, the fictional Abu Dhabi hospital group, has a SOC of six analysts. You met its detection ANH-DET-007, "Patient record snooping", in Lesson S01-L04: it alerts when a staff account opens more than 150 patient records in one hour. None of the 61 alerts in the 30 days that the lesson described was escalated, and it missed the behaviour the privacy office cares about. The office's concern began with a ward clerk who opened one well-known patient's record nine times in three days without a clinical reason.

Before the rebuild you met in Session 08, detection engineer Huda Rahman ran two possible replacements side by side for four weeks on the audit log of the patient records application. That log gives the staff account, the department, the patient record number and the time.

**Option A, a peer baseline.** For each department, the median and MAD of records opened per person per shift, over the previous eight weeks, with a floor. It alerts on anyone above the median plus 6 × MAD for their department.

**Option B, a behaviour analytics product.** It builds a profile of every member of staff from the same log and gives each person a daily score from 0 to 100. It alerts above 80. The supplier's leaflet says "99 per cent accurate". It needs 30 days to learn each new member of staff.

| Four-week result | Option A | Option B |
|---|---|---|
| Alerts | 36 | 120 |
| Confirmed by the privacy office as access without a care reason | 4 | 6 |
| Time per alert, on average | 15 minutes | 15 minutes |
| Alerts that show which records or which numbers caused them | 36 | 50 |

Option B's six confirmed cases include all four of Option A's. In the second week the emergency department moved to a new shift pattern; 41 of Option B's alerts came from that department in the ten days that followed. Forty agency nurses joined in week three. The privacy office has a rule of its own: a member of staff may be questioned only if the hospital can tell them which records they opened and why that was noticed.

Neither option would have reported the ward clerk's nine views of one record. That is why the Session 08 rule is an exact rule and not an anomaly detection: it alerts when a staff account opens the same patient's record five or more times in three days while the patient is not on a ward where the staff member works. The option you choose below would run beside that rule, not replace it.

1. For each option, work out the precision and the analyst time over the four weeks. What does the supplier's "99 per cent" tell Huda that these figures do not, and what do these figures leave out?
2. Which option would you put in front of the analysts now, and what would have to be true before you chose the other? Use the shift change, the agency nurses and the privacy office's rule in your answer.
3. Explain why the Session 08 rule reports the ward clerk when neither option does. For the rule and for each option, say what it measures and what the clerk's nine views look like to it. Then say what the option you chose in question 2 would add beside that rule.

## Knowledge check

1. Your organisation wants to be told whenever anyone is added to one of six powerful groups in its directory. A colleague proposes training a model on two years of group changes. What do you recommend, and why?

Answer: A plain rule on the event for a member added, limited to the six groups. The behaviour is exactly defined, rare, and every case deserves a look, so there is nothing for a model to learn. A model could also decide that a group change made at a usual time by a usual administrator is normal.

2. A supplier says that its product "learns each new account for 14 days". Name two groups of accounts that this leaves unwatched, and one thing you would do about it.

Answer: New employees and newly created service or administrator accounts, and perhaps old accounts that return after a long absence, if the product starts learning again. Ask for a list of accounts still in learning, and cover them with a peer baseline or a few plain rules until the period ends.

3. An anomaly detection raises 60 alerts a day and about one a week is useful. The team wants to switch it off. What third choice does this session offer, and what must be checked first?

Answer: Stop sending it to analysts directly, and let it add a small risk score to the user or host. First check that no important behaviour depends on this detection alone, because a single risk event will never raise an alert by itself.

## Key terms

- **Anomaly** — An observation that differs clearly from what the history or the peers would lead you to expect; it says "different", not "malicious".
- **Base rate** — How often something really happens among all the events examined; when it is very low, even an accurate detection produces mostly false alerts.
- **Drift** — A change in the data or the environment, gradual or simply not announced to the detection's owner, that makes a baseline, a model or a rule fit less well than when it was built.
- **Machine learning (ML)** — Building part of a detection's logic from examples, by a program, instead of writing it by hand.
- **Model** — The set of calculations a machine learning program has worked out, which turns the fields of a new event into a score or a class.
- **Precision** — The proportion of a detection's alerts that are true positives: true positives divided by true positives plus false positives.
- **Supervised learning** — Machine learning from examples that people have already labelled.
- **Unsupervised learning** — Machine learning from examples without labels, often used to find items unlike the rest.
- **User and entity behaviour analytics (UEBA)** — Products that build a profile of each user and host and report departures from it.

## Summary

- A fixed threshold, a baseline and a learned model are points on one line. Moving along it buys fit and costs explanation.
- Prefer the simple method when you can name the behaviour, must explain each alert, have little history, or have nobody to own a model.
- ML helps with many weak features, large sets of labelled examples, grouping similar entities, and putting work in order.
- Both need the same evidence: clean history, a test on other data, known cases, a reason an analyst can read, and a plan for change.
- **Practical takeaway:** ask every supplier for alerts per day and useful alerts per day in your environment, and make the model beat your own simple baseline first.

## References

- *Advanced threat detection with User and Entity Behavior Analytics (UEBA) in Microsoft Sentinel*, 2026, Microsoft Learn: https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics
- *Use customizable anomalies to detect threats in Microsoft Sentinel*, 2026, Microsoft Learn: https://learn.microsoft.com/en-us/azure/sentinel/soc-ml-anomalies
- *Risk detection types and levels*, Microsoft Entra ID Protection, 2026, Microsoft Learn: https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks
- *anomalydetection* command, Splunk Enterprise 10.9 SPL Search Reference, Splunk: https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.9/search-commands/anomalydetection
