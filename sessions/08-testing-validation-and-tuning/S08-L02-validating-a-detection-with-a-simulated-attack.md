# S08-L02 — Validating a detection with a simulated attack

## Overview

The surest way to learn whether a detection fires is to carry out the behaviour it targets, safely, and watch. This lesson shows how to choose and plan such a test, introduces a public library of ready-made ones, and sets out the record that lets somebody else repeat your test and get the same answer. A test that cannot be repeated is an anecdote.

## Learning objectives

- **DE101-S08-O2** Validate a detection with simulated technique execution, and record the result reproducibly

## 1. Simulated technique execution

**Simulated technique execution** means carrying out the behaviour of an attack technique on purpose, in a controlled way and with permission, to see what it leaves in the logs and whether a detection fires. The action is real; the intent and the damage are not. It is the usual way to run the positive test of an end-to-end test (Lesson S08-L01).

It can be done at three sizes:

| Size | What it is | What it answers | What it costs |
|---|---|---|---|
| A single action | One command or click that produces the behaviour once | Does this detection fire on this behaviour? | Minutes; one machine; one tester |
| A chain of actions | Several techniques in the order an attacker might use them | Which steps do we see, and can we connect them? | Days; several systems; a plan |
| A red team exercise | A team acting as an intruder with a goal, choosing its own methods | Would we notice and respond, including to things we did not think of? | Weeks; senior approval; an incident response plan |

A **red team** is a group authorised to act as an attacker against its own organisation. A **purple team** exercise is one in which attackers and defenders work together, openly, running an action and checking the detection before moving to the next.

For validating one detection, the single action is nearly always the right size. It is quick enough to repeat after every change, and when it fails there is only one thing to investigate. The larger exercises have another purpose: they find the behaviours you have no detection for. Their results feed the backlog of Session 02 and, as Lesson S08-L03 shows, they give you known cases to measure against.

The Palantir ADS framework, which Session 05 used for documentation, asks for exactly this. Its Validation section says that "Each alert / detection strategy must have true positive validation", and it names a script "such as Red Canary's Atomic Red Team Tests" as one way to provide it. It adds a blunt rule for detections that nobody can make fire: "the alert may need to be broken down, refactored, or entirely discarded."

## 2. A public library of tests: Atomic Red Team

Writing every test yourself is slow. **Atomic Red Team** is a public project that its maintainers describe as "a library of tests mapped to the MITRE ATT&CK® framework." Its documentation says the tests are "focused, have few dependencies, and are defined in a structured format".

An **atomic test** is one entry in that library: a small, self-contained action for one ATT&CK technique. The library has a folder for each technique, holding the tests as a structured YAML file and as a page a person can read. Each test has:

- a name and a GUID (a unique identifier);
- a description and the platforms it runs on;
- **input arguments**, the values you may change, each with a default;
- the attack commands, and the program that runs them;
- where they apply, dependencies to put in place first, and cleanup commands to run afterwards.

Here is a real example, read from the library in December 2026. Under T1021.001, Remote Desktop Protocol, the first test is named "RDP to Remote Host" and described as "Attempt an RDP session via the Remote Desktop Client (mstsc) to an arbitrary remote host." Its input arguments are the target host, a domain, a user name and a password. The target's default is `127.0.0.1`, the machine itself. The commands store the password with the Windows `cmdkey` program and then start `mstsc` with the target; the cleanup stops `mstsc` and deletes the stored password.

Reading a test before you run it is not optional, and this one shows why. Three facts matter to a detection engineer:

1. The behaviour a detection sees is `mstsc.exe` starting, with a command line that names a server. Whether a session opens depends on the target and the password.
2. The test does more than the one thing. Storing a password with `cmdkey` is a second action, and may set off a different detection.
3. The commands run inside PowerShell, so the parent process of `mstsc.exe` is not what it would be if a person had started it from the Start menu. A detection that looks at parents may treat the two differently.

### Running tests from the library

The project's companion tool, **Invoke-AtomicRedTeam**, is described as "a PowerShell module to execute tests as defined in the atomics folder". At the time of writing (Dec 2026) its latest release is 2.3.0. Its documentation describes options to show a test's details without running it, to check and fetch prerequisites, to run tests by number, name or GUID, and to run the cleanup. It also keeps an execution log: by default a CSV file, `Invoke-AtomicTest-ExecutionLog.csv`, with the test's name and number, the time, the user and the host name. The documentation notes that the log "does not include the output seen on the screen", so a log entry shows that a test was started, not that it worked.

One line in that documentation is worth copying into your own practice. It says that running by GUID "is useful when scripting because the GUID's are guaranteed to not change, whereas the test number and test name for a given test may change." A record that says "ran test 1 for T1021.001" may point to a different test next year. A record with the GUID does not.

You do not have to use the tool, or the library. A test you write yourself, in two lines, is just as valid if it is planned and recorded in the same way. What the library offers is a starting point, a common vocabulary and somebody else's thought about what the technique looks like. It is not a measure of completeness: the project's own answer to whether it replaces a traditional red team is "No."

## 3. Permission and safety

A simulated attack looks like an attack, because it is meant to. Two of the project's own instructions belong at the top of any test plan. "Always ask your environment owner for permission before executing an atomic test." And, from the execution tool: "Executing atomic tests may leave your system in an undesirable state. You are responsible for understanding what a test does before executing."

Before any test, settle six things in writing:

1. **Who allowed it.** The owner of the system and the SOC lead, by name, for this test and this time window.
2. **Where it runs.** The project recommends a machine "that mimics the build of your environment", with the security products active. Start there. Run in production only for the end-to-end confirmation, and only a test whose effects you understand completely.
3. **Which account is used.** A test account made for the purpose, not your own and never a colleague's. The bank's SOC has `soc.test01`. The account's name also lets anyone reading the alert later see what it was.
4. **What it changes.** List every change the test makes: a file, a setting, a stored password, a new account. If you cannot list them, you have not understood the test.
5. **How it is undone.** The cleanup, who runs it and how you confirm it worked. Cleaning up is itself an action: it may raise an alert of its own, and it must happen after the evidence has been collected.
6. **Who has been told.** The SOC lead always. Whether the shift knows depends on what you are testing: tell them if you are testing the logic, and agree with the lead not to if you are testing whether the alert is recognised.

Never use real customer or patient data, never use a real person's credentials, and never run a test whose harmful half you hope will be blocked. If the plan depends on the endpoint protection stopping the damage, the plan is wrong.

## 4. Plan the test before you run it

The difference between a test and a demonstration is that the expected result is written down first. If you decide what counts as a pass after seeing the outcome, almost anything can be made to look like one.

### Choose the action from the detection's goal

Start with the goal in the ADS document, not with the logic. If you read the logic and build an action that satisfies it, the test must pass and teaches you nothing. Ask instead: "What would the person we are worried about actually do?" Then ask a colleague who has not seen the logic to do it.

Then plan a small set, not one action:

| Test | Purpose | Expected result |
|---|---|---|
| Positive | The behaviour, done in the most likely way | One alert, with the right host, account and time |
| Variant | The same behaviour done another way: another tool, another spelling, another account type | An alert, or a blind spot already written in the ADS document |
| Negative | An action close to the behaviour that is allowed | No alert |

The variant row is where you learn most. A detection that passes its positive test and fails every variant is detecting your test, not the technique. When a variant fails, there are two honest outcomes: change the logic, or write the blind spot down.

### Beware of detecting the test itself

Atomic Red Team's own questions-and-answers page warns about weak detections built around the tool, giving as an example a rule that alerts on files run from the folder in which the tests are installed. It can pass test after test and never see an attacker. The same trap has quieter forms: a rule that matches a default value from the test, such as its task name, its file name or its target address. The guard is simple. Change the input arguments before you run the test, and read the logic for any value that came from the test rather than from the behaviour.

### Write the pass criterion

A pass criterion names what must appear, where, and by when. "One alert from this rule, naming the test account and host, in the review queue within one run of the detection" can be checked by anyone. "The detection should trigger" cannot. For a negative test the criterion needs a time as well: "no alert from this rule for this account and host in the two runs after the action." Without it, a negative test passes the moment you stop looking.

## 5. The test record

**Reproducible** means that another person, with the record alone, can run the same test and compare the result. The record is the product of the test. The alert will be closed and forgotten; the record is what lets you say in six months that something changed.

The course's **test record** has five groups of fields. A blank copy, `test-record-template.txt`, is in this session's lab downloads.

| Group | Fields | Why they are needed |
|---|---|---|
| What was tested | Detection name, rule version (commit or tag), test type | A result belongs to one version of the rule |
| What was done | Exact action or command, test GUID if there is one, input arguments used, prerequisites | "Ran the RDP test" cannot be repeated |
| Where and who | Host and its build, account and its type, agent version, tester, who approved it | The same action on another build is another test |
| When | Start and end in UTC, cleanup time | Lets you find the events, and lets the SOC explain the alert |
| Result | Expected result, written before; observed result; event and alert ids; verdict; follow-up | Evidence that can be checked, not an opinion |

The verdict has four values, not two:

- **Pass**: the expected result was observed.
- **Fail**: the behaviour happened, and the expected result was not observed.
- **Not executed**: the behaviour did not happen, for example because a control blocked it or a prerequisite was missing. This says nothing about the detection.
- **Inconclusive**: you cannot tell which of the above is true. Say what is missing, and run it again.

The third value prevents a common mistake. If the endpoint product blocks the program before it starts, there may be no process start to detect. Recording a fail sends someone to repair logic that is not broken; recording a pass because "it was stopped anyway" hides the fact that the detection is still untested.

### An example: the bank's production test

Session 05 taught a detection for administrative tools started by users outside IT, and its release plan asked for one run of the positive test in production during the two-week trial. The bank's SOC did not use the library's test. It needed only the behaviour itself, one start of the remote desktop client, without a stored password. This is the record, shortened:

```text
Detection:        Administrative tool started by a user outside IT
Rule version:     tag detections-2026-12-23
Test type:        positive, end to end, in production
Action:           start  mstsc.exe /v:GMB-FS01  typed in the Run dialog; do not sign in; close the window
Test GUID:        none (own test)
Host:             GMB-WKS-DXB-028, head office workstation, standard build, Sysmon running
Account:          GMB\soc.test01 (SOC test account; not an IT account)
Approved by:      Karim Nassar, SOC lead
Date:             4 January 2027 (day 13 of the trial)
Expected:         one alert in the review queue naming soc.test01, GMB-WKS-DXB-028 and mstsc.exe,
                  within one run of the detection
Observed:         one alert, as expected
Verdict:          pass
Disposition:      benign true positive (authorised activity: planned SOC test)
Measured as:      of concern, so it counts as a true positive of the detection (Lesson S08-L03)
Cleanup:          window closed; nothing else was changed
Limits:           one tool of three; one workstation build; the start only, no session was opened
Repeat when:      the rule, the Sysmon configuration or the parser changes; otherwise in six months
```

Notice four things. The expected result names three values that can be compared. The disposition says that the activity was authorised, so nobody will later mistake it for an intrusion, and a separate line says how the alert counts when the detection is measured. The limits are stated by the tester, while they are fresh, rather than discovered by a reader. And the record says when it expires.

What does the pass prove? That on that date, the whole chain from a head office workstation to the review queue worked for one of the three tools. It does not prove that the detection sees the other two tools, or a renamed copy, which the ADS document already lists as a blind spot. Two more short tests would settle the first point. No test is needed for the second: the logic compares file names, so a renamed copy will not match, and the blind spot stands as written.

## 6. From one test to a habit

A single validated detection is useful. A habit of validating is what changes a team. Three practices help.

**Keep the record with the rule.** Store the test record in the repository beside the rule and its ADS document. Then a reviewer who sees a change to the logic also sees the test that must be run again, and the coverage map can take its "last test" date from one place.

**Turn results into rule tests.** After a production test, copy the event it produced, remove the personal details, and add it to the rule's sample events. Every future commit is then checked against something a real system wrote. A missed variant goes in too, once the logic has been changed to catch it.

**Repeat on purpose.** Choose an interval for each detection by its priority, and run the test again when it expires or when something it depends on changes. Automation can help: Invoke-AtomicRedTeam's documentation describes a continuous mode that works through a list of tests on a schedule. Automate only tests you have already run by hand and understood, on machines set aside for it. A scheduled test that nobody reads is another silent failure.

Two traps are worth naming before you start. The first is testing only what is easy. A library makes it tempting to run what it contains and report the number of tests passed, so begin with your own priority list and look for tests that fit it. The second is confusing the count of passes with protection. Twenty passes on twenty variants of one technique say less about your exposure than one honest fail on the technique your organisation fears most.

## Knowledge check

1. You plan to test a detection. A colleague suggests you simply run the action and "see what comes up". What do you lose by not writing the expected result first?

Answer: You lose the ability to fail. Without a stated result, any alert can be read as a success, including one from another rule, for another account or an hour late. A criterion written beforehand names the rule, the host, the account and the time limit, so that anyone can compare it with what happened.

2. During a test, the endpoint protection product stops the program before it starts, and the detection raises nothing. Which verdict do you record, and what do you do next?

Answer: Not executed. The behaviour the detection looks for did not take place, so the result says nothing about the detection. Record that the control blocked it, which is useful in itself, then arrange a test in which the behaviour can happen, for example on a lab machine with an approved exception, and run it again.

3. Why should cleanup be planned before the test rather than after it?

Answer: Some changes are easy to miss once the test is over, such as a stored password or a new account, and leaving them behind creates a real weakness. Planning also forces you to list every change the test makes, which shows whether you understand it, and lets the SOC expect any alert the cleanup itself causes.

## Key terms

- **Atomic Red Team** — A public library of small tests, each mapped to a MITRE ATT&CK technique, that security teams can run to test their detections and controls.
- **Atomic test** — One entry in the Atomic Red Team library: a small, self-contained action for one ATT&CK technique, with its commands, input arguments and cleanup.
- **Purple team** — Attackers and defenders working together openly, running an action and checking its detection before moving to the next.
- **Red team** — A group authorised to act as an attacker against its own organisation, to show whether an intrusion would be noticed and handled.
- **Reproducible** — Able to be repeated by another person from the written record alone, so that the two results can be compared.
- **Simulated technique execution** — Carrying out the behaviour of an attack technique on purpose, under control and with permission, to see what it leaves in the logs and whether a detection fires.
- **Test record** — The written account of one test: the rule version, the exact action, the system and account, the times, the expected and observed results, the verdict and the limits.

## Summary

- For one detection, carry out one small action that a real intruder would take, chosen from the detection's goal and not from its logic.
- Atomic Red Team offers ready-made tests by technique. Read each test before running it, change its default values, and cite it by GUID.
- Get permission, use a test account and a suitable machine, list every change, and plan the cleanup before you start.
- Write the expected result first, and use four verdicts: pass, fail, not executed and inconclusive.
- **Practical takeaway:** write your next test record so that a colleague who was not there could repeat the test tomorrow. Then ask one to try.

## References

- *Atomic Red Team* (README, December 2026), Red Canary (GitHub): https://github.com/redcanaryco/atomic-red-team
- *Atomic Red Team wiki* (Getting Started; FAQs), Red Canary (GitHub): https://github.com/redcanaryco/atomic-red-team/wiki
- *T1021.001 atomic tests*, Atomic Red Team, Red Canary (GitHub): https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1021.001/T1021.001.md
- *Invoke-AtomicRedTeam*, v2.3.0 (2025), Red Canary (GitHub): https://github.com/redcanaryco/invoke-atomicredteam
- *Invoke-AtomicRedTeam wiki* (Execute Atomic Tests; Execution Logging; Continuous Atomic Testing), Red Canary (GitHub): https://github.com/redcanaryco/invoke-atomicredteam/wiki
- *Alerting and Detection Strategies Framework* (Validation section), Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework/blob/master/ADS-Framework.md
- *Remote Services: Remote Desktop Protocol (T1021.001)*, ATT&CK v20.1, MITRE: https://attack.mitre.org/techniques/T1021/001/
