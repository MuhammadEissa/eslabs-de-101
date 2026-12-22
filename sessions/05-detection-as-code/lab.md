# Lab 05 — A documented Sigma rule and a rule review

## Objectives

By the end of this lab you will be able to:

- **DE101-S05-O1** Write a rule in Sigma and explain what converts cleanly to a SIEM query and what does not.
- **DE101-S05-O2** Document a detection using a structured format (goal, categorisation, strategy, technical context, blind spots, false positives, validation, response).
- **DE101-S05-O3** Use Git for detections: branches, pull requests, review checklists, history. This lab practises them on the files, without Git: you name the branch a change should come from, review it with the checklist, write the review as pull-request comments tied to line numbers with a decision, and write the commit message for the fix.

Time: about 60 minutes of work in class, followed by a 10-minute debrief. In class you write the rule and the ADS document and start your review; you **finish the review as homework** and give it to the author before Session 06. On your own, allow about 3 hours, because you review both samples (Task 6). No SIEM, no Git and no software beyond a text editor and a spreadsheet is needed.

## Scenario

Gulf Meridian Bank is a fictional UAE bank. Its SOC lead, Karim Nassar, has decided that every detection the team runs will move into the bank's detection repository, `gmb-detections`, as a Sigma rule with an ADS document beside it, and that nothing enters the repository without a review against the team's checklist. Two of the detections written in Session 04's lab go first.

You are one of the bank's detection engineers. You will take **one** of the two detections below, write it as a Sigma rule that meets the bank's metadata policy, check it against the specification and against the bank's data, and document it in all nine sections of the ADS framework. Then you will act as the reviewer for someone else's rule and document: work through the checklist, check what you can against the data, and write a pull-request review with line-by-line comments, a decision and the commit message for the fix.

## Before you start

**Files.** Download these from this lesson's resources.

- `gmb-windows-security.csv` and `gmb-windows-security.json`: Windows Security events 4624 (an account was successfully logged on), 4625 (an account failed to log on) and 4697 (a service was installed in the system), from Session 04.
- `gmb-sysmon.csv` and `gmb-sysmon.json`: Sysmon event 1 (process creation), from Session 04.
- `sigma-rule-template.txt`: the Sigma rule template for this lab.
- `ads-template.txt`: the nine ADS section headings, in Palantir's names and order, with this course's prompts.
- `review-checklist.txt`: the bank's review checklist, in five parts, and the two decisions.
- `pr-review-template.txt`: the template for your pull-request review.
- `sample-a-rule.txt`, `sample-a-ads.txt`, `sample-b-rule.txt`, `sample-b-ads.txt`: two rules with their ADS documents, submitted for review by the bank's team, for learners who review a sample instead of a peer's rule (Task 6).

The CSV and JSON lines files of a set hold the same events with the same `event_id` values; use whichever suits your tool. They are the same files as in Session 04.

**Time window.** The files cover 17 November 2026 from 00:00:00 UTC up to, but not including, 18 November 2026 00:00:00 UTC. Every time is UTC, in the `timestamp_utc` column, written `YYYY-MM-DD HH:MM:SS`.

**Columns.** `event_id` is the course's id for one event, such as `GMB-SEC-000123`; `windows_event_code` is the Windows event number; `host` is the computer that logged the event. The other columns are named as in Microsoft's documentation for each event, for example `TargetUserName`, `IpAddress`, `LogonType`, `ServiceName` and `ServiceFileName` in the Security file, and `Image`, `CommandLine`, `User` and `ParentImage` in the Sysmon file. A column that does not apply to an event is empty, and some fields hold `-` where there is no value. In a Sigma rule, write `EventID` for the Windows event number; it corresponds to `windows_event_code`. Every other field name must be a column name exactly as the header row writes it.

**Method without a SIEM.** As in Session 04: open the CSV in a spreadsheet, freeze the header row and turn on filters. To check a rule against the data, apply each part of its `detection` section as a filter: each selection keeps rows, each filter removes rows, and the condition says how they combine. Sigma matches text values without regard to letter case; check how your spreadsheet's filters treat case, as Session 04's lab showed, and add a helper column with a `LOWER` function if you need one. For a rule with a regular expression, filter the column for text containing the expression's fixed part (for example, contains `-enc`), then read each remaining row against the expression. For a rule with a case-sensitive modifier, compare the value exactly, letter case included.

**Bank facts for your documentation.** From the bank's records, for the Technical Context and Blind Spots sections:

- Sysmon runs on the 1,240 workstations of the head office workstation group (both main sites) and on 38 core data centre servers and the 6 domain controllers. The 610 branch workstations do not run it yet.
- Event 4697 is written by the domain controllers, by all 420 member servers (the 40 head office servers built from one image only since 9 November 2026), and by workstations.
- Addresses: the data centre servers in the course files have addresses `10.10.0.x`; Dubai main office workstations are `10.20.1.x` (GMB-WKS-DXB-001 is `10.20.1.11`); Abu Dhabi head office workstations are `10.30.1.x`; remote access VPN users are in `10.99.0.0/16`.

**The two detections you may choose from.** These are the bank's rules, exactly as Session 04's lab stated them. Your Sigma rule must implement the one you choose as written.

*Choice 1: encoded PowerShell outside the deployment agent* (Sysmon file). Detect a process start (Sysmon event 1) where all three of these hold:

- **The program is PowerShell**: the file name at the end of `Image` (after the last backslash) is `powershell.exe` or `pwsh.exe`, in any letter case.
- **The command line uses the encoded-command parameter**: a word in `CommandLine` (words are separated by spaces; ignore double quotes) is `-EncodedCommand` or any shortened form of it from `-enc` upwards, in any letter case. So `-enc`, `-enco`, `-encod` and so on up to `-encodedcommand` all count; a word that starts `-enc` but then differs from `-encodedcommand`, or a word shorter than `-enc`, does not.
- **The parent is not the approved agent**: `ParentImage` is not exactly `C:\Program Files\Meridian\DeployAgent\mdagent.exe`, compared without regard to letter case. That full path is the only approved source of encoded commands at the bank.

*Choice 2: new service outside the approved folders* (Security file). Detect a new service (event 4697) whose `ServiceFileName` does not start with one of the approved folders: `C:\Windows\`, `C:\Program Files\` or `C:\Program Files (x86)\`. Ignore a leading double quote at the start of `ServiceFileName`, and ignore letter case.

Session 04's third detection, a successful logon after repeated failures, is not offered here: its "followed by" step needs a correlation rule, and whether such a rule matches its goal depends on how a converter builds the time window (Lesson S05-L01), which a reviewer cannot check from the files.

**The bank's metadata policy** (Lesson S05-L04). Every rule in `gmb-detections` carries: an `id` that is a new version 4 UUID; a specific `title`; a `description`; `status: experimental` for a new rule (`stable` only after a completed trial); `author`; `date` as `YYYY-MM-DD`; `tags` with one ATT&CK tactic and at least one technique; a `level`; at least one real entry under `falsepositives`; positive and negative tests; and an ADS document with all nine sections, none empty. For a correlation, these fields go on the correlation rule; base rules carry title, id or name, logsource and detection only.

## Tasks

### Part A: write and document the rule

1. **Choose** Choice 1 or Choice 2 and write its name at the top of your submission. In a class, try to make sure both choices are taken, so that reviewers see a detection they did not write.
2. **Write the Sigma rule** from `sigma-rule-template.txt`. It must implement the bank's rule exactly as stated above and meet the metadata policy. If any part of the bank's rule cannot be expressed exactly, or depends on how a converter or backend treats it (for example a regular expression, or quote handling at the start of a value), say so in the `description`.
3. **Check the rule against the specification** yourself, using Part F of `review-checklist.txt`. Fix what fails.
4. **Check the rule against the data** with the method above: apply its selections and filters to the right course file and count the events it selects. Then read the events it removed that come closest to matching, and confirm each is removed for the reason the bank's rule gives. Write down the count.
5. **Write the ADS document** from `ads-template.txt`: all nine sections, Goal, Categorization, Strategy Abstract, Technical Context, Blind Spots and Assumptions, False Positives, Validation, Priority and Response. Give an assumption for every constant in your rule. In Validation, give a positive test and a negative test that someone could repeat on a bank system, and the count your rule selected on the course files (the count only, no `event_id` values).

### Part B: review another rule

6. **Get a rule to review.** In class, swap your rule and ADS document with another learner, preferably one who took the other choice. Review a sample instead of a peer's rule if you have no peer, or if you have not yet submitted Lab 04 (your own rule may still be reviewed by others): `sample-a-rule.txt` with `sample-a-ads.txt`, or `sample-b-rule.txt` with `sample-b-ads.txt`. If you are working on your own, outside a class, review **both** samples. Each sample's ADS document states its goal; check the rule against the course file that goal needs.
7. **Work through the checklist.** Mark every item of `review-checklist.txt` PASS, FAIL or N/A, with a note for each FAIL. For item L4, apply the reviewed rule's selections and filters, combined as its condition says, to the course file it should read; write the count you get and whether it fits the rule's Goal.
8. **Write the pull-request review** with `pr-review-template.txt`: the branch name the change should come from, by the naming rule in Lesson S05-L03; one comment for each finding, tied to the file and line number, labelled must fix or suggestion, with its checklist item; the decision, approve or request changes; the change the author should make first; and the commit message the author should use for the fix.
9. **Give the review to the author** (homework, before Session 06) and read the one you receive. You do not have to change your own rule for this lab, but note in one or two sentences which comment you agree with and which, if any, you would challenge.

## What to submit

**The limit.** One answer holds at most 20,000 characters, counting spaces and line ends, and no attachment. Text beyond that is lost, and you may see no warning. Keep yours under 18,000.

Submit one answer through the practical "Lab 05 deliverable" on the platform, with three parts:

1. **Your Sigma rule**, copied from your filled-in template, with the name of the choice you took.
2. **Its ADS documentation**, with all nine sections.
3. **Your pull-request review** of another rule: whose rule it was (the learner's name, or Sample A or Sample B); your completed checklist as one line for each item (its code and PASS, FAIL or N/A, with a note for each FAIL; do not paste the item texts); and your filled-in `pr-review-template.txt` (branch name, line-numbered comments, the L4 count, the decision, the first change and the commit message for the fix). If you reviewed another learner's rule, paste their rule and document, with line numbers, above your review. If you worked on your own, include a review of each sample.

Nothing in the submission depends on Splunk, Git or any conversion tool.

## If you have Splunk

This section is optional. The answers are the same whichever path you use, and no mark depends on it.

- If you load the course files into Splunk as Session 04's lab described (index `de101`, source types `de101:security` and `de101:sysmon`, which are course names), you can also write your rule's SPL and compare its result with your spreadsheet count. If they differ, treat the difference as a finding and work out which one applied the bank's rule correctly.
- If you want to try converting your rule, Lesson S05-L01 lists sigma-cli's documented steps. A converted query is a starting point to read, not an answer: compare it line by line with your rule, note every difference, and say in your rule's `description` anything that did not convert as you meant. The course's own conversion run did not add any condition for a `process_creation` log source, for example.

## References

- *Sigma rules specification*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- *Sigma modifiers appendix*, v2.1.0 (2025), SigmaHQ: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md
- *Alerting and Detection Strategies Framework*, Palantir Technologies (GitHub): https://github.com/palantir/alerting-detection-strategy-framework
- *4697(S): A service was installed in the system*, Microsoft Learn: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697
- *Sysmon*, Microsoft Sysinternals: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- *sigma-cli* README, SigmaHQ: https://github.com/SigmaHQ/sigma-cli
