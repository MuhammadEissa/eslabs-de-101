# S02-L01 — Navigating MITRE ATT&CK

## Overview

Every detection requirement in this session ends up written in the vocabulary of MITRE ATT&CK, and so does almost every coverage report you will ever be shown. You have probably met ATT&CK as a tag on an alert or a coloured grid on a slide. This lesson teaches you to read it properly: how it is organised, what a technique page tells a detection engineer, how ATT&CK now structures its detection guidance, and why a filled-in ATT&CK grid is not a measure of how well you would detect anything.

## Learning objectives

- **DE101-S02-O1** Navigate MITRE ATT&CK (tactics, techniques, sub-techniques, data sources, detection notes) and its limits as a coverage measure

## 1. What ATT&CK is, and where its content comes from

**MITRE ATT&CK** is MITRE's public knowledge base of attacker behaviour. In MITRE's own words it is "a knowledge base of cyber adversary behavior and taxonomy for adversarial actions across their lifecycle". MITRE started it in 2013 to record the tactics, techniques and procedures that attackers used against Windows enterprise networks, as part of a research project on detecting attackers after they had got in. That origin matters to you: ATT&CK was built by people trying to detect intrusions with endpoint data, and its structure still reflects that purpose.

Three facts about ATT&CK shape how you use it.

**It is versioned, and it changes.** At the time of writing (Dec 2026) the current version is **ATT&CK v20.1**, released on 13 October 2026. MITRE's FAQ says ATT&CK is updated "Bi-annually". Its versions page explains the numbering: each main release increases the major number (v19 to v20), and the minor number increases for small releases such as typo and data corrections. The previous versions were v19.2 (April to October 2026) and v18.1 (October 2025 to April 2026). Every mapping you write should say which version it used, for reasons section 5 makes clear.

**It is built from what has been seen and reported.** MITRE states that "Publicly available threat intelligence and incident reporting is the main source of data in ATT&CK." ATT&CK describes behaviour that someone observed, wrote up and published. It is not a list of everything an attacker could do.

**It has three domains.** MITRE's Get Started page describes three technology domains: **Enterprise** (traditional enterprise networks and cloud technologies), **Mobile** and **ICS** (industrial control systems). Within each domain, techniques apply to **platforms**, which may be an operating system or an application. Enterprise platforms include Windows, Linux, macOS, network devices and containers, and cloud platforms such as infrastructure as a service (IaaS), software as a service (SaaS), Office Suite and Identity Provider. This course uses the Enterprise domain throughout.

## 2. Tactics, techniques, sub-techniques and procedures

ATT&CK has four core ideas. You use the words loosely every day; ATT&CK gives each one a precise meaning, and the precision matters when you map a behaviour.

- A **tactic** is the attacker's tactical goal: the reason for performing an action. MITRE's FAQ: "Tactics represent the 'why' of an ATT&CK technique or sub-technique." Example: Credential Access.
- A **technique** is how the attacker achieves that goal by performing an action. "Techniques represent 'how' an adversary achieves a tactical goal by performing an action." Example: OS Credential Dumping.
- A **sub-technique** is a more specific description of the behaviour, at a lower level than its technique. Example: LSASS Memory, a sub-technique of OS Credential Dumping.
- A **procedure** is the specific way a particular attacker carried out a technique or sub-technique in the wild. ATT&CK records procedures in the "Procedure Examples" section of each technique page.

The distinction between a sub-technique and a procedure trips people up. A sub-technique is a category in ATT&CK's catalogue; a procedure is one real implementation. MITRE's own example is an attacker using PowerShell to inject into the process that handles sign-ins in order to dump credentials: that single procedure, MITRE notes, contains several techniques at once, covering PowerShell, process injection and credential dumping. One sentence in a threat report can therefore map to more than one technique, which Lesson S02-L02 practises.

### The identifiers

Each object has an identifier, and you will write these in requirements, rule tags and coverage maps:

| Object | Identifier format | Example in v20.1 |
|---|---|---|
| Tactic | TA followed by four digits | TA0006 Credential Access |
| Technique | T followed by four digits | T1059 Command and Scripting Interpreter |
| Sub-technique | Technique id, a full stop, three digits | T1059.001 PowerShell |

A sub-technique's name is written after its technique's name, with a colon: T1059.001 is "Command and Scripting Interpreter: PowerShell".

### The Enterprise tactics in v20.1

ATT&CK v20.1 has 15 Enterprise tactics. The tactics page and the v20 release notes both give that number. The names and MITRE's one-line descriptions, shortened here, are:

| Id | Tactic | The attacker is trying to... |
|---|---|---|
| TA0043 | Reconnaissance | gather information to plan future operations |
| TA0042 | Resource Development | establish resources to support operations |
| TA0001 | Initial Access | get into your network |
| TA0002 | Execution | run malicious code or instructions on a system |
| TA0003 | Persistence | maintain their foothold |
| TA0004 | Privilege Escalation | gain higher-level permissions |
| TA0005 | Stealth | hide and conceal their actions, appearing as normal behaviour |
| TA0112 | Defense Impairment | break security mechanisms, pipelines and tooling so defenders cannot see or trust what is happening |
| TA0006 | Credential Access | steal account names and passwords |
| TA0007 | Discovery | figure out your environment |
| TA0008 | Lateral Movement | move through your environment |
| TA0009 | Collection | gather data of interest to their goal |
| TA0011 | Command and Control | communicate with compromised systems to control them |
| TA0010 | Exfiltration | steal data |
| TA0040 | Impact | manipulate, interrupt or destroy your systems and data |

ATT&CK's names keep MITRE's American spelling ("Defense Impairment"), as Session 01 kept Bianco's "artifacts". If you learned ATT&CK from an older version, some of these names may be new to you. That is the first lesson in reading ATT&CK: check the current site, not your memory.

Two properties of tactics matter for detection work. First, they are not a sequence. MITRE's FAQ says "ATT&CK Tactics are unordered and may not all occur in a single intrusion". The table's order is a convenient reading order, not a timeline. Second, one technique can serve several tactics. On the v20.1 page for T1078 Valid Accounts, the tactics listed are Stealth, Persistence, Privilege Escalation and Initial Access, because using a stolen but legitimate account can achieve any of those goals.

The first two tactics, Reconnaissance and Resource Development, describe work the attacker mostly does before touching your systems, such as registering domains or building infrastructure. Your own logs rarely see it. Keep that in mind when you extract behaviours from a threat report: some real attacker behaviour is outside your view.

## 3. Reading a technique page

A technique page is where a detection engineer spends most time in ATT&CK. Take the v20.1 page for T1059.001 Command and Scripting Interpreter: PowerShell, which Session 01 used as an example, and read it from top to bottom.

1. **Description.** What the behaviour is and how attackers use it. The T1059.001 page notes, for example, that PowerShell commands can run "without directly invoking the powershell.exe binary". For a detection engineer that sentence is a warning: a detection that looks only for the program name `powershell.exe` misses a documented variation.
2. **The information box.** The id (T1059.001); "Sub-technique of" (T1059); the tactic (Execution); the platforms (Linux, Windows, macOS); the object's own version (1.6) and its created and last-modified dates; and a version permalink, a link to this exact version of the page.
3. **Procedure Examples.** Real-world uses of the technique by named groups and software, each with a reference. This is where you see the variety of ways one technique is carried out.
4. **Mitigations.** Controls that prevent or limit the technique. They are not detections, but they tell you what the environment might already block.
5. **Detection Strategy.** A table that links the technique to one or more detection strategies and their analytics, with columns for the strategy's id and name, the analytic's id and a description of the analytic. Section 4 covers this.
6. **References.** The sources behind the page.

Use the version permalink whenever you cite a page in a requirement or a coverage map, so that your citation does not silently change meaning when ATT&CK changes.

### Ids are not permanent

Here is what you would have seen if you opened an older address on attack.mitre.org on 22 December 2026. The address for T1562.001, an id many teams still have in their rule tags, took the browser straight to **T1685 Disable or Modify Tools**, a technique under the tactic **Defense Impairment**. The current page lists seven sub-techniques under T1685, from T1685.001 to T1685.007. A coverage spreadsheet or a set of rule tags that still uses the old id now points at something ATT&CK v20.1 no longer lists under that number. Nothing errors, nothing alerts, and your coverage report quietly becomes wrong. Treat an ATT&CK version change like any other change to a dependency: check your mappings against the new version.

## 4. How ATT&CK now structures detection guidance

The part of ATT&CK most useful to a detection engineer has changed recently, and the older structure is still widely quoted, so it is worth being exact.

**Data sources were deprecated in the ATT&CK v18 release in October 2025.** The data sources page says it "will remain available for reference, but no new data sources will be added to the framework." If a colleague, a training course or a vendor document tells you to find a technique's "data sources" on its page, they are describing the older model. Keep the two meanings apart: in this course, a *data source* is the system or log that records the activity a detection needs (Session 01's definition), whereas ATT&CK's *data sources* were a type of object in its catalogue, now deprecated.

Since v18, detection guidance is organised in three linked objects:

| Object | Id format | What MITRE says it is |
|---|---|---|
| **Detection strategy** | DET followed by four digits | "Detection strategies define high-level approaches for detecting specific adversary techniques." They "serve as containers that organize multiple platform-specific analytics into cohesive detection methodologies." |
| **Analytic** | AN followed by four digits | "Analytics contain platform-specific detection logic and represent the implementation details of a detection strategy." |
| **Data component** | DC followed by four digits | "Data Components identify the specific properties/values relevant to detecting a given ATT&CK technique or sub-technique." |

The chain runs: **technique → detection strategy → analytics (one or more per platform) → data components**. MITRE publishes hundreds of detection strategies and more than a thousand analytics; the exact counts differ between the site's index pages and the release notes, so check the site rather than quoting a number.

### One strategy, read in full

On the T1059.001 page, the Detection Strategy table lists **DET0455 Abuse of PowerShell for Arbitrary Execution**, with one analytic, **AN1252**, for Windows. The analytic's description begins: "Detects behavioral chains where PowerShell is launched with encoded commands, unusual parent processes, or suspicious modules loaded". Opening DET0455 shows two things for that analytic.

**Log Sources**, a table with three columns: the data component, a log source name and a channel. For AN1252 the rows are:

| Data component | Name | Channel |
|---|---|---|
| Process Creation (DC0032) | WinEventLog:Sysmon | EventCode=1 |
| Command Execution (DC0064) | WinEventLog:PowerShell | EventCode=4103, 4104, 4105, 4106 |
| Process Metadata (DC0034) | WinEventLog:PowerShell | EventCode=400, 403 |
| Module Load (DC0016) | WinEventLog:Sysmon | EventCode=7 |

The entries in the Name and Channel columns are ATT&CK's own: its labels for log sources and the event codes it lists. They are not necessarily the names your SIEM uses for the same data, and the event codes should be checked against the product's own documentation before you rely on them. Session 03 deals with that translation.

**Mutable Elements**, a table of fields with descriptions. For AN1252 they include `CommandLinePattern`, `ParentProcessName`, `TimeWindow`, `LoadedModuleList` and `ScriptBlockLengthThreshold`. ATT&CK does not define the term on these pages; read a **mutable element** as a part of the analytic that the page itself marks as adjustable, such as a pattern, a list, a threshold or a time window. You have met the idea before under another name. In Session 01, every constant in a detection needed a stated assumption. In effect, mutable elements are the constants the analytic leaves for you to set for your own environment: its descriptions use words such as "Adjustable" and "Tuneable".

A data component also has its own page. The page for **DC0032 Process Creation** describes the event "in which a new process (executable) is initialized by an operating system" and lists log sources from several platforms, from Linux audit records to Android logs. Data components are the right vocabulary for the "data needed" line of a requirement, which Lesson S02-L03 teaches: they describe what must be recorded, without naming your product.

### Read the guidance critically

An analytic is guidance, written for many organisations at once. It is not a rule ready to run, and some of it will not fit your data. One example: **DET0487 Distributed Password Spraying via Authentication Failures Across Multiple Accounts**, the strategy for T1110.003 Password Spraying, has a Windows analytic (AN1336) whose mutable elements include `PasswordReuseThreshold`, described as the "Number of distinct accounts a password is used against before alerting". The fields Microsoft documents for Windows event 4625, which that analytic lists among its log sources, include no password, so that constant cannot be measured from those events as Microsoft documents them. The idea of the analytic, many accounts failing from one pattern of activity, is still sound. The lesson is to treat every analytic as a starting point, and to check each element against the data you actually have.

## 5. The limits of ATT&CK as a coverage measure

The most common use of ATT&CK in a SOC is a **coverage claim**: a grid of techniques, coloured green where "we have a detection". MITRE itself warns against reading that grid as proof. Its Get Started page has a section headed "How should I not use ATT&CK?". Three of its points, quoted:

> "Don't try to achieve 100% coverage." — MITRE, *Get Started*, attack.mitre.org

> "Don't shout 'Bingo' when you have one technique." — MITRE, *Get Started*, attack.mitre.org

> "Remember the ATT&CK matrix only documents observed real-world behaviors." — MITRE, *Get Started*, attack.mitre.org

The same section adds that a single way of performing a technique "doesn't mean it's time to declare success and color a box green", because "Adversaries have multiple ways they can perform most techniques." ATT&CK's Terms of Use go further: "Using the information contained within ATT&CK to address or cover full categories of techniques will not guarantee full defensive coverage".

A practitioner can add reasons of their own, each of which you have already met in this course:

- **A technique is a category, not a behaviour you can test.** T1059.001 covers every malicious use of PowerShell. A detection for encoded commands covers one procedure family inside it. Colouring the whole technique green because of one procedure overstates coverage, which is exactly MITRE's "Bingo" warning.
- **ATT&CK knows nothing about your data.** A technique can be "covered" by a rule whose data arrives from a third of your hosts. Session 01's head office servers that did not record service installation events are this problem.
- **ATT&CK knows nothing about whether your rule works.** A rule that has never been tested, or that failed silently after a log source changed, still carries its technique tag.
- **ATT&CK knows nothing about whether anyone acts.** A detection whose alerts are closed in bulk every shift has, in practice, no recall. The tag is still there.
- **ATT&CK does not weigh techniques for you.** Every cell in the grid looks the same size. MITRE's own advice is that "Not every tactic or technique will apply to everyone" and that you should "Prioritize ones that are most relevant to you". Lesson S02-L04 teaches that prioritisation.
- **ATT&CK is incomplete by design.** It records what was observed and published. Activity in a region or sector that is reported less often is under-represented, which is why MITRE also advises you to "Leverage your own intelligence sources".
- **ATT&CK changes.** As section 3 showed, ids move between versions. A coverage map without a version is a map of an unknown territory.

None of this makes ATT&CK less useful. It is the best shared vocabulary detection engineering has: it lets a threat report, a requirement, a rule tag and a coverage map talk about the same behaviour. The mistake is to use the vocabulary as the measurement. Lesson S02-L05 shows how to build a coverage map that records the evidence behind each cell, so that "a rule exists" and "we would detect it" are never confused.

## Knowledge check

1. A colleague says, "ATT&CK lists the data sources for each technique, so we just check those against our SIEM." What is out of date in that statement, and where would you look instead in ATT&CK v20.1?

Answer: Data sources were deprecated in ATT&CK v18 (October 2025) and are kept for reference only. In v20.1, a technique page links to one or more detection strategies; each strategy holds platform-specific analytics, and each analytic lists its log sources by data component (for example Process Creation, DC0032) together with mutable elements to set for your environment.

2. What is the difference between a sub-technique and a procedure, and why does it matter when you mark a technique as covered?

Answer: A sub-technique is a category in ATT&CK's catalogue, a more specific form of a technique. A procedure is one real implementation by a particular attacker, recorded in Procedure Examples. A detection usually covers some procedures of a technique, not all of them, so marking the whole technique covered because one procedure is detected overstates coverage.

3. Your team's rule tags still use an ATT&CK id that, in v20.1, redirects to a different technique. What is the risk, and what practice prevents it?

Answer: The coverage map and any reporting built on the tags silently point at an id that now redirects to a different technique, so coverage is misreported without any error. Record the ATT&CK version with every mapping, and review tags and maps against each new ATT&CK release, as you would any other dependency change.

## Key terms

- **Analytic** — In ATT&CK, an object (id AN followed by four digits) that holds platform-specific detection logic for a detection strategy, with its log sources and mutable elements.
- **ATT&CK domain** — One of ATT&CK's three technology areas: Enterprise, Mobile and ICS (industrial control systems).
- **ATT&CK platform** — An operating system or application area within an ATT&CK domain, such as Windows, Linux, Identity Provider or SaaS, to which a technique applies.
- **Coverage claim** — A statement that an organisation can detect a technique, usually shown by colouring the technique in an ATT&CK grid.
- **Data component** — In ATT&CK, an object (id DC followed by four digits) that identifies the specific properties or values relevant to detecting a technique, such as Process Creation (DC0032).
- **Detection strategy** — In ATT&CK, an object (id DET followed by four digits) that describes a high-level approach for detecting a technique and groups the platform-specific analytics that implement it.
- **MITRE ATT&CK** — MITRE's public, versioned knowledge base of attacker behaviour, organised as tactics, techniques, sub-techniques and procedures, with linked detection guidance; v20.1 (13 October 2026) at the time of writing.
- **Mutable element** — A field in an ATT&CK analytic that the page marks as adjustable, such as a pattern, list, threshold or time window, to be set for the organisation's own environment.
- **Procedure** — The specific way a particular attacker carried out a technique or sub-technique in the wild, recorded in ATT&CK's Procedure Examples.
- **Sub-technique** — In ATT&CK, a more specific description of a technique's behaviour, with an id made of the technique id, a full stop and three digits, such as T1059.001.
- **Tactic** — In ATT&CK, the attacker's tactical goal, the reason for an action, such as Credential Access (TA0006).
- **Technique** — In ATT&CK, how an attacker achieves a tactical goal by performing an action, with an id of T followed by four digits, such as T1059.
- **Technique tag** — A field or label on a detection or alert that names the ATT&CK technique it detects.

## Summary

- MITRE ATT&CK v20.1 (13 October 2026) is a versioned knowledge base of observed, publicly reported attacker behaviour, in three domains; this course uses Enterprise, which has 15 tactics in v20.1.
- Tactics are the why, techniques the how, sub-techniques a more specific how, procedures one real implementation. Tactics are unordered, and one technique can serve several tactics.
- Since v18, detection guidance runs technique → detection strategy (DET) → analytics (AN) → data components (DC); data sources are deprecated. Mutable elements are the constants an analytic marks as adjustable, and analytics must be checked against your own data.
- Ids change between versions, so every mapping records its version. MITRE warns against chasing 100% coverage and against colouring a box green for one procedure.
- **Practical takeaway:** use ATT&CK as the shared vocabulary for requirements, tags and coverage, and never as the measurement of how well you detect.

## References

- *MITRE ATT&CK* (Enterprise, v20.1, 2026), The MITRE Corporation: https://attack.mitre.org/
- *Version History* (ATT&CK v20.1), The MITRE Corporation: https://attack.mitre.org/resources/versions/
- *Get Started*, MITRE ATT&CK: https://attack.mitre.org/resources/
- *Frequently Asked Questions*, MITRE ATT&CK: https://attack.mitre.org/resources/faq/
- *Enterprise tactics* (v20.1), MITRE ATT&CK: https://attack.mitre.org/tactics/enterprise/
- *Command and Scripting Interpreter: PowerShell* (T1059.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1059/001/
- *Abuse of PowerShell for Arbitrary Execution* (DET0455), MITRE ATT&CK v20.1: https://attack.mitre.org/detectionstrategies/DET0455/
- *Process Creation* (DC0032), MITRE ATT&CK v20.1: https://attack.mitre.org/datacomponents/DC0032/
- *Data Sources* (deprecated in v18), MITRE ATT&CK: https://attack.mitre.org/datasources/
- *Detection Strategies*, MITRE ATT&CK: https://attack.mitre.org/detectionstrategies/
- *Disable or Modify Tools* (T1685), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1685/
- *Terms of Use*, MITRE ATT&CK: https://attack.mitre.org/resources/legal-and-branding/terms-of-use
