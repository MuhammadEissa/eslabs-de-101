# S02-L02 — Extracting detectable behaviours from a threat report

## Overview

A threat report is the most common way new work arrives on a detection engineer's desk, and the most commonly wasted. Most teams copy its indicator appendix into a watchlist and file the rest. This lesson teaches a method for reading the rest: finding each thing the attacker did, rewriting it as a behaviour you could observe in your own data, mapping it to ATT&CK, and deciding honestly whether you could ever see it. The output is a list of candidate behaviours, which the next three lessons turn into requirements, priorities and coverage.

## Learning objectives

- **DE101-S02-O2** Extract detectable behaviours from a threat report

## 1. What a threat report gives you

You read threat intelligence already; this course needs one precise term. A **threat report** is a written account of attacker activity, from a vendor, a sharing group, a government agency or your own team, that describes what the attackers did and usually lists indicators. Reports differ in depth and purpose, but nearly all contain the two kinds of material Session 01 named: **the narrative**, which describes what the attacker did, and **the appendix**, which lists hashes, addresses and domains.

Session 01's Pyramid of Pain explained why the appendix is short-lived and the narrative is durable. This lesson is about the narrative. A detection engineer reads it asking one question of every sentence: *did the attacker do something here that our systems could record?*

Three other things in a report matter as much as the behaviours themselves, because they decide later whether a behaviour is worth a requirement:

- **Who was targeted.** Sector, region, size and the systems named. A report about attacks on banks in the Gulf is more relevant to Gulf Meridian Bank than one about manufacturers elsewhere, but only if the systems attacked are systems the bank has.
- **How the authors know.** First-hand incident response, a victim's own summary, or a summary of someone else's report. Each step away from the evidence loses detail and adds error.
- **How recent and how repeated.** A behaviour seen at three victims last month is stronger evidence than one seen once two years ago.

Note these as you read, next to each behaviour. Lesson S02-L04 uses them to score threat relevance.

## 2. A method for extraction

The method below is the course's own. Published guidance on mapping reports to ATT&CK exists, and the course's references point to MITRE's material on using ATT&CK for threat intelligence, but the steps and the template here are written for this course.

### Step 1: read the whole report once without marking it

Get the story first: who, when, how they got in, what they wanted, how it ended. Many single sentences make sense only once you know what came after them.

### Step 2: mark every action

Go through again and mark every sentence in which the attacker *does* something. Ignore sentences about impact, attribution, the authors' opinion or the victim's response, unless they contain an attacker action. Number the actions as you go.

### Step 3: rewrite each action as a behaviour statement

A **behaviour statement** is a one-sentence description of an attacker action, written in terms of what a system would record rather than what the attacker intended. The course template is:

> On *[which systems]*, *[which process, account or user]* *[does what]* *[to which object]*, which would be recorded as *[what kind of event]*.

For example, the report sentence "the attackers established persistence" becomes a behaviour statement only when the report says how: "On staff workstations, a program running from the user's profile folder creates a Run key entry pointing at itself, which would be recorded as a registry change." If the report never says how, you have no behaviour statement, only a tactic, and you write that down as a gap in the report.

### Step 4: decide whether it is detectable by you

A **detectable behaviour** is an attacker action that leaves a record in data your organisation collects or could reasonably collect, at a point where detecting it would still be useful. Ask three questions:

1. **Does it happen inside our view?** Registering domains, buying hosting and writing malware happen on the attacker's side. ATT&CK files much of this under Reconnaissance and Resource Development. You cannot detect it in your logs, though it may give you indicators.
2. **Do we have, or could we get, the system it happens on?** A behaviour on a product you do not run is not detectable by you, though it may say something about the attacker's habits.
3. **Is detecting it still useful?** Detecting the encryption of your file servers is detectable but late. Earlier steps in the same intrusion may be better targets. Record late behaviours anyway; they matter for prioritisation.

Mark each behaviour *detectable*, *not detectable by us* or *detectable only with data we do not collect*. The third category is important: it becomes a logging change, which Session 03 teaches.

### Step 5: map to ATT&CK

Find the technique, and the sub-technique where the report gives enough detail. Record the ATT&CK version. Section 4 covers how to map well.

### Step 6: note the data needed and the evidence

For each detectable behaviour, write in general terms what would record it, using ATT&CK data component names where they fit (for example, Process Creation), and note how strong the report's evidence is: how many victims, how recent, first-hand or not.

## 3. A worked extraction

Here is an extract from a sector note that Al Noor Health's threat intelligence lead received. It is written for this course, and the hospital groups in it are not named. The paragraph numbers are the note's own.

> **1.** In October 2026 two hospital groups in the region reported intrusions that began with emails to finance and procurement staff, each carrying a spreadsheet attachment named like an overdue invoice.
>
> **2.** Opening the spreadsheet and enabling its content started PowerShell with a long encoded command, which downloaded a program and saved it in the user's profile folder.
>
> **3.** The program added an entry to the user's Run key so that it started at every logon.
>
> **4.** It then read the passwords saved in the web browsers on the workstation and sent them, with a list of the files on the desktop, to the operators' server over the same connection it used to receive instructions.
>
> **5.** The operators registered their server domains in September. The server addresses and the program's hash are listed in the appendix.

Step 2 finds seven actions: send the emails; the user opens the attachment; the attachment starts encoded PowerShell; PowerShell downloads and saves a program; the program creates a Run key entry; the program reads browser passwords; the program sends passwords and a file list over its command channel. Paragraph 5 adds an eighth: registering domains.

Steps 3 to 6 give this table, mapped against ATT&CK v20.1:

| # | Behaviour statement | ATT&CK v20.1 | Detectable by Al Noor Health? | Data needed |
|---|---|---|---|---|
| 1 | Emails from outside the group, carrying a spreadsheet attachment, arrive at finance and procurement mailboxes | T1566.001 Phishing: Spearphishing Attachment | Yes, if email gateway logs are collected | Email gateway message logs with attachment type |
| 2 | On a workstation, a spreadsheet application starts PowerShell | T1204.002 User Execution: Malicious File; T1059.001 Command and Scripting Interpreter: PowerShell | Yes | Process Creation with the parent process |
| 3 | PowerShell runs with an encoded command | T1027.010 Obfuscated Files or Information: Command Obfuscation | Yes, if command lines are recorded | Process Creation with the command line |
| 4 | PowerShell writes a program file into a user's profile folder | (part of 2 and 3; see below) | Yes, if file creation is recorded | File creation events |
| 5 | A program running from a profile folder creates a Run key entry pointing at itself | T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Yes, if registry changes are recorded | Registry key changes with the process responsible |
| 6 | A program that is not a browser reads the browsers' saved password files | T1555.003 Credentials from Password Stores: Credentials from Web Browsers | Only with file access data the group may not collect | File access events on browser profile files |
| 7 | The same program sends data out over its command connection | T1041 Exfiltration Over C2 Channel | Partly: the connection is visible, the content is not | Network connection data with the process responsible |
| 8 | The operators register domains | Resource Development (no requirement) | No | None; the domains go to a watchlist with an expiry date |

Four points about this table are the lesson.

**One sentence, several behaviours.** Paragraph 2 holds three behaviours (rows 2, 3 and 4). Each would be detected by a different condition, so each is a separate candidate.

**Not every row needs its own technique.** Row 4, saving the downloaded program, is a step inside rows 2 and 3 rather than a separate goal. Recording it is still useful, because a file written by PowerShell into a profile folder is a good observable, but forcing every row onto its own technique id adds noise to the coverage map.

**The tactic is not the behaviour.** "Persistence" alone, without paragraph 3's detail, could not be a requirement. The Run key detail is what makes row 5 detectable.

**Detectable is not the same as detectable here.** Row 6 depends on data about file access that many organisations do not collect from workstations. That is recorded, not hidden. It becomes a decision about logging, not a silent gap.

### What happens to the appendix

The appendix's addresses, domains and hash are indicators. They are worth loading, with a source, a date added and an expiry date, as Session 01 taught. They are not detection requirements in this method, because a requirement describes a behaviour that will still matter when those values have changed.

## 4. Mapping to ATT&CK well

Mapping is a judgement, and two careful analysts will sometimes choose different techniques for the same sentence. The aim is a mapping that another analyst would accept and that helps the coverage map later. Five rules of thumb:

**Map the behaviour, not the tool.** "The operators used a free archiving program" maps to what the program was used for (packing collected data into archives), not to the program's name. A tool name is an observable of the kind Session 01 placed low on the Pyramid of Pain.

**Choose the sub-technique when the report supports it, and the technique when it does not.** "Started PowerShell" supports T1059.001. "Ran a script" supports only T1059 Command and Scripting Interpreter, because the report does not say which interpreter. Guessing the sub-technique is worse than choosing the parent, because a wrong sub-technique puts a false mark on the coverage map.

**Expect more than one technique per sentence.** MITRE's own FAQ gives an example of a single procedure that contains several techniques at once. Paragraph 2 above is the same: execution through a malicious file, PowerShell, and an encoded command.

**Expect more than one tactic per technique.** ATT&CK lists several tactics for some techniques. Record the technique once and note the tactic the report's context supports; do not create two rows.

**Do not map what the report does not say.** If a report says "the attackers moved laterally", there is no technique to map until it says how. Write "lateral movement: method not reported" and, if the gap matters, ask the report's authors.

### Check every id on the site

Look up every id on attack.mitre.org on the day you map, and record the version. Lesson S02-L01 showed that ids change: an id remembered from an older version may now redirect to a different technique. Copying ids from an old report, a vendor slide or memory is how wrong ids enter coverage maps.

### Let the detection strategy fill the data column

Once a behaviour is mapped, the technique page gives you a second opinion on the "data needed" column for free. Open the detection strategy that the technique page links to and read its analytics' log sources. For row 5 of the worked extraction, the v20.1 page for T1547.001 links to **DET0365 Detect Registry and Startup Folder Persistence (Windows)**. Its single analytic, AN1032, lists three data components: Windows Registry Key Modification (DC0063), Process Creation (DC0032) and File Creation (DC0039). The analytic's description speaks of registry changes under the Run and Startup keys "with new or unusual binary paths", followed by a process starting from a non-standard directory. That matches the extraction's reading: the registry change alone is not enough, and the file and the process that follow it are part of what makes it suspicious.

For row 6, T1555.003 links to **DET0037 Detect Suspicious Access to Browser Credential Stores**, whose analytics list File Access (DC0055), Process Access (DC0035) and Process Creation (DC0032). This is useful in two ways. It confirms that the behaviour needs file access data, which is why the extraction marked it "only with data we may not collect". And it names the data component (File Access) that a logging change request would have to deliver.

Two cautions from Lesson S02-L01 apply. The strategy is written for every organisation, so it may list data you do not need or cannot get; and its log source names are ATT&CK's labels, not your SIEM's. Use it to check that your data column is complete, not to copy it.

### Record your confidence

For each mapping, note whether it is **direct** (the report describes the behaviour in enough detail to choose the sub-technique) or **inferred** (you chose the technique from a vaguer description). Inferred mappings are useful, but the coverage map should be able to tell them apart from direct ones.

## 5. Reading for evidence, not for emphasis

A report's authors decide what to emphasise: the dramatic impact, the attacker's new trick, the part their product caught. Their emphasis is not your priority. Three habits keep your extraction honest.

**Read the quiet sentences.** The most detectable behaviour in a report is often in a subordinate clause: "using a contractor's account", "during the public holiday", "from the ward's shared kiosk". Details like these are often what separates a behaviour that looks like normal administration from one that does not.

**Separate what was seen from what was assumed.** "Investigators believe" and "the group assesses" are judgements. "Investigators found" is evidence. Note which is which next to each behaviour; it affects how much weight the behaviour gets.

**Do not discard behaviours that look ordinary.** Many intrusions use built-in tools, legitimate software and valid accounts, and ATT&CK has techniques for each. A behaviour that looks like normal administration may be exactly the one your environment cannot currently tell apart from normal administration. That is a reason to record it carefully, not to skip it.

### A note on volume

A long report can yield twenty or thirty candidate behaviours. That is normal. You are not committing to build them all. Extraction produces candidates; the next lessons decide which become requirements and in what order. The commonest mistake at this stage is to filter too early, keeping only the behaviours that look easy to detect, and so losing the ones that matter most.

### The output of extraction

At the end of this method you have, for each report, a table like the one in section 3: numbered behaviour statements, each with an ATT&CK mapping and version, a detectability judgement, the data needed and a note on the evidence. Keep the report's own paragraph numbers in the table, so that anyone can check your reading against the source. That table is the input to Lesson S02-L03.

## Knowledge check

1. A report says: "After gaining access, the attackers established persistence and began exploring the network." What can you extract from this sentence, and what should you write down?

Answer: Two tactics (Persistence and Discovery) but no behaviour: the sentence does not say how either was done, so there is no behaviour statement and no technique to map. Record it as "persistence: method not reported; discovery: method not reported" and, if the gap matters, ask the authors for detail.

2. Why does the worked extraction put "the operators register domains" in the table but write no requirement for it?

Answer: Registering domains happens on the attacker's side, outside the organisation's logs (ATT&CK's Resource Development), so it is not a detectable behaviour for the defender. The domains themselves are indicators, to be loaded with a source, a date added and an expiry date.

3. A report says only that the attackers "ran a script to collect system information". Should you map it to T1059.001 PowerShell?

Answer: No. The report does not say which interpreter, so it supports only the technique T1059 Command and Scripting Interpreter (plus whatever discovery behaviour the script performed, if described). Guessing the sub-technique would put a false mark on the coverage map; record the mapping as inferred at technique level.

## Key terms

- **Behaviour statement** — A one-sentence description of an attacker action, written as what a system would record: on which systems, which process or account does what to which object, and what kind of event would record it.
- **Detectable behaviour** — An attacker action that leaves a record in data the organisation collects or could reasonably collect, at a point where detecting it would still be useful.
- **Direct mapping** — An ATT&CK mapping where the report describes the behaviour in enough detail to choose the technique or sub-technique without guessing.
- **Inferred mapping** — An ATT&CK mapping chosen from a vaguer description, usually at technique rather than sub-technique level, and recorded as such.
- **Threat report** — A written account of attacker activity, from a vendor, sharing group, agency or the organisation's own team, describing what the attackers did and usually listing indicators.

## Summary

- Read the narrative, not just the appendix: mark every attacker action, then rewrite each as a behaviour statement in terms of what a system would record.
- Decide honestly whether each behaviour is detectable by you: inside your view, on systems you have, early enough to be useful. "Only with data we do not collect" is a result, not a reason to drop it.
- Map behaviours, not tools; choose the sub-technique only when the report supports it; expect several techniques per sentence; check every id on the current site and record the version and your confidence.
- Read the quiet details and separate evidence from assessment; the authors' emphasis is not your priority.
- **Practical takeaway:** for every report, produce a numbered table of behaviour statements with mapping, detectability, data needed and evidence, keyed to the report's own paragraph numbers.

## References

- *Get Started* (use cases, including threat intelligence), MITRE ATT&CK: https://attack.mitre.org/resources/
- *Frequently Asked Questions* (tactics, techniques, sub-techniques and procedures), MITRE ATT&CK: https://attack.mitre.org/resources/faq/
- *Phishing: Spearphishing Attachment* (T1566.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1566/001/
- *User Execution: Malicious File* (T1204.002), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1204/002/
- *Obfuscated Files or Information: Command Obfuscation* (T1027.010), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1027/010/
- *Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder* (T1547.001), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1547/001/
- *Credentials from Password Stores: Credentials from Web Browsers* (T1555.003), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1555/003/
- *Exfiltration Over C2 Channel* (T1041), MITRE ATT&CK v20.1: https://attack.mitre.org/techniques/T1041/
- David J Bianco, *The Pyramid of Pain*, 2013 (revised 2014), Enterprise Detection & Response blog: https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html
