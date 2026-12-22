# S01-L03 — Indicators, behaviours and the Pyramid of Pain

## Overview

Every threat report ends with a list of hashes, IP addresses and domains, and most SOCs load that list into a watchlist and call it detection. Sometimes that is the right call. Often it buys a few days of protection against an attacker who will change those values before lunch. This lesson uses David Bianco's Pyramid of Pain to compare indicator-based and behaviour-based detections, so that you can say what a detection will cost an attacker to evade, and what it will cost you to run.

## Learning objectives

- **DE101-S01-O3** Use the Pyramid of Pain to compare indicator-based and behaviour-based detections

## 1. Indicators and behaviours

You know what an IOC is; this course pins down three neighbouring words. An **observable** is any fact that can be seen in data, such as a hash, an address, a process name or a command line; most observables describe normal activity. An **indicator of compromise (IOC)** is an observable associated with malicious activity, such as the hash of a known malicious file or an address used for **command and control (C2)**, the channel an attacker uses to send instructions to, and receive data from, systems they have compromised.

An **indicator-based detection** alerts when a specific known-bad value appears in the data: this hash, this address, this domain, this file name. Its logic is a match against a list.

A **behaviour-based detection** alerts on a pattern of activity that an attack needs to perform, whatever the specific values involved: for example, an office application starting a command interpreter, a service installed from a temporary folder, or many failed logons followed by a success from the same source. Its logic describes what is happening, not which file or address is doing it.

The difference is not about the data source. The same endpoint process events can feed both kinds. An indicator-based detection on process events asks "is this the hash on our list?"; a behaviour-based one asks "is this a process doing something an attacker needs to do?".

Both kinds have a place, and the rest of this lesson is about knowing which place. The tool for that is the Pyramid of Pain.

## 2. The Pyramid of Pain

The **Pyramid of Pain** is David J Bianco's model, first published on his blog in March 2013 and revised in January 2014, that ranks types of indicator by how much difficulty it causes an attacker when defenders detect and respond to them. Bianco wrote it after a large public release of indicators in early 2013, when he noticed that organisations were loading the lists but, in his words, "almost no one is using them effectively". His starting point was this:

> "The entire point of detecting indicators is to respond to them" — David J Bianco, *The Pyramid of Pain*, 2013

The pyramid has six levels. From the wide base to the narrow top, as named in Bianco's post:

```text
                      /\
                     /  \          TTPs                       (red)
                    /----\
                   /      \        Tools                      (yellow)
                  /--------\
                 /          \      Network & Host Artifacts   (yellow)
                /------------\
               /              \    Domain Names               (green, lighter)
              /----------------\
             /                  \  IP Addresses               (green)
            /--------------------\
           /                      \ Hash Values
          /------------------------\
```

*Course diagram drawn from the text of Bianco's post; it is not his artwork.* The colours are the ones his text gives. The text does not give one for hash values, the level he added in 2014.

Two features carry the meaning. The **width** of each level reflects how many such indicators there are: there are enormous numbers of hashes and IP addresses, far fewer distinct attacker behaviours. The **colour** runs from green at the base, where denying an indicator costs the attacker almost nothing, to red at the top, where it costs them the most. Bianco's summary:

> "the amount of pain you cause an adversary depends on the types of indicators you are able to make use of" — David J Bianco, 2013

The levels, with Bianco's reasoning in this course's words:

1. **Hash values.** A hash, such as SHA-1 or MD5, identifies one exact file. Bianco calls hashes the most accurate type of indicator, because two different files almost never share a hash. But changing a single bit of the file produces a completely different hash. In his words, "It is so easy for hash values to change, and there are so many of them around" that many may not be worth tracking.
2. **IP addresses.** Every network attack needs addresses, so they are the most basic indicator, and there are a great many of them. "Any reasonably advanced adversary can change IP addresses whenever it suits them, with very little effort."
3. **Domain names.** Slightly more effort for the attacker to replace, because a domain has to be registered, paid for and hosted, but in practice still not hard.
4. **Network and host artifacts.** Bianco defines network artifacts as "Observables caused by adversary activities on your network", such as URI patterns, C2 information embedded in a protocol or a distinctive HTTP User-Agent value, and host artifacts as observables caused by adversary activity on hosts, such as registry keys, files dropped in particular places or the names and descriptions of malicious services. This is the first level where the attacker feels it: they have to go back, work out how they were caught, and change their tooling.
5. **Tools.** "Software used by the adversary to accomplish their mission", mostly software they bring with them. Detecting a tool however it is configured forces the attacker to find or build a replacement and learn to use it. Bianco suggests that fuzzy hashes, which stay similar when a file changes moderately, probably fit better here than at the hash values level, and puts here signatures that still match a file after moderate changes.
6. **Tactics, techniques and procedures (TTPs).** How the adversary goes about their mission, from reconnaissance to exfiltration. Detecting at this level means detecting the behaviour itself, not the tool used to perform it. His example is detecting Pass-the-Hash attacks themselves, "perhaps by inspecting Windows logs", rather than any one tool that performs them. "From a pure effectiveness standpoint, this level is your ideal", because it forces the attacker into "the most time-consuming thing possible: learn new behaviors".

The British spelling in this course is "artefact"; the level name keeps Bianco's spelling.

### Indicator-based and behaviour-based on the pyramid

The bottom three levels are almost always indicator-based detections: a list of values. The top level is behaviour-based by definition. The middle two are mixed. A detection for one exact file name dropped by one malware family is indicator-based and sits at host artifacts; a detection for the way a whole class of tools communicates is closer to behaviour. That is why the pyramid is more useful than a simple "indicators bad, behaviours good" rule: it lets you place a detection on a scale and argue about where it sits.

Bianco's post uses "TTPs" in the broad everyday sense of "how the attacker operates". MITRE ATT&CK, the public knowledge base of attacker behaviour that Session 02 teaches, gives tactics and techniques narrower meanings and catalogues them with identifiers; for example, PowerShell is the ATT&CK sub-technique T1059.001, under Command and Scripting Interpreter, in the Execution tactic.

## 3. One intrusion, six levels

Here is an intrusion at Gulf Meridian Bank, written for this course, and the detection available at each level of the pyramid.

A finance user, Samir Haddad, opens a document attached to an email that claims to be a supplier invoice. The document starts PowerShell with an encoded command. PowerShell downloads a remote access tool from `update-check.example.net`, which resolves to `203.0.113.45`. The tool is saved as `svchelper.exe` in Samir's user profile folder, adds a scheduled task named "Edge Update Helper" to restart itself, and connects out every few minutes using an unusual HTTP User-Agent string.

| Level | Detection available | What the attacker must do to evade it |
|---|---|---|
| Hash values | Alert when the SHA-256 of `svchelper.exe` appears in endpoint process events | Recompile or alter one byte. The next victim gets a new hash |
| IP addresses | Alert on any connection to `203.0.113.45` | Move the server or put it behind a different address, often within minutes |
| Domain names | Alert on any lookup or request for `update-check.example.net` | Register another domain |
| Network and host artifacts | Alert on the distinctive User-Agent string; alert on a scheduled task named "Edge Update Helper" | Change the string or the task name in the tool's configuration, after working out which one gave them away |
| Tools | Alert on the remote access tool by characteristics that survive recompiling, such as its communication protocol | Find or build a different remote access tool, and learn to use it |
| TTPs | Alert when an office application starts a script interpreter; alert when PowerShell runs with an encoded command from a user session; alert when a program in a user profile folder creates a scheduled task | Change how they get code running, how they hide commands and how they persist: a change of method, not of a value |

Read the right-hand column from top to bottom. The effort it describes grows from seconds to days or weeks. That is the "pain" in the name.

Now read the table again as a defender. The bottom rows are cheap to build, almost never wrong when they fire, and will probably never fire again after this intrusion, because the next one will use different values. The top rows take real work, will raise some alerts on legitimate activity, and will keep working against the next intrusion and the one after, because the attacker still needs to get code running, hide commands and persist.

## 4. Comparing the two kinds in practice

The pyramid describes the attacker's cost. A detection engineer also has to weigh the defender's cost. The comparison looks like this:

| Property | Indicator-based | Behaviour-based |
|---|---|---|
| Precision when it fires | Very high for a fresh, accurate indicator | Lower: legitimate activity can share the behaviour |
| How long it stays useful | Short; shortest at the base of the pyramid | Long; the behaviour stays necessary for the attacker |
| Effort to build | Low: load the list, match the field | Higher: understand the behaviour, the data and the normal activity it resembles |
| Effort to maintain | Constant feeding and expiry of lists | Tuning exclusions as the environment changes |
| Catches unknown variants | No: only what is on the list | Yes, if they share the behaviour |
| Context for the analyst | "This matched intelligence report X" | Needs explanation: why this behaviour matters here |
| Data needed | Usually a single field in one source | Often several fields, sometimes several sources |

Neither column wins outright. The question is which one fits the requirement.

### Reading two detections

Session 04 teaches SPL properly; here are two short searches to read, not to write. Both run against Gulf Meridian Bank's endpoint process data, using field names from the Splunk Common Information Model (CIM), a shared set of field names that Splunk content uses so that searches work across different log sources. In the CIM's Endpoint data model, `process_name` is the process's file name, `process` is its full command string, `parent_process_name` is the file name of the process that started it, `user` is the account and `dest` is the endpoint.

The first is indicator-based, at the host artifacts level: it looks for the remote access tool by the file name it used in this intrusion. A file name dropped on a host is one of Bianco's examples of a host artifact; it is not a Tools-level detection, because it recognises one name, not the tool however it is configured.

```spl
index=gmb_endpoint process_name="svchelper.exe"
| stats count by dest, user, process
```

It selects process events whose file name is `svchelper.exe`, then returns one row for each distinct combination of endpoint, user and command line, with a count. It will be precise for as long as the attacker keeps that name, which is until they read the incident report or rename the file.

The second is behaviour-based, at the TTP level: it looks for PowerShell run with an encoded command.

```spl
index=gmb_endpoint process_name="powershell.exe" process="*-EncodedCommand*"
| stats count by dest, user, parent_process_name, process
```

It selects PowerShell process events whose command line contains `-EncodedCommand` anywhere (Splunk documents the asterisk as a wildcard that matches "an unlimited number of characters in a string"), then returns one row, with a count, for each distinct combination of endpoint, user, parent process and command line. Splunk also advises against wildcards at the start of a term, because they are slow; Session 04 deals with search cost. Microsoft documents that this parameter "Accepts a base-64-encoded string version of a command." Hiding a command this way is a behaviour, and it does not depend on which tool or file name the attacker uses. It will also raise alerts on some legitimate administration and software deployment scripts that use encoding, which the detection's documentation must name and the tuning stage must handle.

### A behaviour detection can still be built brittlely

The second search is behaviour-based in intent but has a weakness in how it is written: it depends on one written form of one parameter. PowerShell is flexible about how a command line is written. Microsoft's documentation for the PowerShell executable states, for example, that "All parameters are case-insensitive", and the same behaviour can reach the command line in more than one form. Whether a match is case-sensitive differs between tools: Splunk's documentation states that "By default, searches are case-insensitive", but other query languages and rule formats have their own rules, and case is only one of the ways a command line can vary. A detection that recognises only one written form has quietly slid back down the pyramid: it now detects a spelling, which the attacker can change as easily as a file name. Session 04 teaches how to allow for the different ways a command line can be written, and Session 06 asks which observable is the most resilient for a technique.

The lesson for now: placing a detection on the pyramid is about what it really depends on, not about what it is called. Ask "what would the attacker have to change for this to miss?". If the answer is "one string", the detection is near the base, whatever its title says.

## 5. Using the pyramid well

### Indicators still earn their place

None of this means indicators are useless. Indicator-based detections are the right choice when:

- **Speed matters more than durability.** When an intelligence partner shares indicators from an active campaign against UAE banks this week, loading them today is cheap and may catch the campaign before a behaviour detection could be built.
- **You need to search backwards.** Indicators are excellent for asking "did this ever touch us?" across historical data, which is hunting or incident response rather than detection.
- **The indicator is high in the pyramid.** A network artifact that is hard for a tool family to change, or a signature that survives recompiling, can last for months.

When you do use indicators, give them the same discipline as any other detection: a source, a date added and an **expiry date**, after which the indicator is removed or reviewed. A watchlist that only grows becomes a list of addresses that now belong to someone else entirely, and every alert on them is a false positive.

### Read intelligence against the pyramid

Bianco's advice was to read every new intelligence report against the pyramid, asking of every paragraph whether it contains something you can detect and where it falls. In practice, a threat report usually contains two kinds of material:

- **The appendix**: hashes, addresses, domains. Easy to load, short-lived.
- **The narrative**: how the attacker got in, what they ran, how they moved and persisted. Harder to turn into detections, and far more durable.

Most teams use the appendix and ignore the narrative. A detection engineer reads the narrative and writes requirements from it. Session 02 teaches that method on full threat reports.

### Layer, do not choose

A mature detection set uses several levels for the same threat. For the Gulf Meridian Bank intrusion above, a sensible set would be: the campaign's indicators loaded with a 30-day expiry for fast, precise matches; a host artifact detection for the scheduled task name, accepted as short-lived; and two TTP-level detections for script interpreters started by office applications and for encoded PowerShell from user sessions, tuned for the bank's own administration scripts. If the attacker changes their values, the TTP detections still fire. If the TTP detections are tuned too far one week, the indicators may still catch a known campaign.

### What the pyramid does not tell you

The pyramid is a model of attacker cost. It is silent on several things a detection engineer has to judge separately:

- **Whether you have the data.** A TTP-level detection that needs command-line logging is worthless on servers where it is switched off.
- **How noisy the behaviour is in your environment.** Encoded PowerShell may be rare at one bank and routine at another where a deployment tool uses it thousands of times a day.
- **Whether the detection is well built.** As the encoded-command example showed, a detection can target a TTP and still depend on one string.

Lesson S01-L05 brings these together into the properties of a good detection.

## Knowledge check

1. A threat intelligence feed sends Gulf Meridian Bank 400 new IP addresses a week linked to a phishing campaign. The SOC adds them to a watchlist that alerts on any connection. Where does this sit on the Pyramid of Pain, and what one control would most improve it?

Answer: At IP addresses, near the base: cheap for the attacker to change and short-lived. The most important improvement is an expiry date on each address, so that the list does not keep alerting on addresses that have since been reassigned to legitimate users. The longer-term improvement is a behaviour detection for the campaign's method.

2. A detection alerts when a scheduled task named "Edge Update Helper" is created. Is it indicator-based or behaviour-based, and what would the attacker have to change to evade it?

Answer: Indicator-based, at the host artifacts level. The attacker only has to change the task name in the tool's configuration. A behaviour-based alternative would alert on a scheduled task created by a program running from a user profile folder, whatever its name.

3. A colleague says, "Our detection for encoded PowerShell is TTP-level, so it can't be evaded easily." What question should you ask before agreeing?

Answer: What exactly the detection depends on. If it matches one exact spelling of the encoding parameter, the attacker can evade it by writing the command line differently, so in practice it detects a string, not the behaviour. Ask what the attacker would have to change for it to miss.

## Key terms

- **Behaviour-based detection** — A detection that alerts on a pattern of activity an attack needs to perform, whatever the specific values (file, address, name) involved.
- **Command and control (C2)** — The channel an attacker uses to send instructions to, and receive data from, systems they have compromised.
- **Common Information Model (CIM)** — Splunk's shared set of data models and field names that lets searches work across different log sources.
- **Indicator-based detection** — A detection that alerts when a specific known-bad value, such as a hash, IP address, domain or file name, appears in the data.
- **Indicator expiry date** — The date after which an indicator in a watchlist is removed or reviewed, because indicators low on the Pyramid of Pain go stale quickly.
- **Indicator of compromise (IOC)** — An observable that has been associated with malicious activity, such as the hash of a known malicious file or an address used for command and control.
- **Observable** — Any fact that can be seen in data, such as a file hash, an address, a process name or a command line; most observables describe normal activity.
- **Pyramid of Pain** — David J Bianco's model (2013, revised 2014) that ranks six types of indicator, from hash values up to TTPs, by how much difficulty it causes an attacker when defenders detect and respond to them.
- **Tactics, techniques and procedures (TTPs)** — How an attacker goes about their mission, from reconnaissance to exfiltration; the top level of the Pyramid of Pain.
- **Watchlist** — A list of values, such as hashes, addresses or domains from threat reports, that a detection alerts on when they appear in the data.

## Summary

- Indicator-based detections match known-bad values; behaviour-based detections match what the attack has to do. The same data can feed both.
- The Pyramid of Pain ranks six indicator types by attacker cost: hash values, IP addresses, domain names, network and host artifacts, tools, and TTPs at the top.
- Low levels are precise, cheap and short-lived; high levels are durable but noisier and harder to build.
- Place a detection by what it really depends on: a behaviour detection that matches one exact string has slid down the pyramid.
- **Practical takeaway:** for any detection, ask "what would the attacker have to change for this to miss?". Use indicators for speed, with an expiry date, and build TTP-level detections for what must keep working.

## References

- David J Bianco, *The Pyramid of Pain*, 2013 (revised 2014), Enterprise Detection & Response blog: https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html
- *Wildcards* (Search Manual 10.9), Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/search-primer/wildcards
- *Use CASE() and TERM() to match phrases* (Search Manual 10.9), Splunk: https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.9/search-primer/use-case-and-term-to-match-phrases
- *about_PowerShell_exe* (Windows PowerShell 5.1), Microsoft Learn: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1
- *Endpoint data model* (CIM 8.9), Splunk: https://help.splunk.com/en/splunk-enterprise/common-information-model/8.9/data-models/endpoint
- *MITRE ATT&CK* (Enterprise, v20.1, 2026), The MITRE Corporation: https://attack.mitre.org/
