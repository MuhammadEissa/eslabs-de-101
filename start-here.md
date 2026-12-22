# How this course works

> **Format:** This course is delivered as recorded sessions. Where a lesson or the handbook mentions a "live session" or a "cohort", follow the recorded session instead.

## Welcome

Welcome to DE 101 — Detection Engineering Professional. The course takes you from "I triage the alerts someone else wrote" to "I design, write, test, tune and maintain detections, and I can show what they cover". You work through the whole detection lifecycle on realistic, invented log data: turning threat knowledge into requirements, checking that the telemetry exists, writing the logic, documenting it, testing it, tuning out noise and measuring the result. This lesson explains how the course works on the academy. Read it before Session 1.

The course is for SOC analysts (tier 1 and 2) who want to move into detection engineering, for threat hunters and incident responders who want to turn their ad hoc queries into maintained detections, and for SIEM engineers who want to own the content that runs on their data. A SOC is a security operations centre; a SIEM is the system that collects its logs and runs its detections.

This is a professional-level course. Before you start, you should:

- have completed Cybersecurity 102, or have about a year in a SOC or a similar role;
- be able to read Windows and Linux logs and explain a basic attack chain;
- have written simple searches in any SIEM. SPL, Splunk's search language, is taught from the level of "can filter and count", not from zero.

If you are new to security, take Cybersecurity 101 and 102 first. The course does not prepare you for a vendor exam or a certification exam.

Your instructor is Muhammad Eissa.

## How the course is organised

DE 101 is a cohort course: **10 live virtual sessions of 4 hours**, 40 hours in total, led by your instructor. Sessions 01 to 09 each have about 2 hours of taught lessons and about 1 hour of practice; the rest is the quiz, the breaks and the recap. Session 10 gives 2 hours to the capstone. You finish most practicals at home, so plan extra time for them.

The course has 12 modules, shown in this order:

- **Start here** — this lesson.
- **Session 01** to **Session 10** — one module per live session. Each module holds six lessons:
    - **Five lessons**, titled with their code (for example **S01-L01**). Lessons refer to each other by these codes.
    - **The practice activity**: **Exercise NN**, **Lab NN** or, in Session 10, the **Capstone**, with the files you need to download under the lesson.
- **Final exam** — one lesson with the rules for the final exam.

The modules hold only the lessons. The quizzes and the practicals are further down the classroom page, which is the page where you read the lessons:

- **Quizzes.** Each session has a **Session NN quiz** with 10 questions. The quizzes and the two parts of the final exam are listed under **Module practice**, below the lesson. Choose **Open quiz** to start one.
- **Practicals.** You submit your work in a practical: **Exercise NN deliverable**, **Lab NN deliverable** or **Capstone deliverable**. All 10 are linked from **Your course checklist**, at the bottom of the classroom page. Your **My learning** page also lists practicals you have not submitted yet, under **Practice to try**.

Your instructor may release modules week by week. A module you cannot see yet has not been released for your cohort, and its quiz does not open until it is. The practicals are linked from the start: begin each one when you reach its session.

| Session | Title | Practice |
| --- | --- | --- |
| 01 | Detection Engineering Fundamentals | Exercise: critique five alerts and rank them |
| 02 | Threat-Informed Requirements | Exercise: a prioritised backlog of ten requirements |
| 03 | Telemetry and Data Sources | Lab: audit a log inventory and write two logging change requests |
| 04 | Writing Detection Logic in SPL | Lab: write three detections |
| 05 | Detection as Code | Lab: a Sigma rule with full documentation, and a review of another rule |
| 06 | Endpoint and Identity Detections | Lab: three detections on endpoint and authentication logs |
| 07 | Network, Cloud and SaaS Detections | Lab: a beaconing detection and two cloud audit detections |
| 08 | Testing, Validation and Tuning | Lab: measure and tune a noisy detection |
| 09 | Correlation, Risk and Anomaly Detection | Lab: one risk-based detection and its runbook |
| 10 | Running a Detection Programme | Capstone and final exam |

Work through the sessions in order. Each one uses the work of the sessions before it, and later lessons discuss earlier exercises and labs, so submit each practical before you go on.

## Lessons and videos

Allow about 25 to 35 minutes to study each lesson: that includes time to pause and to work through its tables and examples. The course page shows a shorter time, about 15 to 25 minutes for a lesson, because it counts only straight reading of the words. Each lesson follows the same pattern: an overview, learning objectives, short teaching sections, a knowledge check, key terms, a summary and references. Many lessons also have a worked detection or a case. In the live session your instructor teaches the same lessons from slides; read the lessons before or after the session to fix the detail.

Each lesson ends with three **knowledge check** questions with the answers underneath. They are not graded. Try each one before reading the answer.

Each lesson has a place for a short walkthrough video, added later. Until then, the course page says video lessons are coming soon. **The videos will be AI-narrated: you will hear a machine voice, not your instructor.** A video is a guided tour of its lesson, not a full reading of it. The text lesson is the full content, so you miss nothing if you only read.

Lessons teach detection logic in SPL and in Sigma, a rule format that belongs to no product. The course has not run its own SPL in Splunk. Treat each search as written logic, and check it on your own system before you rely on it.

## What you need

**You do not need Splunk or any other SIEM.** Every exercise and lab can be completed from the files provided, with:

- **a spreadsheet program** that can filter, sort, use formulas such as `COUNTIFS`, and make pivot tables;
- **a plain text editor**, for the templates and the JSON lines files;
- a computer, a web browser and a stable internet connection.

You may write a script instead of using a spreadsheet, if you prefer. No lab needs Git, a virtual machine or a paid tool.

**If you have Splunk**, Labs 04 to 09 and the capstone have an optional section for you. It earns no extra marks, and no mark in the course depends on whether you used it. Check for yourself that your licence covers this use.

### Opening the files

The files are attached to the exercise, lab or capstone lesson of each session. There are three kinds:

- **`.csv` files** open in a spreadsheet, with the column names in the first row. Keep the original and work on a copy. Before you compare times, check that your spreadsheet reads the time column as a date and time, or import the column as text where the lab says so. The largest file has about 6,600 rows.
- **`.json` files** hold **JSON lines**: one complete record on each line, not one document for the whole file. Open them in a text editor, or read them line by line in a script. A program that expects a single JSON document may report an error; the file is not damaged. Where a lab gives the same data as `.csv` and `.json`, both files hold the same records, so use whichever suits your tool.
- **`.txt` files** are reports and templates, including the Sigma templates. Open them in a text editor and copy the template into your answer.

The log files contain realistic attack commands as plain text. The text does nothing by itself, but antivirus software may still flag a download. Do not run anything in the files and do not turn your antivirus off; if a file is blocked, ask your instructor.

## Fictional organisations and safe handling

- The examples are set in two fictional organisations: **Gulf Meridian Bank**, a UAE bank, and **Al Noor Health**, a hospital group in the UAE. The people, figures and incidents in them are invented. Use only these organisations in your work.
- **Work only on the data supplied with the course.** Never bring your employer's detections, logs or data into an exercise, a lab or a practical.
- The log files are text and hold no malware, but they show commands, addresses and file names that imitate an attack. Read them as evidence. Do not run the commands, and do not visit the addresses.
- Session 08 explains how a detection is tested with a simulated attack. No lab asks you to run one. Never run one on a system without the owner's permission.

## How you are assessed

| Component | Count | Rule |
| --- | --- | --- |
| Session quizzes | 10 quizzes of 10 questions | Pass mark 70% each |
| Practicals | 10: the exercises and labs in Sessions 01–09 and the capstone | Marked out of 100 by your instructor; pass mark 70 |
| Final exam | 50 questions in two parts of 25 | Pass mark 70% each part |

### Quizzes

- Each session quiz has 10 multiple-choice questions and a pass mark of 70%. Your instructor usually runs it near the end of the live session. It is open book.
- The academy shuffles the order of the questions and of the answer options for every attempt, so your options may appear in a different order from a classmate's.
- After you submit, each question shows an explanation. Read them all, above all for the answers you got right by luck. You can take a session quiz again.

### Exercises, labs and practicals

- Sessions 01 and 02 have an **exercise**, and Sessions 03 to 09 a **lab**. You start it in the live session and finish it afterwards. On your own, allow about 1 hour for Exercise 01 and between 2 and 3 hours for each of the others. These times are estimates: nobody has measured them with learners yet.
- Submit your work in the session's practical, which you open from **Your course checklist** at the bottom of the classroom page. The answer is text: copy the template into the practical and fill it in. You cannot attach files.
- **One answer holds at most 20,000 characters**, counting spaces and line ends. If you paste more, the text beyond the limit is lost, and you may see no warning. Keep your answer under 18,000 characters, and check after pasting that its last line is there.
- Your instructor marks the answer by hand, out of 100, against the rubric shown on the practical page, and gives you written feedback. The pass mark is 70. No software runs your query, and no AI grades your work.

### The capstone

In Session 10 you start a detection pack for Al Noor Health: a prioritised backlog, a data audit, five documented and tested detections, a tuning record, a coverage map and a one-page leadership report. Allow about 8 hours: 2 in class and about 6 at home. This is an estimate too. You do the pack on your own, and it is due two weeks after the session. It is marked out of 100 against its rubric, and the pass mark is 70.

### The final exam

The final exam has 50 multiple-choice questions in two parts: **Final exam — Part A** (Sessions 01–05) and **Final exam — Part B** (Sessions 06–10), 25 questions each, with a pass mark of 70% for each part. It is open book, and only your first attempt at each part counts. Your instructor releases the **Final exam** module once, after Session 10, and both parts open together. Read its lesson, **Final exam: rules and readiness**, then take Part A, then Part B; both are listed under **Module practice**, below the lesson. If your first attempt at a part is below 70%, tell your instructor, who will agree a resit with you.

## The certificate

You can request your ESLabs Academy certificate of completion, from **Your course checklist** at the bottom of the classroom page, when you have:

1. **completed every lesson**, and marked each one complete;
2. **passed all 10 session quizzes** (70% each);
3. **passed both parts of the final exam** (70% each, at least 18 of 25); and
4. scored **at least 70 out of 100 on every practical**: the exercises and labs in Sessions 01–09 and the capstone.

If a practical comes back below 70, read the feedback against the rubric and ask your instructor what to do next. A revised answer is sent as a new submission.

The certificate records that you completed this course. It is not a professional certification.

## A suggested rhythm for each session

1. Before the session, skim the session's lessons.
2. Attend the live session and take part in the exercise or lab.
3. After the session, read the lessons and try the knowledge checks.
4. Finish and submit the practical before the next session.

## Getting help

- **In the live session.** Ask your instructor. Questions are welcome at any point.
- **Between sessions.** Ask under **Lesson questions** on a lesson, or use the contact details you received when you were approved into the cohort. Say which session, lesson and step you are asking about. For a lab, say what you expected to find and what you found, but do not post counts, event ids or your answer: other learners may not have submitted yet.
- **On your practicals.** Read the written feedback against the rubric lines. If something is unclear, ask in the next session.
