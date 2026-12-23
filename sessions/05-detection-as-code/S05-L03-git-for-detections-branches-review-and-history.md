# S05-L03 — Git for detections: branches, review and history

## Overview

When a detection changes and alerts stop, the first question is "what changed, when, and who agreed to it?". If the detection lives only in a SIEM's settings screen, the answer is usually lost. Keeping detections in Git answers it by design: every change is a recorded commit with an author, a date and a reason, made on a branch, reviewed against a checklist and merged only when it passes. This lesson teaches that workflow with Git's own commands, using Gulf Meridian Bank's detection repository as the running example.

## Learning objectives

- **DE101-S05-O3** Use Git for detections: branches, pull requests, review checklists, history

## 1. Version control in one page

**Version control** is the practice of recording every change to a set of files so that any earlier state can be seen, compared and restored. **Git** is a version control system, and its documentation at git-scm.com is the source for every command in this lesson. You do not need Git for this session's lab; the lab does the review on the files themselves. But a working detection engineer will meet Git on day one, and the ideas below are what the lab practises.

Five words carry the whole workflow:

- A **repository** is the set of files Git manages, together with their complete history.
- A **commit** is one recorded change. Git's documentation describes `git commit` as: "Create a new commit containing the current contents of the index and the given log message describing the changes." Each commit has an author, a date, a message and a pointer to the commit before it, so the commits form the history.
- The **index**, in Git's words "also known as the "staging area"", "is what you use to prepare the contents of the next commit". You choose which changed files go into a commit by adding them to the index.
- A **branch** is a separate line of work. The Pro Git book puts it simply: "A branch in Git is simply a lightweight movable pointer to one of these commits." Creating one costs almost nothing, which is why the workflow below creates one for every change.
- **Merging** brings the commits of one branch into another. Git describes `git merge` as: "Join two or more development histories together".

The working rule that follows is the heart of detection as code: **the main branch holds what is in production, and nothing reaches it without review.** All work happens on other branches.

## 2. Gulf Meridian Bank's detection repository

The bank keeps its detections in a repository called `gmb-detections`. Its layout is this course's own invention, chosen to show what a detection repository needs; real teams lay theirs out in many ways.

```text
gmb-detections/
    README.md
    rules/
        windows/
            security/
            process_creation/
    docs/
    tests/
    pipelines/
    checklists/
        review-checklist.md
```

| Folder | What it holds |
|---|---|
| `rules/` | One Sigma rule per file, sorted by log source, named as the specification suggests: lower case with underscores, ending `.yml` |
| `docs/` | One ADS document per rule, with the same base name, so that `admin_tool_outside_it.yml` has `admin_tool_outside_it.md` |
| `tests/` | Sample events for each rule: events that must make it fire and events that must not (Lesson S05-L04) |
| `pipelines/` | The bank's processing pipeline: how Sigma field names and log sources map to the bank's Splunk indexes and fields |
| `checklists/` | The review checklist every change is checked against |

Three design choices matter more than the folder names. The rule, its documentation and its tests live side by side, so one change can update all three and a reviewer sees them together. The mapping to the SIEM is a file in the repository, so a change to it is reviewed like a change to a rule. And the checklist is in the repository too, so changing what reviewers must check is itself a reviewed change.

The repository's main branch is called `main`. Git's own book uses `master` in its examples; the name is a team's choice.

## 3. Making a change on a branch

Rana Saleh, the bank's detection engineer, is adding the administrative-tools detection from Lesson S05-L02. Here are the commands she runs, with what Git's documentation says each one does.

She starts a new branch from `main` and switches to it. `git switch` "Switch branches"; its `-c` option will "Create a new branch named <new-branch> starting at <start-point> before switching to the branch."

```text
git switch main
git switch -c add-admin-tool-outside-it
```

She writes the three files: the rule in `rules/windows/process_creation/`, the ADS document in `docs/`, and the sample events in `tests/`. Then she checks what Git sees. `git status` will "Show the working tree status": which files have changed and which are ready to commit.

```text
git status
```

She adds the three files to the index and commits them with a message. `git add` will "Add file contents to the index"; `git commit -m` uses the text after `-m` "as the commit message".

```text
git add rules/windows/process_creation/admin_tool_outside_it.yml
git add docs/admin_tool_outside_it.md
git add tests/admin_tool_outside_it.positive.jsonl tests/admin_tool_outside_it.negative.jsonl
git commit -m "Add admin tool outside IT detection with ADS document and tests"
```

Before asking for review, she compares her branch with `main`. `git diff` will "Show changes between commits, commit and working tree, etc"; the documentation's own example `git diff --merge-base main topic` will "Show changes on the topic branch since it branched off main".

```text
git diff --merge-base main add-admin-tool-outside-it
```

Finally she sends the branch to the bank's shared repository. `git push` will "Update remote refs along with associated objects". A **remote** is another repository that yours exchanges commits with; the documentation describes `git push` as updating branches "in one or more remote repositories from your local repository". Remotes have names: the documentation's example, `git push origin main`, pushes the local `main` branch to the remote named `origin`. In Rana's copy, `origin` is the name of the bank's shared repository, and she pushes her own branch the same way.

```text
git push origin add-admin-tool-outside-it
```

**Branch names and commits.** The bank's conventions, which are this course's suggestion rather than Git rules:

- A branch name is lower-case words joined by hyphens: first what the change does, `add-`, `fix-`, `tune-` or `retire-`, then the rule's file name without `.yml` and with hyphens for underscores. So the new rule `admin_tool_outside_it.yml` is added on `add-admin-tool-outside-it`, and a change to the spraying rule's threshold would be made on `tune-password-spray-one-source`.
- One detection, or one change to a detection, per branch. A branch that changes five rules gets a weaker review of each.
- The rule, its ADS document and its tests change in the same commit, so the history never shows a rule without its documentation.
- The message says what changed and why, in a sentence a stranger could understand a year later: "Exclude the training-room PC's address from the spray rule, review by 31 March 2027: its shared sign-ins crossed the threshold in December" is useful; "fix" is not.
- No secrets, no real customer data, and no production log extracts in the repository. Test events are written or anonymised for the purpose.

## 4. Pull requests and the review checklist

Git itself has a modest command for asking someone to take your changes: `git request-pull`, which "Generates a summary of pending changes", or in its description, "a request asking your upstream project to pull changes into their tree." If your team keeps its repository on a Git hosting platform, the platform may offer the same idea as a page: in this course, a **pull request** is a proposal to merge a branch, showing its commits and its differences against the main branch, where reviewers comment on lines, record a decision, and the branch is merged once it is approved. What a platform calls it and what it offers are in that platform's own documentation; this course describes the practice, not any product.

A platform may also be able to make the rules of the workflow compulsory, for example by refusing a merge until a reviewer has approved, or until the automated checks of Lesson S05-L04 have passed. Check your own platform's documentation for whether it can, and how; this course does not describe any product's settings. Without such a setting, the rules are the team's agreement, and the review record shows whether they were kept.

**What the reviewer reads.** The reviewer reads the change, not the whole repository: the difference between the branch and `main`, file by file. For a new detection that is the rule, the document and the tests; for a change, it is usually a few lines, and the review asks whether those few lines do what the message says, and nothing else.

**The review checklist.** A **review checklist** is a fixed list of questions a reviewer answers for every change, so that review does not depend on what each reviewer happens to remember. The bank's checklist has five parts. The lab's `review-checklist.txt` is a fuller version of it.

| Part | Questions (summary) |
|---|---|
| Rule format | Does the rule follow the Sigma specification: mandatory fields, a new `id`, valid `status` and `level`, a `logsource` that fits the data, modifiers that exist, a readable condition? |
| Logic against the goal | Does the condition select exactly what the Goal says? Do the field names exist in the data? Are case, quotes and paths handled? Are the look-alikes excluded, and nothing more? |
| Evidence | Has the author checked the rule against real or sample data, and does the result match what the requirement expects? Does each figure say what was measured and over what period? Are there positive and negative tests? |
| Documentation | Are all nine ADS sections present and specific? Do the tags, false positives and level agree with the document? |
| Release | Is there a release plan with a trial period and a rollback (Lesson S05-L05)? Is anything left for the converter or backend written down? |

**Review comments.** The reviewer writes each finding as a comment on the line it concerns, naming the file and the line number, the checklist item, and what to change. Each comment is labelled:

- **Must fix**: the change cannot be merged until this is fixed, because it affects what the rule selects, whether it can be trusted, or whether it meets the team's policy.
- **Suggestion**: an improvement the author may take or leave, such as clearer wording or a better name.

**The decision.** The bank's reviewers then record one of two decisions. These names are this course's.

- **Approve**: no must-fix comments. The branch can be merged once the checks pass; any suggestions are left to the author.
- **Request changes**: at least one must-fix comment. The author fixes each one, usually in a new commit on the same branch with a message that names what was fixed, and the reviewer checks the fixes before approving.

The decision follows from the comments, not from a general impression: a review with one must-fix comment is "request changes", however good the rest is.

**Who reviews.** Session 01's release stage requires review by someone other than the author. At the bank, a senior analyst on the SOC's review rota reviews detection changes, and the SOC lead, Karim Nassar, approves any change that a reviewer marks as needing a decision beyond the checklist. A good reviewer is independent enough to say no: reviewing your own change, or approving a friend's without reading the difference, defeats the purpose.

**A review in practice.** A month after release, an analyst proposes a change to the spraying detection from Lesson S05-L01. The difference the reviewer sees is two lines in the rule and one in the document:

```text
-        gte: 10
+        gte: 15
```

```text
-- 10 distinct accounts: no other source exceeded two on the measured day.
+- 15 distinct accounts: raised to stop alerts from the training-room PC.
```

The reviewer works through the checklist rather than reacting to the numbers. Rule format: unchanged and valid. Logic against the goal: the goal is still "one source failing against many accounts", and 15 still means many, but a spray of 10 to 14 accounts from one source is now missed. Evidence: the message mentions a training-room PC; how many accounts did it fail against, on how many days, and is there a narrower fix, such as an exclusion for that one address with a review date? Documentation: the Blind Spots and Assumptions section must now say that sprays below 15 accounts are missed. Release: the change needs a trial comparing old and new results (Lesson S05-L05).

The reviewer records **request changes**, with three must-fix comments: on the threshold line, that the change widens a blind spot without evidence that a narrower fix will not do (Logic and Evidence); on the document's line, that the new blind spot is not written (Documentation); and on the pull request itself, that there is no release plan (Release). None is about the person who proposed it, and each says what to bring back. The author's fix arrives as a further commit on the same branch, with a message such as "Keep spray threshold at 10; exclude training-room PC address until 31 March 2027; document the exclusion".

**Good review habits.** Comment on the line, not the person. Say which checklist item a comment belongs to. Separate "must fix" from "suggestion". And test what you can: a reviewer who checks one field name against the data catches more than one who only reads the YAML.

## 5. History: who changed what, and when

Once every change goes through commits, the repository's history answers questions that used to need an investigation.

`git log` will "Show commit logs", "in reverse chronological order by default". With a file name it lists only the commits that changed that file; `--follow` continues "listing the history of a file beyond renames (works only for a single file)", and `-p` shows each change in full.

```text
git log --follow -p rules/windows/security/password_spray_one_source.yml
```

`git blame` will "Show what revision and author last modified each line of a file". It is the quickest way to find when a threshold or an exclusion line arrived, and so which commit message explains it.

```text
git blame rules/windows/process_creation/admin_tool_outside_it.yml
```

`git show` will "Show various types of objects"; given a commit id, it shows that commit's message and changes.

`git tag` will "Create, list, delete or verify tags". A **tag** names one commit permanently, which suits a release: the bank tags each release of its detection content, so that "what was in production on 12 January?" has a precise answer. `-a` makes "an unsigned, annotated tag object", which carries its own message.

```text
git tag -a detections-2026-12-23 -m "Release: admin tool outside IT added"
```

`git revert` will "Revert some existing commits", and records "some new commits to reverse the effect of some earlier commits (often only a faulty one)". That is how a bad change is undone without rewriting history: the mistake and its correction both stay on the record. Lesson S05-L05 uses it as one form of rollback.

**What history gives a SOC.** Three everyday uses:

- **An alert stopped.** `git log` on the rule shows whether anyone changed it, when, and with what reason. If nobody did, the cause is in the data (Session 03), not the logic.
- **An exclusion looks too wide.** `git blame` finds the commit that added it; the commit message and the pull request record why, who approved it and when it was meant to be reviewed.
- **An auditor asks.** The tags show which version was running on a given date, and the log shows every change since, each with a reviewer.

History is only as good as the messages and the discipline. A change made directly in the SIEM, bypassing the repository, leaves no trace in Git and makes the repository wrong. At the bank, the team has agreed that the repository is the only place a detection is changed, and checks from time to time that the SIEM still matches it.

## 6. Putting it together

The whole workflow for one change, as the bank runs it:

1. Start a branch from `main` named for the change.
2. Change the rule, its ADS document and its tests together.
3. Check the rule against the data yourself, and run the automated checks locally (Lesson S05-L04).
4. Commit with a message that says what and why; push the branch.
5. Open a pull request with the release plan in its description (Lesson S05-L05).
6. A reviewer works through the checklist, comments on lines, and records a decision.
7. The author fixes each must-fix comment in a new commit; the reviewer checks the fixes and approves.
8. The automated checks pass; the branch is merged into `main`.
9. The release is tagged, deployed to the trial, and monitored.
10. If it goes wrong, revert the commit and redeploy the previous version.

Steps 1, 6 and 7 are what the lab practises. You will write a rule and its ADS document, then review two sample rules with their documents, each as a pull-request review: the branch name the change should come from, comments tied to line numbers, a decision, and the commit message the author should use for the fix, all on the files, without Git.

## Knowledge check

1. A colleague fixed a spelling mistake in a rule's description, raised a threshold and added a new exclusion in one commit with the message "updates". What two problems does this create, and how should the work have been split?

Answer: The reviewer cannot judge the threshold and the exclusion separately, and the history cannot explain either: a year later nobody can tell why the threshold or the exclusion changed. Each change should be its own commit, preferably its own branch and review, with a message saying what changed and why, and the threshold and exclusion each with evidence.

2. Why does the bank keep the rule, its ADS document and its tests in the same repository and change them in the same commit?

Answer: So that a reviewer sees all three together and can check that they agree, and so that the history never holds a version of the rule without matching documentation and tests.

3. An analyst notices that a detection's alerts stopped on a known date. Which Git command answers whether the rule itself changed, and what do you conclude if it did not?

Answer: `git log` on the rule's file (with `--follow` if it may have been renamed) lists every commit that changed it. If no commit is near the date, the logic did not change in the repository, so look at the data reaching the detection, or at a change made directly in the SIEM outside the repository.

## Key terms

- **Branch** — In Git, a movable pointer to a commit that marks a separate line of work; changes are made on a branch and merged when approved.
- **Commit** — In Git, one recorded change to a repository, with an author, a date, a message and a link to the commit before it.
- **Git** — A version control system that records every change to a repository as commits, with branches for separate lines of work.
- **Index** — In Git, the staging area used to prepare the contents of the next commit.
- **Merge** — In Git, joining the commits of one branch into another, such as a reviewed branch into the main branch.
- **Pull request** — A proposal to merge a branch, shown as a page on a Git hosting platform where the team uses one, with the branch's differences, the reviewers' comments and decision, and the merge once approved.
- **Remote** — In Git, another repository that yours exchanges commits with, such as a team's shared repository, known by a name such as `origin`.
- **Repository** — The set of files Git manages, together with their complete history.
- **Review checklist** — A fixed list of questions a reviewer answers for every change, so that review does not depend on what each reviewer remembers.
- **Tag** — In Git, a permanent name for one commit, used to mark a release.
- **Version control** — The practice of recording every change to a set of files so that any earlier state can be seen, compared and restored.

## Summary

- The main branch holds what is in production; every change is made on its own branch and merged only after review.
- A detection's rule, ADS document and tests live together and change in the same commit, with a message that says what and why.
- A pull request shows the change and collects comments and a decision; a review checklist makes the review consistent. Comments are tied to lines and labelled must fix or suggestion; the decision is approve or request changes.
- `git log`, `git blame` and `git show` answer "what changed, when and why"; tags mark releases; `git revert` undoes a change while keeping the record.
- **Practical takeaway:** review the difference, not the whole file, against the checklist, and tie every comment and the decision to a checklist item.

## References

- *git-switch*, Git documentation, git-scm.com: https://git-scm.com/docs/git-switch
- *git-commit*, Git documentation, git-scm.com: https://git-scm.com/docs/git-commit
- *git-add*, Git documentation, git-scm.com: https://git-scm.com/docs/git-add
- *git-diff*, Git documentation, git-scm.com: https://git-scm.com/docs/git-diff
- *git-request-pull*, Git documentation, git-scm.com: https://git-scm.com/docs/git-request-pull
- *git-log*, Git documentation, git-scm.com: https://git-scm.com/docs/git-log
- *git-blame*, Git documentation, git-scm.com: https://git-scm.com/docs/git-blame
- *git-revert*, Git documentation, git-scm.com: https://git-scm.com/docs/git-revert
- *Branches in a Nutshell*, Pro Git, 2nd edition, git-scm.com: https://git-scm.com/book/en/v2/Git-Branching-Branches-in-a-Nutshell
