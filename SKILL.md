---
name: leakscan
description: Scan a repository for leaked secrets, sensitive files and personal data, in the files and in the full git history, before it is published or made public. Use before making a repo public, pushing to a new remote, publishing a package or release, when the user asks "is it safe to publish", "check for secrets/leaks/personal data", or invokes /leakscan. Reports with redaction and never rewrites history on its own.
---

# leakscan: secret and personal-data leak check

A leaked key in a public repository is compromised within minutes, and deleting the
file does not help: it stays in git history and in every fork. This skill finds
leaks **before** publishing and tells the user exactly what to do about each one.

It reports. It does not delete files, rewrite history or force push without the
user's explicit approval.

## Hard rules

- Never print a full secret, in the chat, in a file or in a commit message. Refer to
  it by rule, file and line, with the redacted preview the scanner gives.
- Never send a found secret anywhere: no web search, no "is this key valid" call to
  the provider's API, no pasting into another tool.
- Never rewrite git history, force push or delete files without explicit approval for
  that specific action. If the repository is shared or forked, say so first: a
  history rewrite does not reach forks and breaks collaborators' clones.

## Workflow

### 1. Run the scanner

The scanner lives in this skill's folder: `scripts/scan.py` (standard library only,
Python 3.8+).

```bash
python3 <skill-dir>/scripts/scan.py <repo> --json --owner "<owner full name>"
```

On Windows use `py -3` instead of `python3`.

- `--owner` flags the owner's real name as personal data. Take it from what the user
  told you or from `git config user.name`, and ask if neither is clear.
- History is scanned by default: every added line in every commit on every branch,
  plus commit author emails. Use `--no-history` only if the user asks.
- The scanner looks at what would be published: tracked files plus untracked files
  that are not git-ignored.
- If `gitleaks` or `trufflehog` is installed, run it as a second layer
  (`gitleaks git --redact -v <repo>`) and merge the results. Do not install them
  without asking.

Exit codes: 0 CLEAN, 1 WARN, 2 BLOCK, 3 error.

### 2. Check what the scanner cannot see

Look at these yourself, quickly:

- Binary and document files that will be published: PDFs (CVs, reports), images and
  screenshots, spreadsheets, datasets, model files. Ask whether each belongs in a
  public repository. Personal documents and real datasets are the most common leak
  that no regex finds.
- Internal hostnames, private IP ranges, customer or employer names, ticket links to
  private trackers.
- `.gitignore`: does it cover `.env`, local configs, logs, caches and data folders?
  Is there a `.env.example` with placeholders for every required variable?
- Notebooks: outputs can contain tokens, file paths and personal data.

### 3. Triage every HIGH and MEDIUM finding

Open the line (do not echo the secret) and decide:

| Decision | Meaning |
|---|---|
| **Real** | A live secret or real personal data |
| **Fixture** | Deliberately fake data in tests or docs |
| **False positive** | Not a secret at all |

Fixtures that look real (real-looking emails, valid-format phone numbers) are still
worth replacing with clearly fake values: reserved domains (`example.com`,
`*.example`, `*.test`) and obviously fake numbers. Mark accepted fixtures with a
trailing `leakscan:allow` comment or a path glob in `.leakscanignore`, so the next
scan stays quiet.

### 4. Recommend the fix for each real finding

- **Secret only in the working tree, never committed:** move it to an environment
  variable or secret store, add the file to `.gitignore`, add a placeholder to
  `.env.example`.
- **Secret in any commit, pushed or not:** treat it as compromised. The user must
  **revoke or rotate it at the provider first**; removing it from git is second.
  Then offer, as a separate step needing approval, a history rewrite with
  `git filter-repo` (or BFG), and say what it costs: new commit hashes, force push,
  collaborators must re-clone, forks keep the old history.
- **Sensitive file committed (`.env`, keys, databases, logs):** `git rm --cached`,
  add to `.gitignore`, and the history step above if it contained secrets.
- **Commit author email:** public commits expose it. Suggest the GitHub noreply
  address (`git config user.email <id>+<user>@users.noreply.github.com`) for future
  commits. Changing past commits is a history rewrite; ask.
- **Local paths and owner name:** replace with relative paths or placeholders.

### 5. Report

```
## leakscan report
Scope: <repo>, <N> files, history: yes/no, extra tools: gitleaks/none
| Severity | Rule | Where | Decision | Fix |
|---|---|---|---|---|
...
Manual checks: <binary/doc files reviewed, .gitignore status>
LEAKSCAN: BLOCK|WARN|CLEAN  real=<n> fixtures=<n> false_positives=<n>
```

The last line is the verdict after triage, and other skills (for example a
pre-publish orchestrator) read it:

- **BLOCK**: at least one real secret, real personal data, or committed sensitive file.
- **WARN**: no real leak, but open items the user should decide (fixtures that look
  real, author email exposure, files of unknown origin).
- **CLEAN**: nothing open.
