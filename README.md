# leakscan

**Pre-publish leak check for Claude Code and other agents that read `SKILL.md`.**

Before you make a repository public, `leakscan` checks it for secrets, sensitive
files and personal data, in the current files **and in the entire git history**.
Deleting a key in the last commit does not remove it from history; this skill finds
it anyway and tells you what to do.

It reports with redaction. It never prints a full secret, never sends one anywhere,
and never rewrites history or force pushes without your approval.

## What it finds

| Severity | Examples |
|---|---|
| High | GitHub, GitLab, AWS, Google, OpenAI, Anthropic, Hugging Face, Stripe, Slack, Discord and Slack webhooks, Twilio, npm, PyPI, SendGrid, Telegram tokens; private keys; JWTs; passwords in URLs; `.env`, key, keystore and Terraform state files; valid Turkish national ID numbers |
| Medium | Random-looking values assigned to `password`, `secret`, `token`, `api_key`; personal email addresses; local user paths (`/Users/name`, `C:\Users\name`); Turkish mobile numbers; tracked files that are now git-ignored; databases and logs; GPS location metadata in photos |
| Low | Commit author emails, large files, missing `.gitignore`, the owner's name |

Placeholders (`your_api_key_here`, `${TOKEN}`, `<password>`), environment variable
references, reserved test domains (`example.com`, `*.test`) and AWS's documented
example key are ignored. The same value found in many files or commits is reported
once, with a count.

The agent then does what a regex cannot: it reviews PDFs, images and datasets that
would be published, checks `.gitignore` and `.env.example`, sorts every finding into
real, fixture or false positive, and gives a fix for each real one.

## Install

The repository root is the skill folder.

macOS / Linux:

```bash
git clone https://github.com/Yukseltt/leakscan.git ~/.claude/skills/leakscan
```

Windows (PowerShell):

```powershell
git clone https://github.com/Yukseltt/leakscan.git "$env:USERPROFILE\.claude\skills\leakscan"
```

Requires Python 3.8+ and git. No other dependencies. If `gitleaks` or `trufflehog`
is installed, the agent uses it as a second layer.

## Usage

In Claude Code:

```text
/leakscan
/leakscan ~/projects/my-app
```

It also triggers when you ask whether a repository is safe to publish.

The scanner also works on its own:

```bash
python3 ~/.claude/skills/leakscan/scripts/scan.py . --owner "Your Name"
python3 ~/.claude/skills/leakscan/scripts/scan.py . --json
python3 ~/.claude/skills/leakscan/scripts/scan.py . --no-history
```

Exit codes: `0` clean, `1` warn, `2` block, `3` error. The last line of the text
output is `LEAKSCAN: <verdict> high=<n> medium=<n> low=<n>`, easy to use in CI.

Example output:

```text
[HIGH] github-token (history)       config/settings.py:12@4f2a9c1e  ghp_******  (40 chars)  -- Removed from the files but still in git history.
[MEDIUM] phone-number-tr            docs/team.md:8  +90 ******  (17 chars)
[LOW] large-file                    data/raw.csv  48.2 MB
files scanned: 128, history scanned: yes
LEAKSCAN: BLOCK high=1 medium=1 low=1
```

## Allowing known fixtures

- Add `leakscan:allow` in a comment on the line, or
- list path globs in `.leakscanignore` at the repository root:

```text
# fake data used by the test suite
tests/fixtures/*
```

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT
