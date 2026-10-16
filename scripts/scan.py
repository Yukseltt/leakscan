#!/usr/bin/env python3
"""leakscan: find secrets, sensitive files and personal data before a repository is published.

Standard library only, Python 3.8+, macOS / Linux / Windows.
Findings are always redacted; the scanner never prints a full secret.

Exit codes: 0 CLEAN, 1 WARN, 2 BLOCK, 3 usage or runtime error.
"""

import argparse
import fnmatch
import json
import math
import os
import re
import subprocess
import sys

HIGH, MEDIUM, LOW = "high", "medium", "low"

# Provider token formats with a low false-positive rate.
SECRET_PATTERNS = [
    ("aws-access-key-id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github-token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
    ("github-fine-grained-token", r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    ("slack-token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    ("slack-webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
    ("discord-webhook", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}"),
    ("stripe-live-key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("anthropic-api-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    ("openai-api-key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b"),
    ("openai-api-key", r"\bsk-proj-[A-Za-z0-9_\-]{40,}\b"),
    ("huggingface-token", r"\bhf_[A-Za-z0-9]{30,}\b"),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("pypi-token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b"),
    ("sendgrid-key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    ("twilio-key", r"\bSK[0-9a-f]{32}\b"),
    ("telegram-bot-token", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"),
    ("private-key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ("credentials-in-url", r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,20}://[^\s:/@'\"]{1,64}:[^\s/@'\"]{3,128}@[^\s/'\"]+"),
]

# `name = "value"` assignments; reported only when the value looks random.
GENERIC_ASSIGNMENT = re.compile(
    r"(?i)\b([a-z0-9_.\-]*(?:api[_\-]?key|secret|token|passw(?:or)?d|pwd|auth|access[_\-]?key|client[_\-]?secret)[a-z0-9_.\-]*)"
    r"\s*[:=]\s*(?:['\"]([^'\"\n]{8,})['\"]|([^\s'\"#,;]{8,}))"
)

EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
LOCAL_PATH = re.compile(
    r"(?:/Users/|/home/|[A-Za-z]:\\\\?Users\\\\?)([A-Za-z0-9._\-]+)"
)
PHONE_TR = re.compile(r"(?<![\d])(?:\+90|0090|0)\s?5\d{2}\s?\d{3}\s?\d{2}\s?\d{2}(?![\d])")
TC_KIMLIK = re.compile(r"(?<!\d)[1-9]\d{10}(?!\d)")

SENSITIVE_FILES = [
    (".env", HIGH), (".env.*", HIGH), ("*.pem", HIGH), ("*.key", HIGH), ("id_rsa", HIGH),
    ("id_dsa", HIGH), ("id_ecdsa", HIGH), ("id_ed25519", HIGH), ("*.p12", HIGH), ("*.pfx", HIGH),
    ("*.keystore", HIGH), ("*.jks", HIGH), ("credentials.json", HIGH), ("service-account*.json", HIGH),
    ("client_secret*.json", HIGH), (".npmrc", MEDIUM), (".pypirc", HIGH), (".netrc", HIGH),
    (".htpasswd", HIGH), ("*.tfstate", HIGH), ("*.tfstate.backup", HIGH), ("*.kdbx", HIGH),
    ("*.sqlite", MEDIUM), ("*.sqlite3", MEDIUM), ("*.db", MEDIUM), ("*.log", MEDIUM),
    ("*.bak", LOW), ("*.dump", MEDIUM), ("*.sql.gz", MEDIUM),
]
SAFE_FILE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")

PLACEHOLDER = re.compile(
    r"(?i)(example|sample|placeholder|dummy|fake|changeme|change_me|your[_\-]|<[^>]+>|\$\{|\{\{|xxxx|\*{3,}|redacted|test(?:ing)?[_\-]?(?:key|token|secret))"
)
SAFE_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "users.noreply.github.com", "noreply.github.com", "localhost", "test.com")
RESERVED_TLDS = (".example", ".test", ".invalid", ".local", ".localhost")  # RFC 2606 / 6761
SAFE_EMAIL_LOCALS = ("noreply", "no-reply", "git", "user", "you", "name", "email")
GENERIC_PATH_USERS = {"runner", "user", "username", "you", "yourname", "name", "me", "example", "shared", "public", "<user>", "user_name"}

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", "dist", "build", ".next", ".idea"}
BINARY_SNIFF = 8192
ALLOW_MARKER = "leakscan:allow"


def entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def redact(value):
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return "{}{}  ({} chars)".format(value[:4], "*" * 6, len(value))


def tc_kimlik_valid(digits):
    d = [int(c) for c in digits]
    if d[0] == 0:
        return False
    tenth = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
    return tenth == d[9] and sum(d[:10]) % 10 == d[10]


def git(root, *args):
    try:
        out = subprocess.run(["git", "-C", root, "-c", "core.quotepath=off"] + list(args), capture_output=True, check=False)
    except OSError:
        return None
    if out.returncode != 0:
        return None
    return out.stdout.decode("utf-8", errors="replace")


def unquote_path(path):
    # git still quotes paths with tabs, quotes or backslashes as C strings
    if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
        raw = path[1:-1].encode("latin-1", errors="backslashreplace").decode("unicode_escape")
        return raw.encode("latin-1", errors="replace").decode("utf-8", errors="replace")
    return path


def git_lines(root, *args):
    # Stream git output line by line so large histories are not held in memory
    try:
        proc = subprocess.Popen(["git", "-C", root, "-c", "core.quotepath=off"] + list(args),
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return
    try:
        for raw in proc.stdout:
            yield raw.decode("utf-8", errors="replace").rstrip("\r\n")
    finally:
        proc.stdout.close()
        proc.wait()


def load_ignore(root):
    path = os.path.join(root, ".leakscanignore")
    patterns = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.append(line.replace("\\", "/"))
    return patterns


def ignored(rel, patterns):
    rel = rel.replace("\\", "/")
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(os.path.basename(rel), p) for p in patterns)


def list_files(root):
    # Files that would be published: tracked plus untracked but not ignored.
    out = git(root, "ls-files", "-co", "--exclude-standard", "-z")
    if out is not None:
        return sorted({f for f in out.split("\0") if f}), True
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            files.append(os.path.relpath(os.path.join(dirpath, name), root).replace("\\", "/"))
    return sorted(files), False


class Scanner:
    def __init__(self, root, owner_names, max_mb):
        self.root = root
        self.owner_names = {n.lower() for n in owner_names if n}
        self.max_bytes = int(max_mb * 1024 * 1024)
        self.findings = []
        self.seen = set()
        self.commit = None  # set while scanning history

    def add(self, severity, rule, where, line, preview, note=""):
        key = (rule, where, line, preview, self.commit)
        if key in self.seen:
            return
        self.seen.add(key)
        self.findings.append({"severity": severity, "rule": rule, "where": where, "line": line,
                              "preview": preview, "note": note, "commit": self.commit})

    def scan_text(self, where, text, line_offset=0):
        for number, line in enumerate(text.splitlines(), start=1 + line_offset):
            if ALLOW_MARKER in line:
                continue
            self.scan_line(where, number, line)

    def scan_line(self, where, number, line):
        hit_spans = []
        secrets_only = len(line) > 20000  # minified files: provider tokens only, skip the noisy rules
        for rule, pattern in SECRET_PATTERNS:
            for m in re.finditer(pattern, line):
                value = m.group(0)
                if PLACEHOLDER.search(value):
                    continue
                if rule == "credentials-in-url":
                    password = value.split("://", 1)[1].split("@", 1)[0].split(":", 1)[1]
                    if PLACEHOLDER.search(password) or password.lower() in {"password", "pass", "secret"}:
                        continue
                if rule == "twilio-key" and entropy(value) < 3.0:
                    continue
                hit_spans.append(m.span())
                self.add(HIGH, rule, where, number, redact(value))
        if secrets_only:
            return
        for m in GENERIC_ASSIGNMENT.finditer(line):
            group = 2 if m.group(2) is not None else 3
            if any(a <= m.start(group) < b for a, b in hit_spans):
                continue
            value = m.group(group)
            if PLACEHOLDER.search(value) or PLACEHOLDER.search(m.group(1)):
                continue
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*(\(.*)?", value) and not re.search(r"\d", value):
                continue  # looks like a variable or function name, not a literal
            if re.match(r"[A-Za-z_][A-Za-z0-9_.]*\s*[\(\[]", value):
                continue  # code expression such as os.environ["X"] or getenv("X")
            if re.search(r"(?i)environ|getenv|env\(|^env:|^secrets\.|^vault:", value):
                continue  # reference to an environment variable or secret store
            if re.fullmatch(r"[a-z]+(?:[-_][a-z0-9]+)+", value):
                continue  # human-readable label such as "super-secret-test-value-1"
            if value.lower() in {"true", "false", "none", "null", "required", "optional"}:
                continue
            if entropy(value) >= 3.5 and len(value) >= 12:
                self.add(MEDIUM, "generic-secret-assignment", where, number, "{} = {}".format(m.group(1), redact(value)))
        for m in EMAIL.finditer(line):
            email = m.group(0)
            if any(a <= m.start() < b for a, b in hit_spans):
                continue  # the user:password@host part of a URL that was already reported
            local, domain = email.lower().rsplit("@", 1)
            if domain.endswith(SAFE_EMAIL_DOMAINS) or local in SAFE_EMAIL_LOCALS or domain.endswith(RESERVED_TLDS):
                continue
            if re.search(r"\.(png|jpg|jpeg|gif|svg|webp)$", domain):
                continue  # retina asset names such as icon@2x.png
            self.add(MEDIUM, "email-address", where, number, email)
        for m in LOCAL_PATH.finditer(line):
            user = m.group(1)
            if user.lower() in GENERIC_PATH_USERS or user.startswith(("$", "%", "<", "{")):
                continue
            self.add(MEDIUM, "local-user-path", where, number, m.group(0))
        for m in PHONE_TR.finditer(line):
            self.add(MEDIUM, "phone-number-tr", where, number, redact(m.group(0)))
        for m in TC_KIMLIK.finditer(line):
            if tc_kimlik_valid(m.group(0)):
                self.add(HIGH, "tc-kimlik-no", where, number, redact(m.group(0)))
        if self.owner_names:
            low = line.lower()
            for name in self.owner_names:
                if name in low:
                    self.add(LOW, "owner-name", where, number, name)

    def scan_file(self, rel):
        path = os.path.join(self.root, rel)
        base = os.path.basename(rel)
        if not base.endswith(SAFE_FILE_SUFFIXES):
            for pattern, severity in SENSITIVE_FILES:
                if fnmatch.fnmatch(base, pattern):
                    self.add(severity, "sensitive-file", rel, 0, base)
                    break
        try:
            size = os.path.getsize(path)
        except OSError:
            return
        if size > self.max_bytes:
            self.add(LOW, "large-file", rel, 0, "{:.1f} MB".format(size / 1048576))
            return
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            self.add(LOW, "unreadable-file", rel, 0, type(exc).__name__)
            return
        if b"\0" in data[:BINARY_SNIFF]:
            if base.lower().endswith((".jpg", ".jpeg", ".tif", ".tiff", ".heic")) and b"GPS" in data[:65536]:
                self.add(MEDIUM, "image-gps-metadata", rel, 0, "EXIF GPS block present")
            return
        self.scan_text(rel, data.decode("utf-8", errors="replace"))

    def scan_history(self):
        if git(self.root, "rev-parse", "--git-dir") is None:
            return False
        log = git_lines(self.root, "log", "--all", "-p", "--no-color", "--unified=0", "--no-ext-diff", "--format=@@COMMIT %H")
        commit, path, number = "", "", 0
        for raw in log:
            if raw.startswith("@@COMMIT "):
                commit = raw[9:17]
                self.commit = commit
            elif raw.startswith("+++ "):
                path = unquote_path(raw[4:])
                if path.startswith("b/"):
                    path = path[2:]
                if path != "/dev/null":
                    base = os.path.basename(path)
                    if not base.endswith(SAFE_FILE_SUFFIXES):
                        for pattern, severity in SENSITIVE_FILES:
                            if fnmatch.fnmatch(base, pattern) and severity == HIGH:
                                self.add(HIGH, "sensitive-file", path, 0, base)
                                break
            elif raw.startswith("@@ "):
                m = re.search(r"\+(\d+)", raw)
                number = int(m.group(1)) if m else 0
            elif raw.startswith("+") and not raw.startswith("+++"):
                if ALLOW_MARKER not in raw:
                    self.scan_line(path, number, raw[1:])
                number += 1
        self.commit = None
        return True

    def scan_authors(self):
        out = git(self.root, "log", "--all", "--format=%ae%n%ce")
        if out is None:
            return
        for email in sorted({e.strip() for e in out.splitlines() if e.strip()}):
            if "noreply" in email.lower():
                continue
            self.add(LOW, "commit-author-email", "git metadata", 0, email,
                     "Public commits expose this address; consider a GitHub noreply address.")


def group(findings):
    # One finding per (severity, rule, value); locations are collected, history-only is marked.
    grouped = {}
    for f in findings:
        key = (f["severity"], f["rule"], f["preview"])
        g = grouped.get(key)
        loc = f["where"] + (":{}".format(f["line"]) if f["line"] else "") + ("@" + f["commit"] if f["commit"] else "")
        if g is None:
            g = dict(f, count=0, locations=[], in_tree=False)
            grouped[key] = g
        g["count"] += 1
        if f["commit"] is None:
            if not g["in_tree"]:
                g.update(where=f["where"], line=f["line"])
            g["in_tree"] = True
        if loc not in g["locations"] and len(g["locations"]) < 5:
            g["locations"].append(loc)
    out = []
    for g in grouped.values():
        if not g["in_tree"] and g["commit"] is not None:
            g["rule"] += " (history)"
            if not g["note"]:
                g["note"] = "Removed from the files but still in git history."
        del g["in_tree"], g["commit"]
        out.append(g)
    return out


def verdict(findings):
    if any(f["severity"] == HIGH for f in findings):
        return "BLOCK"
    if any(f["severity"] == MEDIUM for f in findings):
        return "WARN"
    return "CLEAN"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scan a repository for secrets and personal data before publishing.")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--no-history", action="store_true", help="skip git history and commit metadata")
    parser.add_argument("--owner", action="append", default=[], help="a name to flag as personal data (repeatable)")
    parser.add_argument("--max-mb", type=float, default=5.0, help="files above this size are reported, not scanned")
    parser.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 3  # keep 2 for BLOCK only

    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print("leakscan: not a directory: {}".format(root), file=sys.stderr)
        return 3

    scanner = Scanner(root, args.owner, args.max_mb)
    patterns = load_ignore(root)
    files, is_git = list_files(root)
    scanned = 0
    for rel in files:
        if ignored(rel, patterns) or rel == ".leakscanignore":
            continue
        scanner.scan_file(rel)
        scanned += 1

    history = False
    if is_git and not args.no_history:
        history = scanner.scan_history()
        scanner.scan_authors()
        tracked_ignored = git(root, "ls-files", "-ci", "--exclude-standard")
        for rel in (tracked_ignored or "").splitlines():
            scanner.add(MEDIUM, "tracked-but-gitignored", rel, 0, rel, "Still published; run git rm --cached.")

    if not is_git:
        scanner.add(LOW, "not-a-git-repo", root, 0, "", "History was not scanned.")
    if not os.path.isfile(os.path.join(root, ".gitignore")) and is_git:
        scanner.add(LOW, "missing-gitignore", ".gitignore", 0, "")

    findings = group([f for f in scanner.findings if not ignored(f["where"], patterns)])
    order = {HIGH: 0, MEDIUM: 1, LOW: 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["rule"], f["where"], f["line"]))
    result = verdict(findings)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in (HIGH, MEDIUM, LOW)}

    if args.json:
        print(json.dumps({"verdict": result, "counts": counts, "files_scanned": scanned,
                          "history_scanned": history, "findings": findings}, indent=2, ensure_ascii=False))
    else:
        for f in findings:
            loc = f["locations"][0] if f["locations"] else f["where"]
            more = "  (+{} more)".format(f["count"] - 1) if f["count"] > 1 else ""
            note = "  -- " + f["note"] if f["note"] else ""
            print("[{}] {:<28} {}  {}{}{}".format(f["severity"].upper(), f["rule"], loc, f["preview"], more, note))
        print("files scanned: {}, history scanned: {}".format(scanned, "yes" if history else "no"))
        print("LEAKSCAN: {} high={} medium={} low={}".format(result, counts[HIGH], counts[MEDIUM], counts[LOW]))
    return {"CLEAN": 0, "WARN": 1, "BLOCK": 2}[result]


def entry():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")  # non-UTF-8 consoles must not crash the report
        except (AttributeError, ValueError):
            pass
    try:
        return main()
    except KeyboardInterrupt:
        return 3
    except Exception as exc:  # any crash is an error, never a WARN or CLEAN
        print("leakscan: error: {}: {}".format(type(exc).__name__, exc), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(entry())
