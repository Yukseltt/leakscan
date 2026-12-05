"""Tests for scripts/scan.py. Fake secrets are assembled at runtime so this file never
contains a token-shaped literal and the repository scans clean."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import scan  # noqa: E402

GH = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
AWS = "AK" + "IA" + "Q3EGTKMZ7B2XN4WL"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
HF = "h" + "f_" + "QwErTyUiOpAsDfGhJkLzXcVbNm12345678"


def run(root, *extra):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = scan.main([root, "--json"] + list(extra))
    return code, json.loads(buf.getvalue())


def rules(report):
    return {f["rule"] for f in report["findings"]}


class Repo:
    def __init__(self, git=True):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.git = git
        if git:
            self.sh("init", "-q")
            self.sh("config", "user.email", "dev@users.noreply.github.com")
            self.sh("config", "user.name", "dev")

    def sh(self, *args):
        subprocess.run(["git", "-C", self.root] + list(args), check=True, capture_output=True)

    def write(self, rel, text, binary=False):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path) or self.root, exist_ok=True)
        with open(path, "wb" if binary else "w", encoding=None if binary else "utf-8") as fh:
            fh.write(text)

    def commit(self, msg="c"):
        self.sh("add", "-A")
        self.sh("commit", "-q", "-m", msg)

    def close(self):
        self.tmp.cleanup()


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.repo = Repo()
        self.repo.write(".gitignore", "*.pyc\n")

    def tearDown(self):
        self.repo.close()

    # baseline
    def test_clean_repo_is_clean(self):
        self.repo.write("main.py", "def add(a, b):\n    return a + b\n")
        self.repo.commit()
        code, report = run(self.repo.root)
        self.assertEqual((code, report["verdict"]), (0, "CLEAN"), report["findings"])

    def test_provider_tokens_block_and_are_redacted(self):
        self.repo.write("config.py", "TOKEN = '{}'\nAWS = '{}'\nHF = '{}'\n".format(GH, AWS, HF))
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 2)
        self.assertTrue({"github-token", "aws-access-key-id", "huggingface-token"} <= rules(report))
        dump = json.dumps(report)
        for secret in (GH, AWS, HF):
            self.assertNotIn(secret, dump)

    def test_private_key_header_blocks(self):
        self.repo.write("deploy/key.txt", PEM + "\nMIIE...\n")
        _, report = run(self.repo.root, "--no-history")
        self.assertIn("private-key", rules(report))

    def test_secret_deleted_from_tree_is_still_found_in_history(self):
        self.repo.write("settings.py", "KEY = '{}'\n".format(GH))
        self.repo.commit("add")
        self.repo.write("settings.py", "KEY = os.environ['KEY']\n")
        self.repo.commit("remove")
        code, report = run(self.repo.root)
        self.assertEqual(code, 2)
        self.assertIn("github-token (history)", rules(report))
        self.assertNotIn("github-token", rules(report))

    def test_env_file_blocks_but_env_example_does_not(self):
        self.repo.write(".env", "DEBUG=1\n")
        self.repo.write(".env.example", "API_KEY=your_api_key_here\n")
        _, report = run(self.repo.root, "--no-history")
        files = [f["where"] for f in report["findings"] if f["rule"] == "sensitive-file"]
        self.assertEqual(files, [".env"])

    def test_gitignored_env_is_not_reported(self):
        self.repo.write(".gitignore", ".env\n")
        self.repo.write(".env", "TOKEN={}\n".format(GH))
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 0, report["findings"])

    def test_tracked_file_that_is_now_gitignored_is_reported(self):
        self.repo.write("app.log", "started\n")
        self.repo.commit()
        self.repo.write(".gitignore", "*.log\n")
        _, report = run(self.repo.root)
        self.assertIn("tracked-but-gitignored", rules(report))

    # placeholders and false positives
    def test_placeholders_are_not_findings(self):
        self.repo.write("README.md", "\n".join([
            "export OPENAI_API_KEY=your_api_key_here",
            "password = '<your password>'",
            "token: ${GITHUB_TOKEN}",
            "postgres://user:password@localhost/db",
            "AWS example: AKIAIOSFODNN7EXAMPLE",
            "contact: someone@example.com",
            "cd /Users/<user>/project",
        ]))
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 0, report["findings"])

    def test_variable_reference_is_not_a_secret(self):
        self.repo.write("a.py", "api_key = os.environ.get('API_KEY')\ntoken = get_token()\npassword = settings.DB_PASSWORD\n")
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 0, report["findings"])

    def test_env_references_and_readable_labels_are_not_secrets(self):
        self.repo.write("a.yaml", "api_key: os.environ/EVREN_API_KEY\nsecret_key = \"super-secret-test-credential-12345\"\n")
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 0, report["findings"])

    def test_same_value_in_many_places_is_one_finding(self):
        for i in range(5):
            self.repo.write("f{}.py".format(i), "T = '{}'\n".format(GH))
            self.repo.commit("c{}".format(i))
        _, report = run(self.repo.root)
        hits = [f for f in report["findings"] if f["rule"].startswith("github-token")]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["rule"], "github-token")
        self.assertGreaterEqual(hits[0]["count"], 5)

    def test_reserved_test_domains_are_not_personal_emails(self):
        self.repo.write("a.py", "x = ['hr@acme.example', 'a@b.test', 'c@d.invalid']\n")
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 0, report["findings"])

    def test_random_looking_password_assignment_warns(self):
        self.repo.write("db.py", "DB_PASSWORD = 'Xk9#mQ2$vL7pR4wZ'\n")
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 1)
        self.assertIn("generic-secret-assignment", rules(report))

    def test_credentials_in_url_block(self):
        self.repo.write("c.py", "URL = 'postgres://admin:S3cr3tPw9x@db.internal:5432/app'\n")
        _, report = run(self.repo.root, "--no-history")
        self.assertIn("credentials-in-url", rules(report))

    def test_allow_marker_and_ignore_file(self):
        self.repo.write("a.py", "T = '{}'  # leakscan:allow\n".format(GH))
        self.repo.write("fixtures/b.py", "T = '{}'\n".format(GH))
        self.repo.write(".leakscanignore", "fixtures/*\n")
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 0, report["findings"])

    # personal data
    def test_personal_email_and_local_path_warn(self):
        self.repo.write("notes.md", "mail me: sahte.kisi.test@gmail.com\nlog at /Users/ayse/dev/app\nC:\\Users\\ayse\\app\n")
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 1)
        self.assertTrue({"email-address", "local-user-path"} <= rules(report))
        paths = [f for f in report["findings"] if f["rule"] == "local-user-path"]
        self.assertEqual(len(paths), 2)

    def test_retina_asset_name_is_not_an_email(self):
        self.repo.write("index.html", '<img src="logo@2x.png">\n')
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 0, report["findings"])

    def test_valid_tc_kimlik_blocks_invalid_does_not(self):
        self.repo.write("a.txt", "valid 10000000146\ninvalid 12345678901\n")
        _, report = run(self.repo.root, "--no-history")
        hits = [f for f in report["findings"] if f["rule"] == "tc-kimlik-no"]
        self.assertEqual([f["line"] for f in hits], [1])

    def test_turkish_mobile_number_warns(self):
        self.repo.write("a.txt", "tel: 0500 000 00 00\n")
        _, report = run(self.repo.root, "--no-history")
        self.assertIn("phone-number-tr", rules(report))

    def test_owner_name_is_flagged(self):
        self.repo.write("a.md", "Written by Ayse Yilmaz\n")
        _, report = run(self.repo.root, "--no-history", "--owner", "Ayse Yilmaz")
        self.assertIn("owner-name", rules(report))

    def test_commit_author_email_is_reported(self):
        self.repo.sh("config", "user.email", "sahte.yazar.test@gmail.com")
        self.repo.write("a.py", "x = 1\n")
        self.repo.commit()
        _, report = run(self.repo.root)
        self.assertIn("commit-author-email", rules(report))

    # files and encodings
    def test_binary_and_large_files_do_not_crash(self):
        self.repo.write("img.bin", b"\x00\x01" * 1000, binary=True)
        self.repo.write("big.txt", "a" * (2 * 1024 * 1024))
        code, report = run(self.repo.root, "--no-history", "--max-mb", "1")
        self.assertIn("large-file", rules(report))
        self.assertIn(code, (0, 1))

    def test_invalid_utf8_and_unicode_paths(self):
        self.repo.write("şirket/ağ.py", b"\xff\xfe broken \x80 TOKEN='" + GH.encode() + b"'\n", binary=True)
        _, report = run(self.repo.root, "--no-history")
        self.assertIn("github-token", rules(report))

    def test_empty_repository(self):
        repo = Repo()
        try:
            code, report = run(repo.root)
            self.assertEqual(report["files_scanned"], 0)
            self.assertIn(code, (0, 1))
        finally:
            repo.close()

    def test_non_git_directory_still_scans(self):
        repo = Repo(git=False)
        try:
            repo.write("a.py", "T = '{}'\n".format(GH))
            repo.write("node_modules/x.js", "T = '{}'\n".format(GH))
            _, report = run(repo.root)
            wheres = {f["where"] for f in report["findings"] if f["rule"] == "github-token"}
            self.assertEqual(wheres, {"a.py"})
            self.assertIn("not-a-git-repo", rules(report))
        finally:
            repo.close()

    def test_sensitive_file_under_non_ascii_path_found_in_history(self):
        self.repo.write("şirket/.env", "X=1\n")
        self.repo.write('odd"name/.env', "X=1\n")
        self.repo.commit("add")
        self.repo.sh("rm", "-q", "şirket/.env", 'odd"name/.env')
        self.repo.commit("remove")
        code, report = run(self.repo.root)
        self.assertEqual(code, 2, report["findings"])
        wheres = sorted(loc for f in report["findings"] if f["rule"] == "sensitive-file (history)" for loc in f["locations"])
        self.assertTrue(any(w.startswith("şirket/.env") for w in wheres), wheres)
        self.assertTrue(any(w.startswith('odd"name/.env') for w in wheres), wheres)

    def test_token_in_very_long_line_is_found(self):
        self.repo.write("bundle.min.js", "var a=1;" * 4000 + "t='{}';".format(GH) + "\n")
        code, report = run(self.repo.root, "--no-history")
        self.assertEqual(code, 2)
        self.assertIn("github-token", rules(report))

    def test_usage_error_exits_3_not_block(self):
        with redirect_stdout(io.StringIO()):
            with open(os.devnull, "w") as devnull:
                stderr, sys.stderr = sys.stderr, devnull
                try:
                    code = scan.main([self.repo.root, "--max-mb", "abc"])
                finally:
                    sys.stderr = stderr
        self.assertEqual(code, 3)

    def test_non_utf8_console_still_prints_verdict(self):
        self.repo.write("şirket/a.py", "T = '{}'\n".format(GH))
        env = dict(os.environ, PYTHONIOENCODING="ascii", PYTHONDONTWRITEBYTECODE="1")
        script = os.path.join(os.path.dirname(__file__), "..", "scripts", "scan.py")
        out = subprocess.run([sys.executable, script, self.repo.root, "--no-history"], capture_output=True, env=env)
        self.assertEqual(out.returncode, 2, out.stderr)
        self.assertIn(b"LEAKSCAN: BLOCK", out.stdout)

    def test_missing_directory_returns_usage_error(self):
        self.assertEqual(scan.main([os.path.join(self.repo.root, "nope")]), 3)


class SelfScan(unittest.TestCase):
    def test_this_repository_scans_clean(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        code, report = run(root, "--no-history")
        self.assertEqual(code, 0, report["findings"])


if __name__ == "__main__":
    unittest.main()
