import json
import os
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from scripts import git_operations as go


ROOT = Path(__file__).resolve().parent


class GitOperationsSecurityTest(unittest.TestCase):
    def setUp(self):
        self.go = go
        self.go.SECURITY_RULES = self.go.load_security_rules_from_config(
            str(ROOT / "note_security_scan_config.json")
        )
        self.go.SECURITY_ALLOWLIST = self.go.load_allowlist_from_config(
            str(ROOT / "note_security_scan_config.json")
        )

    def run_git(self, repo, *args):
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            check=True,
        )

    def init_repo(self):
        temp_dir = tempfile.TemporaryDirectory()
        repo = Path(temp_dir.name)
        self.run_git(repo, "init", "-q")
        self.run_git(repo, "config", "user.email", "demo@example.invalid")
        self.run_git(repo, "config", "user.name", "demo")
        return temp_dir, repo

    def test_outgoing_blob_scan_finds_secret_removed_from_current_tree(self):
        temp_dir, repo = self.init_repo()
        self.addCleanup(temp_dir.cleanup)

        note = repo / "note.md"
        note.write_text("base content\n", encoding="utf-8")
        self.run_git(repo, "add", "note.md")
        self.run_git(repo, "commit", "-qm", "base")
        base_commit = self.run_git(repo, "rev-parse", "HEAD").stdout.strip()

        note.write_text("password = leaked-secret\n", encoding="utf-8")
        self.run_git(repo, "commit", "-qam", "leak")

        note.write_text("clean content\n", encoding="utf-8")
        self.run_git(repo, "commit", "-qam", "clean")

        log_temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(log_temp_dir.cleanup)
        with (
            mock.patch.object(self.go, "run_optional_gitleaks", return_value=[]),
            mock.patch.object(
                self.go,
                "scan_log_directory",
                return_value=log_temp_dir.name,
                create=True,
            ),
        ):
            cwd = os.getcwd()
            os.chdir(repo)
            try:
                ok = self.go.run_security_scan_for_git_objects(
                    "history", [f"{base_commit}..HEAD"]
                )
            finally:
                os.chdir(cwd)

        self.assertFalse(ok)

    def test_git_command_failure_is_scan_error(self):
        with mock.patch.object(
            self.go, "run_git", side_effect=self.go.SecurityScanError("fatal: bad ref")
        ):
            with self.assertRaises(self.go.SecurityScanError):
                self.go.collect_full_scan_files()

    def test_unreadable_candidate_file_blocks_scan(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        path = Path(temp_dir.name) / "large.md"
        path.write_text("x" * (self.go.MAX_TEXT_FILE_BYTES + 1), encoding="utf-8")

        with self.assertRaises(self.go.SecurityScanError):
            self.go.scan_file(str(path))

    def test_ds_store_is_not_a_text_candidate(self):
        self.assertFalse(self.go.is_text_candidate(".DS_Store"))
        self.assertFalse(self.go.is_text_candidate("docs/.DS_Store"))

    def test_missing_gitleaks_does_not_block_when_builtin_scan_passes(self):
        temp_dir, repo = self.init_repo()
        self.addCleanup(temp_dir.cleanup)
        (repo / "note.md").write_text("clean content\n", encoding="utf-8")
        self.run_git(repo, "add", "note.md")
        self.run_git(repo, "commit", "-qm", "clean")

        log_temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(log_temp_dir.cleanup)
        with (
            mock.patch.object(self.go, "shutil_which", return_value=None),
            mock.patch.object(
                self.go,
                "scan_log_directory",
                return_value=log_temp_dir.name,
                create=True,
            ),
        ):
            cwd = os.getcwd()
            os.chdir(repo)
            try:
                ok = self.go.run_security_scan("full", ["note.md"])
            finally:
                os.chdir(cwd)

        self.assertTrue(ok)

    def test_expanded_rules_detect_common_tokens(self):
        text = "\n".join(
            [
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature",
                "token = ghp_abcdefghijklmnopqrstuvwxyz0123456789",
                "aws_access_key_id = ASIA1234567890ABCDEF",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            ]
        )

        rules = {finding.rule for finding in self.go.scan_text("note.md", text)}

        self.assertIn("bearer-token", rules)
        self.assertIn("github-token", rules)
        self.assertIn("cloud-access-key", rules)
        self.assertIn("private-key-block", rules)

    def test_allowlist_keeps_placeholders_and_gitmodules_ssh_urls(self):
        placeholder = self.go.scan_text("note.md", "password: ${PASSWORD}\n")
        gitmodules = self.go.scan_text(".gitmodules", "url = git@github.com:TDAkory/MyNote.git\n")

        self.assertEqual([], placeholder)
        self.assertEqual([], gitmodules)

    def test_write_scan_log_wraps_permission_error_as_security_scan_error(self):
        with mock.patch.object(
            self.go.os, "makedirs", side_effect=PermissionError("denied")
        ):
            with self.assertRaisesRegex(
                self.go.SecurityScanError, "写入安全扫描日志失败"
            ):
                self.go.write_scan_log("scan-only", [], [], "PASS")

    def test_scan_log_target_uses_root_and_sanitized_relative_path(self):
        target_func = getattr(self.go, "scan_log_target", None)
        self.assertIsNotNone(target_func, "scan_log_target must be implemented")

        with mock.patch.object(self.go, "my_note_root", return_value="/repo"):
            self.assertEqual("root", target_func("/repo"))
            self.assertEqual("CppLearn", target_func("/repo/CppLearn"))
            self.assertEqual(
                "Cpp-Learn-Basic-Concept-C-26",
                target_func("/repo/Cpp Learn/Basic Concept/C++26"),
            )

    def test_write_scan_log_creates_timestamped_flat_log_with_content(self):
        directory_func = getattr(self.go, "scan_log_directory", None)
        self.assertIsNotNone(directory_func, "scan_log_directory must be implemented")

        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        finding = self.go.SecurityFinding(
            severity="HIGH",
            rule="demo-rule",
            path="note.md",
            line_number=7,
            matched_text="redacted",
            message="demo finding",
        )
        with (
            mock.patch.object(
                self.go, "scan_log_directory", return_value=temp_dir.name
            ),
            mock.patch.object(self.go, "scan_log_target", return_value="CppLearn"),
        ):
            log_path = self.go.write_scan_log(
                "incremental-scan-only", ["note.md"], [finding], "BLOCKED"
            )

        name = Path(log_path).name
        self.assertRegex(
            name,
            r"^CppLearn_\d{8}-\d{6}-\d{3}_incremental-scan-only_BLOCKED(?:_\d+)?\.log$",
        )
        content = Path(log_path).read_text(encoding="utf-8")
        self.assertIn("repository:", content)
        self.assertIn("mode: incremental-scan-only", content)
        self.assertIn("result: BLOCKED", content)
        self.assertIn("[HIGH] demo-rule", content)
        self.assertIn("file: note.md", content)

    def test_write_scan_log_keeps_latest_twenty_per_target(self):
        directory_func = getattr(self.go, "scan_log_directory", None)
        self.assertIsNotNone(directory_func, "scan_log_directory must be implemented")

        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        with mock.patch.object(
            self.go, "scan_log_directory", return_value=temp_dir.name
        ):
            with mock.patch.object(
                self.go, "scan_log_target", return_value="AppFrameThoughts"
            ):
                other_log = self.go.write_scan_log("full", [], [], "PASS")
            with mock.patch.object(
                self.go, "scan_log_target", return_value="CppLearn"
            ):
                for index in range(21):
                    self.go.write_scan_log(f"scan-{index:02d}", [], [], "PASS")

        log_dir = Path(temp_dir.name)
        self.assertEqual(20, len(list(log_dir.glob("CppLearn_*.log"))))
        self.assertTrue(Path(other_log).exists())
        self.assertEqual(1, len(list(log_dir.glob("AppFrameThoughts_*.log"))))

    def test_write_scan_log_concurrent_collision_preserves_both_logs(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        results = []
        failures = []

        class FixedDateTime(self.go.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 9, 14, 12, 0, 0, 123000, tzinfo=tz)

        def write_one():
            try:
                results.append(self.go.write_scan_log("full", [], [], "PASS"))
            except BaseException as error:  # Preserve assertion details from worker.
                failures.append(error)

        with (
            mock.patch.object(
                self.go, "scan_log_directory", return_value=temp_dir.name
            ),
            mock.patch.object(self.go, "scan_log_target", return_value="CppLearn"),
            mock.patch.object(self.go, "datetime", FixedDateTime),
        ):
            threads = [threading.Thread(target=write_one) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=3)

        self.assertEqual([], failures)
        self.assertEqual(2, len(set(results)))
        self.assertEqual(2, len(list(Path(temp_dir.name).glob("CppLearn_*.log"))))

    def test_prune_scan_logs_does_not_match_longer_target_prefix(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        log_dir = Path(temp_dir.name)
        neighbor = log_dir / "CppLearn_extra_20260101-000000-000_full_PASS.log"
        neighbor.write_text("neighbor\n", encoding="utf-8")
        for index in range(20):
            (log_dir / f"CppLearn_20260101-000000-{index:03d}_full_PASS.log").write_text(
                "old\n", encoding="utf-8"
            )

        self.go.prune_scan_logs(temp_dir.name, "CppLearn", keep=1)

        self.assertTrue(neighbor.exists())
        self.assertEqual(1, len(list(log_dir.glob("CppLearn_20*.log"))))

    def test_write_scan_log_removes_temporary_file_when_publish_fails(self):
        directory_func = getattr(self.go, "scan_log_directory", None)
        self.assertIsNotNone(directory_func, "scan_log_directory must be implemented")

        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        with (
            mock.patch.object(
                self.go, "scan_log_directory", return_value=temp_dir.name
            ),
            mock.patch.object(self.go, "scan_log_target", return_value="CppLearn"),
            mock.patch.object(
                self.go.os, "replace", side_effect=PermissionError("denied")
            ),
        ):
            with self.assertRaisesRegex(
                self.go.SecurityScanError, "写入安全扫描日志失败"
            ):
                self.go.write_scan_log("scan-only", [], [], "PASS")

        self.assertEqual([], list(Path(temp_dir.name).iterdir()))

    def test_write_scan_log_warns_when_rotation_cleanup_fails(self):
        directory_func = getattr(self.go, "scan_log_directory", None)
        self.assertIsNotNone(directory_func, "scan_log_directory must be implemented")

        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        log_dir = Path(temp_dir.name)
        for index in range(20):
            (log_dir / f"CppLearn_20260101-000000-{index:03d}_full_PASS.log").write_text(
                "old\n", encoding="utf-8"
            )

        stderr = StringIO()
        with (
            mock.patch.object(
                self.go, "scan_log_directory", return_value=temp_dir.name
            ),
            mock.patch.object(self.go, "scan_log_target", return_value="CppLearn"),
            mock.patch.object(
                self.go.os, "remove", side_effect=PermissionError("denied")
            ),
            redirect_stderr(stderr),
        ):
            new_log = self.go.write_scan_log("full", [], [], "PASS")

        self.assertTrue(Path(new_log).exists())
        self.assertIn("清理旧安全扫描日志失败", stderr.getvalue())

    def test_run_security_scan_reports_log_write_failure_without_traceback(self):
        output = StringIO()
        with (
            mock.patch.object(self.go, "run_optional_gitleaks", return_value=[]),
            mock.patch.object(
                self.go,
                "write_scan_log",
                side_effect=self.go.SecurityScanError("写入安全扫描日志失败: denied"),
            ),
            redirect_stdout(output),
        ):
            ok = self.go.run_security_scan("scan-only", [])

        self.assertFalse(ok)
        self.assertIn("[ERROR] scan-error", output.getvalue())
        self.assertIn("日志文件: 未写入", output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())

    def test_git_object_scan_reports_log_write_failure_without_traceback(self):
        output = StringIO()
        with (
            mock.patch.object(self.go, "iter_git_blobs_for_ranges", return_value=[]),
            mock.patch.object(self.go, "run_optional_gitleaks", return_value=[]),
            mock.patch.object(
                self.go,
                "write_scan_log",
                side_effect=self.go.SecurityScanError("写入安全扫描日志失败: denied"),
            ),
            redirect_stdout(output),
        ):
            ok = self.go.run_security_scan_for_git_objects("history", ["base..HEAD"])

        self.assertFalse(ok)
        self.assertIn("[ERROR] scan-error", output.getvalue())
        self.assertIn("日志文件: 未写入", output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())

    def test_merge_security_config_layers_baseline_and_overlay(self):
        base = self.go.default_security_config()
        overlay = {
            "literal_rules": [
                {
                    "name": "unit-private-marker",
                    "severity": "HIGH",
                    "keywords": ["ZZ-UNIT-PRIVATE-MARKER"],
                }
            ],
            "regex_rules": [
                {
                    "name": "github-token",
                    "severity": "HIGH",
                    "patterns": [r"\bghzz_[A-Za-z0-9]{20,}\b"],
                }
            ],
            "allowlist": [
                {
                    "name": "gitmodules-ssh-url",
                    "rules": ["email-address"],
                    "path_pattern": r"(^|/)\.gitmodules$",
                    "match_pattern": r"^git@[A-Za-z0-9.-]+(?::|$)",
                }
            ],
            "disabled_rules": ["email-address"],
        }

        merged = self.go.merge_security_configs(base, overlay)
        names = {rule["name"] for rule in merged["regex_rules"]}
        self.assertIn("github-token", names)
        self.assertIn("standalone-jwt", names)  # baseline-only rule survives
        github_rule = next(rule for rule in merged["regex_rules"] if rule["name"] == "github-token")
        self.assertTrue(any("ghzz_" in pattern for pattern in github_rule["patterns"]))
        self.assertTrue(any("gh[pousr]" in pattern for pattern in github_rule["patterns"]))
        self.assertIn("unit-private-marker", {rule["name"] for rule in merged["literal_rules"]})
        # Identical allowlist entry is deduped.
        gitmodules_entries = [e for e in merged["allowlist"] if e["name"] == "gitmodules-ssh-url"]
        self.assertEqual(1, len(gitmodules_entries))
        # Disabled rule removed from every rule family.
        self.assertNotIn("email-address", {rule["name"] for rule in merged["regex_rules"]})

    def test_configure_security_rules_loads_merged_baseline_and_private_overlay(self):
        overlay = Path(self.temp_dir_name()) / "private-overlay.json"
        overlay.write_text(
            '{"literal_rules": [{"name": "unit-overlay", "keywords": ["ZZOVERLAY"]}]}',
            encoding="utf-8",
        )
        try:
            created = self.go.configure_security_rules(str(overlay))
            self.assertFalse(created)
            names = {rule.name for rule in self.go.SECURITY_RULES}
            self.assertIn("unit-overlay", names)
            self.assertIn("github-token", names)  # versioned baseline still loaded
            self.assertIn("sensitive-key-file", names)  # filename rules loaded
        finally:
            self.go.SECURITY_RULES = self.go.load_security_rules_from_config(
                str(ROOT / "note_security_scan_config.json")
            )
            self.go.SECURITY_ALLOWLIST = self.go.load_allowlist_from_config(
                str(ROOT / "note_security_scan_config.json")
            )

    def temp_dir_name(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        return temp_dir.name

    def test_stricter_rules_detect_new_token_families_and_paths(self):
        samples = {
            "url-embedded-credential": (
                'clone = "https://ci-bot:9f8e7d6c5b4a39281706f5e4d3c2b1a0@git.internal.test/repo.git"'
            ),
            "standalone-jwt": (
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
            ),
            # 拼接构造，避免源码/提交中出现完整的高保真 token 字面量而触发远端 push protection。
            "known-api-token": "slack = " + "xox" + "b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
            "webhook-secret-url": (
                "hook = https://open.feishu.cn/open-apis/bot/v2/hook/"
                "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
            ),
            "windows-local-path": r"key at C:\Users\zhaojieyi\.ssh\id_rsa please rotate",
            "private-ip-address": "ipv6 = fdbd:dc11:1:1004::25 reachable",
        }
        for expected_rule, text in samples.items():
            with self.subTest(rule=expected_rule):
                rules = {finding.rule for finding in self.go.scan_text("note.md", text)}
                self.assertIn(expected_rule, rules)

    def test_placeholder_home_paths_are_allowlisted_but_real_ones_block(self):
        placeholder = r"see C:\Users\你的用户名\.ssh\id_ed25519.pub and /home/username/.bashrc"
        self.assertEqual([], self.go.scan_text("guide.md", placeholder))

        real = r"leak C:\Users\zhaojieyi\.ssh\id_rsa"
        rules = {f.rule for f in self.go.scan_text("note.md", real)}
        self.assertIn("windows-local-path", rules)

    def test_filename_rules_flag_key_material_and_dotenv(self):
        self.assertEqual(
            ["sensitive-key-file"],
            [f.rule for f in self.go.scan_filename("certs/server.p12")],
        )
        self.assertEqual(
            ["sensitive-key-file"],
            [f.rule for f in self.go.scan_filename("keys/id_ed25519")],
        )
        self.assertEqual(["dotenv-file"], [f.rule for f in self.go.scan_filename(".env")])
        # Public keys and .env.example templates are not flagged.
        self.assertEqual([], self.go.scan_filename("keys/id_ed25519.pub"))
        self.assertEqual([], self.go.scan_filename(".env.example"))

    def test_collect_worktree_changed_files_expands_untracked_directory(self):
        temp_dir, repo = self.init_repo()
        self.addCleanup(temp_dir.cleanup)
        (repo / "newdir").mkdir()
        (repo / "newdir" / "note.md").write_text("content\n", encoding="utf-8")

        cwd = os.getcwd()
        os.chdir(repo)
        try:
            files = self.go.collect_worktree_changed_files()
        finally:
            os.chdir(cwd)

        self.assertTrue(any(p.endswith("newdir/note.md") for p in files), files)

    def test_staged_scan_reads_index_blob_instead_of_clean_worktree(self):
        temp_dir, repo = self.init_repo()
        self.addCleanup(temp_dir.cleanup)
        note = repo / "note.md"
        note.write_text("base\n", encoding="utf-8")
        self.run_git(repo, "add", "note.md")
        self.run_git(repo, "commit", "-qm", "base")

        # Stage a leak, then clean the worktree: index still contains the secret.
        note.write_text("password = staged-secret-value\n", encoding="utf-8")
        self.run_git(repo, "add", "note.md")
        note.write_text("clean worktree content\n", encoding="utf-8")

        log_temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(log_temp_dir.cleanup)
        with (
            mock.patch.object(self.go, "run_optional_gitleaks", return_value=[]),
            mock.patch.object(
                self.go,
                "scan_log_directory",
                return_value=log_temp_dir.name,
                create=True,
            ),
        ):
            cwd = os.getcwd()
            os.chdir(repo)
            try:
                ok = self.go.run_security_scan_for_staged("staged-pre-commit", ["note.md"])
            finally:
                os.chdir(cwd)

        self.assertFalse(ok)

    def test_staged_scan_skips_submodule_gitlink_instead_of_erroring(self):
        temp_dir, repo = self.init_repo()
        self.addCleanup(temp_dir.cleanup)
        note = repo / "note.md"
        note.write_text("base\n", encoding="utf-8")
        self.run_git(repo, "add", "note.md")
        self.run_git(repo, "commit", "-qm", "base")
        head = self.run_git(repo, "rev-parse", "HEAD").stdout.strip()
        # 等价于 `git add` 一个 submodule 后 index 中的 mode 160000 gitlink。
        self.run_git(
            repo, "update-index", "--add", "--cacheinfo", "160000", head, "VendorSub"
        )

        log_temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(log_temp_dir.cleanup)
        with (
            mock.patch.object(self.go, "run_optional_gitleaks", return_value=[]),
            mock.patch.object(
                self.go,
                "scan_log_directory",
                return_value=log_temp_dir.name,
                create=True,
            ),
        ):
            cwd = os.getcwd()
            os.chdir(repo)
            try:
                entries = self.go.collect_staged_index_entries()
                self.assertEqual("160000", entries["VendorSub"][0])
                ok = self.go.run_security_scan_for_staged("staged-pre-commit", ["VendorSub"])
            finally:
                os.chdir(cwd)

        self.assertTrue(ok)
        log_names = list(Path(log_temp_dir.name).glob("*.log"))
        self.assertTrue(log_names)
        self.assertTrue(any("staged-pre-commit" in name.name for name in log_names))
        self.assertFalse(any("160000" in name.name for name in log_names))

    def test_parse_gitleaks_report_maps_findings(self):
        report = Path(self.temp_dir_name()) / "gitleaks.json"
        report.write_text(
            '[{"RuleID": "generic-api-key", "File": "a/b.md", "StartLine": 12, '
            '"Secret": "redacted", "Description": "detected api key"}]',
            encoding="utf-8",
        )
        findings = self.go.parse_gitleaks_report(str(report))
        self.assertEqual(1, len(findings))
        self.assertEqual("gitleaks:generic-api-key", findings[0].rule)
        self.assertEqual("a/b.md", findings[0].path)
        self.assertEqual(12, findings[0].line_number)

    @staticmethod
    def normalize_config_pattern(pattern):
        # Python single-quoted raw literals escape apostrophes as \'; JSON strings do not.
        return pattern.replace("\\'", "'").replace('\\"', '"')

    def test_versioned_config_and_builtin_defaults_stay_in_sync(self):
        versioned = json.loads((ROOT / "note_security_scan_config.json").read_text(encoding="utf-8"))
        builtin = self.go.default_security_config()
        for key in ("literal_rules", "regex_rules", "filename_rules"):
            versioned_map = {rule["name"]: rule.get("patterns", rule.get("keywords", [])) for rule in versioned[key]}
            builtin_map = {rule["name"]: rule.get("patterns", rule.get("keywords", [])) for rule in builtin[key]}
            self.assertEqual(set(versioned_map), set(builtin_map), f"rule name drift in {key}")
            for name in versioned_map:
                self.assertEqual(
                    sorted(self.normalize_config_pattern(p) for p in versioned_map[name]),
                    sorted(self.normalize_config_pattern(p) for p in builtin_map[name]),
                    f"pattern drift for {key}/{name}",
                )
        versioned_allow = {
            entry["name"]: (
                self.normalize_config_pattern(entry.get("match_pattern", "")),
                entry.get("path_pattern"),
                tuple(sorted(entry.get("rules", []) or [])),
            )
            for entry in versioned["allowlist"]
        }
        builtin_allow = {
            entry["name"]: (
                self.normalize_config_pattern(entry.get("match_pattern", "")),
                entry.get("path_pattern"),
                tuple(sorted(entry.get("rules", []) or [])),
            )
            for entry in builtin["allowlist"]
        }
        self.assertEqual(versioned_allow, builtin_allow)

    def test_staged_scan_cli_flag_parses(self):
        args = self.go.parse_args(["--staged-scan"])
        self.assertTrue(args.staged_scan)

    def test_push_branch_to_remote_reports_rejection_without_raising(self):
        error = self.go.subprocess.CalledProcessError(1, ["git", "push", "outer", "HEAD:master"])
        with mock.patch.object(self.go.subprocess, "run", side_effect=error):
            ok = self.go.push_branch_to_remote("outer", "HEAD:master")
        self.assertFalse(ok)

    def test_push_branch_to_remote_success_returns_true(self):
        with mock.patch.object(self.go.subprocess, "run") as run_mock:
            ok = self.go.push_branch_to_remote("inner", "HEAD:master")
        self.assertTrue(ok)
        run_mock.assert_called_once()


if __name__ == "__main__":
    unittest.main()
