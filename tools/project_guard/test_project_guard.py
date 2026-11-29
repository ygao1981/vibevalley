"""Synthetic security regressions; no network, customer data, or project execution."""

from __future__ import annotations

from copy import deepcopy
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import warnings
import zipfile

import project_guard as guard


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "project"
        self.root.mkdir()
        self.source = self.root / "Status.cs"
        self.source.write_text("public enum Status { Ready, Running, Stopped }\n", encoding="utf-8")
        self.policy = {
            "schema_version": 1, "project_id": "demo-simulation", "classification": "internal",
            "destination": "local", "approved_provider": None, "purpose": "合成项目的离线代码复核",
            "files": ["Status.cs"],
            "limits": {"max_files": 10, "max_file_bytes": 4096, "max_total_bytes": 8192},
        }
        self.output = self.base / "context.zip"

    def assert_blocked(self, function, *args, code=None, **kwargs):
        with self.assertRaises(guard.GuardError) as caught:
            function(*args, **kwargs)
        if code:
            self.assertEqual(caught.exception.code, code)
        return caught.exception

    def write_package(self, manifest, blobs):
        self.output.write_bytes(guard.archive_bytes(manifest, blobs))

    def clean_blobs(self):
        return {"Status.cs": self.source.read_bytes()}

    def malicious_archive(self, entries, compression=zipfile.ZIP_STORED):
        buffer = io.BytesIO()
        with warnings.catch_warnings(), zipfile.ZipFile(buffer, "w", compression=compression) as archive:
            warnings.filterwarnings("ignore", message="Duplicate name:.*", category=UserWarning)
            for name, body, mode in entries:
                info = zipfile.ZipInfo(name)
                info.external_attr = mode << 16
                info.compress_type = compression
                archive.writestr(info, body)
        self.output.write_bytes(buffer.getvalue())

    def test_clean_round_trip_and_deterministic_archive(self):
        report = guard.pack_project(self.root, self.policy, self.output)
        self.assertEqual(report["status"], "passed")
        verified = guard.verify_bundle(self.output, self.policy, "demo-simulation", report["bundle_sha256"])
        self.assertEqual(verified["status"], "passed")
        self.assertTrue(verified["external_hash_checked"])
        self.assertFalse(verified["authenticity_verified"])
        second = self.base / "second.zip"
        guard.pack_project(self.root, self.policy, second)
        self.assertEqual(self.output.read_bytes(), second.read_bytes())

    def test_explicit_list_does_not_include_unlisted_files(self):
        (self.root / ".env").write_text("Password=SYNTHETIC_NOT_REAL", encoding="utf-8")
        guard.pack_project(self.root, self.policy, self.output)
        with zipfile.ZipFile(self.output) as archive:
            self.assertEqual(archive.namelist(), ["manifest.json", "context/Status.cs"])

    def test_maximum_relative_path_and_depth_round_trip(self):
        for path in ("a" * 237 + ".cs", "/".join(["n"] * 15 + ["Status.cs"])):
            with self.subTest(path=path):
                policy = deepcopy(self.policy)
                policy["files"] = [path]
                target = self.root.joinpath(*path.split("/"))
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("// synthetic\n", encoding="utf-8")
                if self.output.exists():
                    self.output.unlink()
                guard.pack_project(self.root, policy, self.output)
                self.assertEqual(guard.verify_bundle(self.output, policy, "demo-simulation")["status"], "passed")

    def test_policy_strict_fields_and_types(self):
        for change in ({"allow_secrets": True}, {"schema_version": True}, {"files": "Status.cs"},
                       {"approved_provider": "unexpected"}, {"destination": "internet"}, {"purpose": ""}):
            with self.subTest(change=change):
                policy = deepcopy(self.policy)
                policy.update(change)
                self.assert_blocked(guard.validate_policy, policy)
        policy = deepcopy(self.policy)
        del policy["classification"]
        self.assert_blocked(guard.validate_policy, policy)

    def test_policy_duplicate_keys_rejected(self):
        self.assert_blocked(guard.decode_json, b'{"files":[],"files":["a"]}', code="json_duplicate_key")
        self.assert_blocked(guard.decode_json, b'{"limits":{"max_files":1,"max_files":2}}', code="json_duplicate_key")

    def test_policy_nonfinite_json_and_invalid_encoding_rejected(self):
        self.assert_blocked(guard.decode_json, b'{"max_files":NaN}', code="json_number")
        self.assert_blocked(guard.decode_json, b'\xff', code="invalid_json")

    def test_limit_cannot_disable_or_exceed_hard_ceiling(self):
        for key, number in (("max_files", 129), ("max_file_bytes", guard.MAX_FILE_BYTES + 1),
                            ("max_total_bytes", guard.MAX_TOTAL_BYTES + 1), ("max_files", 0),
                            ("max_files", True), ("max_files", -1), ("max_files", 2.0)):
            with self.subTest(key=key, number=number):
                policy = deepcopy(self.policy)
                policy["limits"][key] = number
                self.assert_blocked(guard.validate_policy, policy, code="limit_range")

    def test_policy_metadata_not_exempt_from_secret_scan(self):
        secret = "ghp_" + "X" * 36
        policy = deepcopy(self.policy)
        policy["purpose"] = secret
        error = self.assert_blocked(guard.validate_policy, policy, code="sensitive_policy")
        self.assertNotIn(secret, json.dumps(error.report()))
        policy["purpose"] = "safe"
        policy["files"] = ["owner@example.invalid.cs"]
        self.assert_blocked(guard.validate_policy, policy, code="sensitive_policy")

    def test_cloud_destination_requires_declared_provider(self):
        policy = deepcopy(self.policy)
        policy["destination"] = "approved-cloud"
        self.assert_blocked(guard.validate_policy, policy, code="provider")
        policy["approved_provider"] = "org-approved-api"
        self.assertEqual(guard.validate_policy(policy), policy)

    def test_confidential_and_restricted_are_blocked_even_locally(self):
        for classification in ("confidential", "restricted"):
            policy = deepcopy(self.policy)
            policy["classification"] = classification
            result = guard.pack_project(self.root, policy, self.output)
            self.assertEqual(result["status"], "blocked")
            self.assertFalse(self.output.exists())

    def test_invalid_paths_and_case_collisions(self):
        paths = ["../a.cs", "/a.cs", "C:/a.cs", "a\\b.cs", "a.cs:stream", "*.cs", "a//b.cs",
                 "a/./b.cs", "a/../b.cs", "a.cs ", "CON.cs", "dir/NUL", "a\n.cs", "a?.cs"]
        for path in paths:
            with self.subTest(path=path):
                policy = deepcopy(self.policy)
                policy["files"] = [path]
                self.assert_blocked(guard.validate_policy, policy, code="invalid_path")
        for files in (["a.cs", "a.cs"], ["A.cs", "a.cs"]):
            policy = deepcopy(self.policy)
            policy["files"] = files
            self.assert_blocked(guard.validate_policy, policy, code="duplicate_path")

    def test_sensitive_paths_and_binary_types_blocked(self):
        for path in (".env", ".env.example", "appsettings.Production.json", "keys/key.txt", ".ssh/config",
                     "backup.sql", "db.sqlite", "customer.dump", "context.zip", "program.exe", "cert.pem"):
            with self.subTest(path=path):
                policy = deepcopy(self.policy)
                policy["files"] = [path]
                result = guard.pack_project(self.root, policy, self.output)
                self.assertEqual(result["status"], "blocked")
                self.assertFalse(self.output.exists())

    def test_utf8_and_control_byte_boundary(self):
        for data in (b"text\x00tail", b"\xff", "text\u202etail".encode("utf-8")):
            self.source.write_bytes(data)
            self.assertEqual(guard.pack_project(self.root, self.policy, self.output)["status"], "blocked")
        self.source.write_text("// 合成示例，不含现场数据。\n", encoding="utf-8")
        self.assertEqual(guard.scan_project(self.root, self.policy).report()["status"], "passed")

    def test_secret_and_pii_rules_block_without_printing_matches(self):
        samples = {
            "secret.private_key": "-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----",
            "secret.github": "ghp_" + "X" * 36,
            "secret.openai": "sk-proj-" + "X" * 36,
            "secret.aws_access_id": "AKIA" + "A" * 16,
            "secret.bearer": "Bearer SYNTHETIC_NOT_A_REAL_TOKEN",
            "secret.jwt": "eyJ" + "A" * 10 + "." + "B" * 12 + "." + "C" * 12,
            "secret.assignment": 'Server=LAB;Database=Simulation;Password=TEST_ONLY;',
            "secret.xml_setting": '<add key="ApiKey" value="SYNTHETIC_ONLY" />',
            "secret.xml_element": '<password>SYNTHETIC_ONLY</password>',
            "pii.email": "analyst@example.invalid",
            "pii.cn_mobile": "13" + "0" * 9,
            "pii.cn_id_candidate": "0" * 18,
            "network.ip_address": "192.0.2.25",
        }
        for rule, sample in samples.items():
            with self.subTest(rule=rule):
                self.source.write_text("// synthetic\n" + sample + "\n", encoding="utf-8")
                result = guard.pack_project(self.root, self.policy, self.output)
                self.assertEqual(result["status"], "blocked")
                self.assertTrue(any(f["rule"] == rule and f["line"] == 2 for f in result["findings"]))
                self.assertNotIn(sample, json.dumps(result))
                self.assertFalse(self.output.exists())

    def test_json_password_and_reversed_xml_attributes(self):
        for text in ('{"password":"SYNTHETIC"}', '<add value="SYNTHETIC" name="clientSecret"/>'):
            self.assertTrue(guard.scan_text(text, "config.json"))

    def test_ipv6_blocked(self):
        for text in ("2001:db8::1", "::1", "fe80::1%lab"):
            with self.subTest(text=text):
                self.assertTrue(any(f["rule"] == "network.ip_address" for f in guard.scan_text(text, "a.txt")))

    def test_long_punctuation_does_not_create_email_retry_chain(self):
        self.assertEqual(guard.scan_text("!" * 100000, "a.txt"), [])

    def test_file_and_total_limits(self):
        self.source.write_bytes(b"x" * 4097)
        self.assert_blocked(guard.pack_project, self.root, self.policy, self.output, code="file_size")
        self.source.write_bytes(b"x" * 6)
        (self.root / "Other.cs").write_bytes(b"y" * 6)
        self.policy["files"].append("Other.cs")
        self.policy["limits"]["max_total_bytes"] = 10
        self.assert_blocked(guard.pack_project, self.root, self.policy, self.output, code="total_size")

    def test_output_existing_and_inside_root_refused(self):
        self.output.write_bytes(b"PRESERVE")
        self.assert_blocked(guard.pack_project, self.root, self.policy, self.output, code="output_exists")
        self.assertEqual(self.output.read_bytes(), b"PRESERVE")
        self.assert_blocked(guard.pack_project, self.root, self.policy, self.root / "out.zip", code="output_inside_root")

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks unavailable")
    def test_symlink_file_directory_root_and_output_refused(self):
        try:
            target = self.base / "outside.cs"
            target.write_text("harmless", encoding="utf-8")
            self.source.unlink()
            self.source.symlink_to(target)
        except OSError as exc:
            self.skipTest(f"host lacks symlink capability: {exc.errno}")
        self.assert_blocked(guard.pack_project, self.root, self.policy, self.output, code="link_rejected")
        self.source.unlink()
        self.source.write_text("harmless", encoding="utf-8")
        link = self.base / "linked-project"
        link.symlink_to(self.root, target_is_directory=True)
        self.assert_blocked(guard.scan_project, link, self.policy, code="link_rejected")
        (self.root / "linked").symlink_to(self.base, target_is_directory=True)
        self.policy["files"] = ["linked/outside.cs"]
        self.assert_blocked(guard.pack_project, self.root, self.policy, self.output, code="link_rejected")
        self.policy["files"] = ["Status.cs"]
        self.output.symlink_to(target)
        self.assert_blocked(guard.pack_project, self.root, self.policy, self.output, code="output_exists")

    @unittest.skipUnless(hasattr(os, "link"), "hardlinks unavailable")
    def test_hardlink_refused(self):
        os.link(self.source, self.root / "alias.cs")
        self.assert_blocked(guard.pack_project, self.root, self.policy, self.output, code="file_kind")

    def test_windows_reparse_attribute_rejected(self):
        info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=guard.REPARSE_POINT)
        self.assert_blocked(guard._reject_link, info, code="link_rejected")

    def test_windows_cross_api_time_comparison_retains_identity_checks(self):
        by_path = SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFREG | 0o600,
                                  st_nlink=1, st_size=20, st_mtime_ns=300,
                                  st_ctime_ns=100, st_birthtime_ns=100, st_file_attributes=0)
        by_fd = deepcopy(by_path)
        by_fd.st_ctime_ns = 400
        with mock.patch.object(guard.os, "name", "nt"):
            # Equal file identity and creation time, different API meanings of ctime.
            self.assertEqual(guard._stat_identity(by_path, cross_api=True),
                             guard._stat_identity(by_fd, cross_api=True))
            self.assertNotEqual(guard._stat_identity(by_path), guard._stat_identity(by_fd))
            # No file identity, content metadata, or reparse attribute is discarded.
            for field in ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size",
                          "st_mtime_ns", "st_birthtime_ns", "st_file_attributes"):
                changed = deepcopy(by_fd)
                setattr(changed, field, getattr(changed, field) + 1)
                self.assertNotEqual(guard._stat_identity(by_path, cross_api=True),
                                    guard._stat_identity(changed, cross_api=True), field)
            # Python 3.11 has no st_birthtime_ns; both APIs then use creation time.
            del by_path.st_birthtime_ns
            del by_fd.st_birthtime_ns
            by_fd.st_ctime_ns = by_path.st_ctime_ns
            self.assertEqual(guard._stat_identity(by_path, cross_api=True),
                             guard._stat_identity(by_fd, cross_api=True))

    def test_posix_cross_api_comparison_retains_change_time(self):
        by_path = SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFREG | 0o600,
                                  st_nlink=1, st_size=20, st_mtime_ns=300,
                                  st_ctime_ns=100, st_birthtime_ns=100)
        by_fd = deepcopy(by_path)
        by_fd.st_ctime_ns = 400
        with mock.patch.object(guard.os, "name", "posix"):
            self.assertNotEqual(guard._stat_identity(by_path, cross_api=True),
                                guard._stat_identity(by_fd, cross_api=True))

    def test_stable_read_after_rewrites_keeps_exact_bytes(self):
        for data in (b"// revision 01\r\n", b"// revision 02\r\n", b"// revision 03\r\n\x1a"):
            self.source.write_bytes(data)
            self.assertEqual(guard.stable_read(self.source, 4096), data)

    def test_descriptor_change_time_during_read_is_still_rejected(self):
        original = guard.os.fstat
        calls = 0

        def changed_on_second_call(fd):
            nonlocal calls
            calls += 1
            info = original(fd)
            if calls != 2:
                return info
            fields = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
            fields["st_ctime_ns"] += 1
            return SimpleNamespace(**fields)

        with mock.patch.object(guard.os, "fstat", side_effect=changed_on_second_call):
            self.assert_blocked(guard.stable_read, self.source, 4096, code="file_changed")
        self.assertEqual(calls, 2)

    def test_file_replaced_between_lstat_and_open_is_rejected(self):
        original = guard._open_parent
        changed = False

        def replace(path):
            nonlocal changed
            if path == self.source and not changed:
                changed = True
                replacement = self.root / "replacement.cs"
                replacement.write_text("replacement", encoding="utf-8")
                os.replace(replacement, self.source)
            return original(path)

        with mock.patch.object(guard, "_open_parent", side_effect=replace):
            self.assert_blocked(guard.pack_project, self.root, self.policy, self.output, code="file_changed")
        self.assertFalse(self.output.exists())

    def test_scanned_bytes_are_packaged_without_rereading(self):
        original = guard.archive_bytes
        scanned = self.source.read_bytes()

        def mutate_after_scan(manifest, blobs):
            self.source.write_text("Password=SYNTHETIC_CHANGED_AFTER_SCAN", encoding="utf-8")
            return original(manifest, blobs)

        with mock.patch.object(guard, "archive_bytes", side_effect=mutate_after_scan):
            guard.pack_project(self.root, self.policy, self.output)
        with zipfile.ZipFile(self.output) as archive:
            self.assertEqual(archive.read("context/Status.cs"), scanned)

    def test_verify_cross_project_and_external_hash_rejected(self):
        guard.pack_project(self.root, self.policy, self.output)
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "other", code="project_mismatch")
        other = deepcopy(self.policy)
        other["project_id"] = "other"
        self.assert_blocked(guard.verify_bundle, self.output, other, "other", code="manifest_mismatch")
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", "0" * 64, code="bundle_hash")

    def test_verify_policy_binding_and_manifest_unknown_fields(self):
        blobs = self.clean_blobs()
        manifest = guard.make_manifest(self.policy, blobs)
        manifest["approved"] = True
        self.write_package(manifest, blobs)
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", code="manifest_fields")
        manifest.pop("approved")
        manifest["policy_sha256"] = "0" * 64
        self.write_package(manifest, blobs)
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", code="manifest_mismatch")

    def test_verify_manifest_boolean_integer_confusion_rejected(self):
        blobs = self.clean_blobs()
        manifest = guard.make_manifest(self.policy, blobs)
        manifest["schema_version"] = True
        self.write_package(manifest, blobs)
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", code="manifest_mismatch")

    def test_verify_manifest_invalid_unicode_fails_with_controlled_error(self):
        blobs = self.clean_blobs()
        manifest = guard.make_manifest(self.policy, blobs)
        manifest["tool_version"] = "\ud800"
        raw = json.dumps(manifest, ensure_ascii=True).encode("utf-8")
        regular = stat.S_IFREG | 0o600
        self.malicious_archive([("manifest.json", raw, regular), ("context/Status.cs", blobs["Status.cs"], regular)])
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", code="invalid_json")

    def test_verify_rehashing_secret_content_does_not_bypass_scan(self):
        blobs = {"Status.cs": b"Password=SYNTHETIC_NOT_REAL"}
        self.write_package(guard.make_manifest(self.policy, blobs), blobs)
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", code="archive_sensitive")

    def test_verify_changed_content_hash_is_rejected(self):
        blobs = self.clean_blobs()
        manifest = guard.make_manifest(self.policy, blobs)
        blobs["Status.cs"] = b"changed but harmless"
        self.write_package(manifest, blobs)
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", code="manifest_mismatch")

    def test_verify_zip_slip_duplicate_extra_and_symlink_members(self):
        regular = stat.S_IFREG | 0o600
        manifest = guard.canonical(guard.make_manifest(self.policy, self.clean_blobs()))
        cases = [
            [("manifest.json", manifest, regular), ("../Status.cs", b"x", regular)],
            [("manifest.json", manifest, regular), ("manifest.json", manifest, regular)],
            [("manifest.json", manifest, regular), ("context/Status.cs", b"x", regular), ("extra.txt", b"x", regular)],
            [("manifest.json", manifest, regular), ("context/Status.cs", b"outside", stat.S_IFLNK | 0o777)],
        ]
        for case in cases:
            with self.subTest(names=[e[0] for e in case]):
                self.malicious_archive(case)
                self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation")
        self.assertFalse((self.base / "Status.cs").exists())

    def test_verify_compressed_bomb_rejected_without_extracting(self):
        regular = stat.S_IFREG | 0o600
        self.malicious_archive([("manifest.json", b"{}", regular), ("context/Status.cs", b"x" * 100000, regular)], zipfile.ZIP_DEFLATED)
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", code="archive_metadata")

    def test_verify_trailing_and_preamble_data_rejected(self):
        guard.pack_project(self.root, self.policy, self.output)
        original = self.output.read_bytes()
        for data in (original + b"SYNTHETIC_TRAILING_DATA", b"SYNTHETIC_PREAMBLE" + original):
            self.output.write_bytes(data)
            self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", code="noncanonical_archive")

    def test_verify_large_archive_and_missing_file_rejected(self):
        with self.output.open("wb") as handle:
            handle.truncate(guard.MAX_ARCHIVE_BYTES + 1)
        self.assert_blocked(guard.verify_bundle, self.output, self.policy, "demo-simulation", code="file_size")
        self.source.unlink()
        self.assert_blocked(guard.pack_project, self.root, self.policy, self.output, code="file_unavailable")

    def test_cli_scan_pack_verify_and_block_exit(self):
        policy_file = self.base / "policy.json"
        policy_file.write_bytes(guard.canonical(self.policy))
        cli = Path(guard.__file__)
        base = [sys.executable, str(cli)]
        common = ["--root", str(self.root), "--policy", str(policy_file)]
        scan = subprocess.run(base + ["scan"] + common, capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertEqual(scan.returncode, 0, scan.stderr)
        package = subprocess.run(base + ["pack"] + common + ["--output", str(self.output)], capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertEqual(package.returncode, 0, package.stderr)
        bundle_hash = json.loads(package.stdout)["bundle_sha256"]
        verify = subprocess.run(base + ["verify", "--bundle", str(self.output), "--policy", str(policy_file), "--project-id", "demo-simulation", "--expected-sha256", bundle_hash], capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.source.write_text("Password=SYNTHETIC_CLI_SECRET", encoding="utf-8")
        blocked = subprocess.run(base + ["scan"] + common, capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertEqual(blocked.returncode, 2)
        self.assertNotIn("SYNTHETIC_CLI_SECRET", blocked.stdout + blocked.stderr)


if __name__ == "__main__":
    unittest.main()
