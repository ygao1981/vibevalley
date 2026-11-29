#!/usr/bin/env python3
"""Offline, fail-closed context packaging. Python 3.11+, standard library only.

Copyright 2026 VibeValley fork contributors. Licensed under Apache-2.0.
This optional tool does not intercept or change the VibeValley runtime.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata
import zipfile
from dataclasses import dataclass
from typing import Any


VERSION = "0.1.0"
MAX_FILES = 128
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_POLICY_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 128 * 1024
MAX_ARCHIVE_BYTES = MAX_TOTAL_BYTES + MAX_MANIFEST_BYTES + 128 * 1024
MAX_FINDINGS = 200
REPARSE_POINT = 0x400
POLICY_FIELDS = {
    "schema_version", "project_id", "classification", "destination",
    "approved_provider", "purpose", "files", "limits",
}
LIMIT_FIELDS = {"max_files", "max_file_bytes", "max_total_bytes"}
MANIFEST_FIELDS = {
    "schema_version", "tool_version", "project_id", "policy", "policy_sha256",
    "files", "manifest_sha256",
}
ALLOWED_SUFFIXES = {
    ".cs", ".csproj", ".sln", ".props", ".targets", ".resx",
    ".md", ".txt", ".json", ".xml", ".config", ".yaml", ".yml", ".toml",
    ".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".html", ".css", ".vue",
    ".c", ".h", ".cpp", ".hpp", ".java", ".kt", ".go", ".swift",
    ".proto", ".graphql", ".csv",
}
ALLOWED_BASENAMES = {"dockerfile", "makefile", "license", "notice", "readme"}
DENIED_COMPONENTS = {
    ".git", ".svn", ".hg", ".ssh", ".aws", ".azure", ".config", ".codex",
    ".gemini", "node_modules", "target", "bin", "obj", "secrets", "secret",
    "credentials", "credential", "private", "keys", "certs", "certificates",
    "production", "prod", "live", "backup", "backups", "dumps", "dump",
}
PRODUCTION_NAME = re.compile(r"(?:^|[._-])(?:production|prod|live|secrets?|credentials?|private[-_]?key|dump|backup)(?:$|[._-])", re.I)
IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
WINDOWS_RESERVED = re.compile(r"(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(?:\..*)?\Z", re.I)


class GuardError(Exception):
    """Stable error without embedding raw input or a matched secret."""

    def __init__(self, code: str, message: str, path: str | None = None):
        self.code, self.message, self.path = code, message, path
        super().__init__(message)

    def report(self) -> dict[str, Any]:
        result: dict[str, Any] = {"status": "blocked", "code": self.code, "message": self.message}
        if self.path is not None:
            result["path"] = self.path
        return result


def fail(code: str, message: str, path: str | None = None) -> None:
    raise GuardError(code, message, path)


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (UnicodeError, ValueError, RecursionError):
        fail("invalid_json", "JSON 内容不能安全规范化，请检查编码及嵌套深度。")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail("json_duplicate_key", "JSON 存在重复字段，请修正后重试。")
        result[key] = value
    return result


def decode_json(data: bytes) -> Any:
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=lambda _: fail("json_number", "JSON 不允许非有限数字。"))
    except (UnicodeError, ValueError, RecursionError):
        fail("invalid_json", "文件必须是有效 UTF-8 JSON。")


def exact_fields(value: Any, fields: set[str], code: str) -> None:
    if type(value) is not dict or set(value) != fields:
        fail(code, "字段缺失或包含不支持的字段，请按示例填写。")


def relative_path(value: Any) -> str:
    if type(value) is not str or not value or len(value) > 240:
        fail("invalid_path", "文件路径不能为空，且长度不能超过 240 个字符。")
    if value != unicodedata.normalize("NFC", value):
        fail("invalid_path", "文件路径必须使用 NFC Unicode 格式。")
    if any(c in value for c in '\\:*?"<>|') or any(unicodedata.category(c).startswith("C") for c in value):
        fail("invalid_path", "路径包含通配符、盘符、流名称或不允许的字符。")
    parts = value.split("/")
    if len(parts) > 16 or any(not p or p in (".", "..") or p.endswith((".", " ")) for p in parts):
        fail("invalid_path", "只接受明确的相对文件路径，不接受空段、点路径或尾部空格。")
    if any(WINDOWS_RESERVED.fullmatch(p) for p in parts):
        fail("invalid_path", "文件名属于系统保留名称。")
    return value


def validate_policy(value: Any) -> dict[str, Any]:
    exact_fields(value, POLICY_FIELDS, "policy_fields")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        fail("policy_version", "只支持 schema_version 为 1 的策略。")
    if type(value["project_id"]) is not str or not IDENTIFIER.fullmatch(value["project_id"]):
        fail("project_id", "项目标识仅接受字母、数字、横线和下划线，最长 64 个字符。")
    if type(value["classification"]) is not str or value["classification"] not in {"public", "internal", "confidential", "restricted"}:
        fail("classification", "数据分类必须为 public、internal、confidential 或 restricted。")
    if type(value["destination"]) is not str or value["destination"] not in {"local", "approved-cloud"}:
        fail("destination", "目的地必须为 local 或 approved-cloud。")
    provider = value["approved_provider"]
    if value["destination"] == "local":
        if provider is not None:
            fail("provider", "local 目的地的 approved_provider 必须为 null。")
    elif type(provider) is not str or not IDENTIFIER.fullmatch(provider):
        fail("provider", "云目的地必须填写经过组织核准的提供方标识。")
    purpose = value["purpose"]
    if type(purpose) is not str or not purpose.strip() or len(purpose) > 240 or any(unicodedata.category(c).startswith("C") for c in purpose):
        fail("purpose", "必须填写不超过 240 个字符的简短用途，不能包含控制字符。")
    exact_fields(value["limits"], LIMIT_FIELDS, "limit_fields")
    hard = {"max_files": MAX_FILES, "max_file_bytes": MAX_FILE_BYTES, "max_total_bytes": MAX_TOTAL_BYTES}
    for key, ceiling in hard.items():
        number = value["limits"][key]
        if type(number) is not int or not 1 <= number <= ceiling:
            fail("limit_range", "容量限制必须为正整数，且不得超过工具固定上限。")
    files = value["files"]
    if type(files) is not list or not 1 <= len(files) <= value["limits"]["max_files"]:
        fail("file_count", "文件清单不能为空，也不能超过允许的文件数量。")
    seen: set[str] = set()
    for item in files:
        path = relative_path(item)
        folded = path.casefold()
        if folded in seen:
            fail("duplicate_path", "文件清单存在重复路径或大小写冲突。")
        seen.add(folded)
    # Metadata is exported too; never exempt it from content checks.
    metadata = json.dumps({k: value[k] for k in ("project_id", "approved_provider", "purpose", "files")}, ensure_ascii=False)
    if scan_text(metadata, "@policy"):
        fail("sensitive_policy", "策略元数据包含敏感内容候选，请使用无敏感信息的标识和用途。")
    return value


def _stat_identity(info: os.stat_result, *, cross_api: bool = False) -> tuple[int, ...]:
    # Windows CPython can report creation time from lstat().st_ctime_ns but
    # metadata change time from fstat().st_ctime_ns (cpython issue #157671).
    # Use the shared birth time only when comparing those two APIs. Keep the
    # original ctime in lstat-to-lstat and fstat-to-fstat stability checks.
    ctime = info.st_ctime_ns
    if cross_api and os.name == "nt":
        ctime = getattr(info, "st_birthtime_ns", ctime)
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, ctime, getattr(info, "st_file_attributes", 0))


def _reject_link(info: os.stat_result) -> None:
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE_POINT:
        fail("link_rejected", "拒绝符号链接、目录联接和重解析点。")


def _absolute(path: Path) -> Path:
    return Path(os.path.abspath(path))


def _check_ancestors(path: Path, *, directory: bool = False) -> list[tuple[Path, tuple[int, ...]]]:
    snapshots = []
    parts = path.parts
    current = Path(parts[0])
    for part in parts[1:]:
        current = current / part
        info = current.lstat()
        _reject_link(info)
        if current != path or directory:
            if not stat.S_ISDIR(info.st_mode):
                fail("not_directory", "父路径必须是普通目录。")
            snapshots.append((current, (info.st_dev, info.st_ino, info.st_mode, getattr(info, "st_file_attributes", 0))))
    return snapshots


def _check_snapshots(snapshots: list[tuple[Path, tuple[int, ...]]]) -> None:
    for path, expected in snapshots:
        info = path.lstat()
        _reject_link(info)
        if (info.st_dev, info.st_ino, info.st_mode, getattr(info, "st_file_attributes", 0)) != expected:
            fail("path_changed", "读取期间目录发生变化，请在稳定副本上重试。")


def _open_parent(path: Path) -> int | None:
    """POSIX directory handles prevent ancestor-link traversal during open."""
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
        return None
    fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parent.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def stable_read(path: Path, maximum: int) -> bytes:
    path = _absolute(path)
    snapshots = _check_ancestors(path)
    before = path.lstat()
    _reject_link(before)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        fail("file_kind", "只接受非硬链接的普通文件。")
    if before.st_size > maximum:
        fail("file_size", "文件超过允许大小。")
    parent_fd = _open_parent(path)
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path.name if parent_fd is not None else path, flags, dir_fd=parent_fd)
        with os.fdopen(fd, "rb") as handle:
            opened = os.fstat(handle.fileno())
            _reject_link(opened)
            if _stat_identity(opened, cross_api=True) != _stat_identity(before, cross_api=True):
                fail("file_changed", "文件在打开时发生变化，请在稳定副本上重试。")
            data = handle.read(maximum + 1)
            after = os.fstat(handle.fileno())
            if len(data) > maximum:
                fail("file_size", "文件超过允许大小。")
            if _stat_identity(after) != _stat_identity(opened) or len(data) != opened.st_size:
                fail("file_changed", "文件在读取期间发生变化，请在稳定副本上重试。")
        _check_snapshots(snapshots)
        if _stat_identity(path.lstat()) != _stat_identity(before):
            fail("file_changed", "文件在读取期间被替换，请在稳定副本上重试。")
        return data
    finally:
        if parent_fd is not None:
            os.close(parent_fd)


def load_policy(path: Path) -> dict[str, Any]:
    return validate_policy(decode_json(stable_read(path, MAX_POLICY_BYTES)))


def path_rule(path: str) -> str | None:
    parts = path.casefold().split("/")
    if any(p in DENIED_COMPONENTS or p.startswith(".env") or PRODUCTION_NAME.search(p) for p in parts):
        return "path.sensitive"
    base = parts[-1]
    if Path(base).suffix not in ALLOWED_SUFFIXES and base not in ALLOWED_BASENAMES:
        return "path.unsupported_type"
    return None


RULES = (
    ("secret.private_key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")),
    ("secret.github", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("secret.openai", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("secret.aws_access_id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("secret.bearer", re.compile(r"\bBearer[ \t]+[A-Za-z0-9._~+/-]{8,}={0,2}", re.I)),
    ("secret.jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("secret.assignment", re.compile(r"\b(?:password|passwd|pwd|client[_-]?secret|api[_-]?key|access[_-]?token|secret[_-]?key)\b[\"']?\s*[:=]\s*(?:\"[^\"\r\n]+\"|'[^'\r\n]+'|[^\s;,\"'}]+)", re.I)),
    ("secret.xml_setting", re.compile(r"<(?:add|setting|param)\b(?=[^>]{0,2000}\b(?:key|name)\s*=\s*[\"'][^\"']*(?:password|passwd|pwd|secret|token|api[_-]?key)[^\"']*[\"'])(?=[^>]{0,2000}\bvalue\s*=\s*[\"'][^\"']+[\"'])[^>]*>", re.I)),
    ("secret.xml_element", re.compile(r"<(?:password|passwd|pwd|secret|token|api[_-]?key)\b[^>]*>\s*[^<\s][^<]*</", re.I)),
    # Bound the local part and use the same character set for its boundary.
    # Otherwise a long run of punctuation without @ can cause quadratic retries.
    ("pii.email", re.compile(r"(?<![\w.!#$%&'*+/=?^`{|}~-])[\w.!#$%&'*+/=?^`{|}~-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?![\w])")),
    ("pii.cn_mobile", re.compile(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)")),
    ("pii.cn_id_candidate", re.compile(r"(?<!\d)\d{17}[0-9Xx](?![A-Za-z0-9])")),
)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![0-9A-Za-z_:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[A-Za-z0-9_.-]+)?(?![0-9A-Za-z_:])")


def scan_text(text: str, path: str) -> list[dict[str, Any]]:
    hits: set[tuple[str, int]] = set()
    for name, pattern in RULES:
        for match in pattern.finditer(text):
            hits.add((name, text.count("\n", 0, match.start()) + 1))
            if len(hits) >= MAX_FINDINGS:
                break
    for pattern in (IPV4, IPV6):
        for match in pattern.finditer(text):
            try:
                ipaddress.ip_address(match.group())
            except ValueError:
                continue
            hits.add(("network.ip_address", text.count("\n", 0, match.start()) + 1))
            if len(hits) >= MAX_FINDINGS:
                break
    return [{"rule": name, "path": path, "line": line} for name, line in sorted(hits)[:MAX_FINDINGS]]


def inspect_bytes(data: bytes, path: str) -> list[dict[str, Any]]:
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        return [{"rule": "content.not_utf8", "path": path, "line": 1}]
    for index, char in enumerate(text):
        if unicodedata.category(char) in {"Cc", "Cf", "Cs"} and char not in "\r\n\t":
            return [{"rule": "content.control_character", "path": path, "line": text.count("\n", 0, index) + 1}]
    return scan_text(text, path)


@dataclass
class Scan:
    policy: dict[str, Any]
    blobs: dict[str, bytes]
    findings: list[dict[str, Any]]

    def report(self) -> dict[str, Any]:
        return {
            "status": "blocked" if self.findings else "passed", "project_id": self.policy["project_id"],
            "checked_files": len(self.blobs), "total_bytes": sum(map(len, self.blobs.values())),
            "policy_sha256": digest(canonical(self.policy)), "findings": self.findings[:MAX_FINDINGS],
            "findings_limited": len(self.findings) >= MAX_FINDINGS,
            "message": "发现阻断项，请人工复核和脱敏。" if self.findings else "本地规则检查通过；这不是合规认证或外发授权。",
        }


def scan_project(root: Path, policy: dict[str, Any]) -> Scan:
    validate_policy(policy)
    root = _absolute(root)
    _check_ancestors(root, directory=True)
    blobs: dict[str, bytes] = {}
    findings: list[dict[str, Any]] = []
    if policy["classification"] in {"confidential", "restricted"}:
        findings.append({"rule": "policy.classification_blocked", "path": "@policy", "line": 1})
    total = 0
    for relative in sorted(policy["files"]):
        rule = path_rule(relative)
        if rule:
            findings.append({"rule": rule, "path": relative, "line": 1})
            continue
        path = root.joinpath(*relative.split("/"))
        try:
            data = stable_read(path, policy["limits"]["max_file_bytes"])
        except GuardError as exc:
            raise GuardError(exc.code, exc.message, relative) from None
        except OSError:
            fail("file_unavailable", "无法安全读取清单文件，请检查路径和访问权限。", relative)
        total += len(data)
        if total > policy["limits"]["max_total_bytes"]:
            fail("total_size", "文件总大小超过策略限制。")
        blobs[relative] = data
        findings.extend(inspect_bytes(data, relative))
    return Scan(policy, blobs, findings)


def make_manifest(policy: dict[str, Any], blobs: dict[str, bytes]) -> dict[str, Any]:
    manifest = {
        "schema_version": 1, "tool_version": VERSION, "project_id": policy["project_id"],
        "policy": policy, "policy_sha256": digest(canonical(policy)),
        "files": [{"path": path, "size": len(data), "sha256": digest(data)} for path, data in sorted(blobs.items())],
    }
    manifest["manifest_sha256"] = digest(canonical(manifest))
    return manifest


def archive_bytes(manifest: dict[str, Any], blobs: dict[str, bytes]) -> bytes:
    """Stored ZIP is deterministic and excludes hidden metadata/trailing payloads."""
    buffer = io.BytesIO()
    entries = [("manifest.json", canonical(manifest) + b"\n")]
    entries.extend(("context/" + path, data) for path, data in sorted(blobs.items()))
    if len(entries[0][1]) > MAX_MANIFEST_BYTES:
        fail("manifest_size", "清单超过工具固定上限。")
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name, data in entries:
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o600) << 16
            archive.writestr(entry, data)
    return buffer.getvalue()


def _inside(path: Path, root: Path) -> bool:
    try:
        return os.path.normcase(os.path.commonpath((path, root))) == os.path.normcase(str(root))
    except ValueError:
        return False


def write_new(path: Path, data: bytes, root: Path) -> None:
    path, root = _absolute(path), _absolute(root)
    if _inside(path, root):
        fail("output_inside_root", "归档输出必须放在项目根目录之外。")
    snapshots = _check_ancestors(path.parent, directory=True)
    parent_fd = _open_parent(path)
    created = False
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path.name if parent_fd is not None else path, flags, 0o600, dir_fd=parent_fd)
        except FileExistsError:
            fail("output_exists", "输出路径已存在，请指定新文件名。")
        created = True
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            if os.fstat(handle.fileno()).st_size != len(data):
                fail("output_incomplete", "写入未完成，未生成可用归档。")
        _check_snapshots(snapshots)
    except BaseException:
        if created:
            try:
                os.unlink(path.name if parent_fd is not None else path, dir_fd=parent_fd)
            except OSError:
                pass
        raise
    finally:
        if parent_fd is not None:
            os.close(parent_fd)


def pack_project(root: Path, policy: dict[str, Any], output: Path) -> dict[str, Any]:
    scan = scan_project(root, policy)
    if scan.findings:
        return scan.report()
    data = archive_bytes(make_manifest(policy, scan.blobs), scan.blobs)
    write_new(output, data, root)
    report = scan.report()
    report.update({"bundle_sha256": digest(data), "bundle_bytes": len(data), "message": "已生成本地归档；请复核内容与外发许可。"})
    return report


def verify_bundle(bundle: Path, policy: dict[str, Any], project_id: str, expected_sha256: str | None = None) -> dict[str, Any]:
    validate_policy(policy)
    if project_id != policy["project_id"]:
        fail("project_mismatch", "项目标识与可信策略不一致。")
    if expected_sha256 is not None and not SHA256.fullmatch(expected_sha256):
        fail("expected_hash", "预期 SHA-256 必须为 64 位小写十六进制。")
    data = stable_read(bundle, MAX_ARCHIVE_BYTES)
    if expected_sha256 is not None and digest(data) != expected_sha256:
        fail("bundle_hash", "归档与外部记录的 SHA-256 不一致。")
    if policy["classification"] in {"confidential", "restricted"}:
        fail("classification_blocked", "机密及受限内容不允许生成或通过上下文归档。")
    blobs: dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) != len(policy["files"]) + 1 or len(members) > MAX_FILES + 1:
                fail("archive_members", "归档成员数量与策略不一致。")
            names = [entry.filename for entry in members]
            if len({name.casefold() for name in names}) != len(names):
                fail("archive_duplicate", "归档存在重复成员或大小写冲突。")
            expected = {"manifest.json", *("context/" + path for path in policy["files"])}
            if set(names) != expected:
                fail("archive_paths", "归档含清单之外的成员或非法路径。")
            total = 0
            for entry in members:
                # Policy limits apply to the source path, not the fixed ZIP prefix.
                if entry.filename != "manifest.json":
                    relative_path(entry.filename.removeprefix("context/"))
                mode = entry.external_attr >> 16
                if entry.is_dir() or stat.S_IFMT(mode) != stat.S_IFREG or entry.compress_type != zipfile.ZIP_STORED or entry.flag_bits & ~0x800 or entry.extra or entry.comment:
                    fail("archive_metadata", "拒绝压缩流、链接、加密或不支持的归档元数据。")
                limit = MAX_MANIFEST_BYTES if entry.filename == "manifest.json" else policy["limits"]["max_file_bytes"]
                if entry.file_size > limit or entry.compress_size != entry.file_size:
                    fail("archive_size", "归档成员超过允许大小。")
                with archive.open(entry) as source:
                    content = source.read(limit + 1)
                if len(content) != entry.file_size or len(content) > limit:
                    fail("archive_size", "归档实际大小与声明不一致。")
                if entry.filename == "manifest.json":
                    manifest = decode_json(content)
                else:
                    path = entry.filename.removeprefix("context/")
                    total += len(content)
                    if total > policy["limits"]["max_total_bytes"]:
                        fail("total_size", "归档内容总大小超过策略限制。")
                    rule = path_rule(path)
                    findings = inspect_bytes(content, path)
                    if rule or findings:
                        fail("archive_sensitive", "归档包含敏感内容候选或禁止的文件类型。", path)
                    blobs[path] = content
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, UnicodeError):
        fail("invalid_archive", "归档损坏或格式不受支持。")
    exact_fields(manifest, MANIFEST_FIELDS, "manifest_fields")
    if canonical(manifest) != canonical(make_manifest(policy, blobs)):
        fail("manifest_mismatch", "项目、策略、文件清单或内容校验值不匹配。")
    if archive_bytes(manifest, blobs) != data:
        fail("noncanonical_archive", "归档存在额外数据或不规范编码，请用本工具重新生成。")
    return {
        "status": "passed", "project_id": project_id, "checked_files": len(blobs),
        "bundle_sha256": digest(data), "policy_sha256": digest(canonical(policy)),
        "external_hash_checked": expected_sha256 is not None, "authenticity_verified": False,
        "message": "结构、项目绑定、内容规则和校验值通过；校验值不代表签名或真实审批。",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="离线项目上下文检查与归档；不上传、不运行项目代码。")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("scan", "pack"):
        child = sub.add_parser(command)
        child.add_argument("--root", required=True, type=Path)
        child.add_argument("--policy", required=True, type=Path)
        if command == "pack":
            child.add_argument("--output", required=True, type=Path)
    child = sub.add_parser("verify")
    child.add_argument("--bundle", required=True, type=Path)
    child.add_argument("--policy", required=True, type=Path)
    child.add_argument("--project-id", required=True)
    child.add_argument("--expected-sha256")
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
        if args.command == "scan":
            result = scan_project(args.root, policy).report()
        elif args.command == "pack":
            result = pack_project(args.root, policy, args.output)
        else:
            result = verify_bundle(args.bundle, policy, args.project_id, args.expected_sha256)
    except GuardError as exc:
        result = exc.report()
    except OSError:
        result = {"status": "blocked", "code": "filesystem", "message": "文件操作未完成，请检查路径、访问权限和可用空间。"}
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["status"] == "passed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
