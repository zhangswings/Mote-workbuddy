"""Regression tests for the 2026-11-09 security audit (run-1) follow-ups.

4.1 caller paths are not ``$VAR``-expanded; 4.3 the index normalizes
``agent_scope`` and a UTF-8 BOM like Canonical Retrieve; 4.4 Agent actors cannot
use ``index --search``; section 5: new write targets reject control characters,
and the Stop hook launches closeout isolated.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import contextlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import agent_memory_index as memory_index  # noqa: E402
import agent_memory_write as memory_write  # noqa: E402


def load_intent_module():
    path = SCRIPTS / "agent_memory_intent.py"
    spec = importlib.util.spec_from_file_location(f"test_audit_intent_{os.getpid()}", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def load_memoryctl():
    path = SCRIPTS / "memoryctl"
    loader = importlib.machinery.SourceFileLoader("test_audit_memoryctl_module", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    if spec is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    module.assert_runtime_ready = lambda _command, **_kwargs: {"ready": True}
    return module


def load_stop_hook():
    path = SCRIPTS / "agent_memory_stop_hook.py"
    spec = importlib.util.spec_from_file_location("test_audit_stop_hook_module", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LiteralTargetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_intent_module()
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.vault = Path(self.tempdir.name).resolve() / "Agent记忆"
        (self.vault / "用户记忆").mkdir(parents=True)
        self.module.VAULT_ROOT = self.vault

    def test_dollar_variables_in_caller_targets_stay_literal(self) -> None:
        with mock.patch.dict(os.environ, {"AUDIT_DUMMY_SECRET": "leaked-value"}):
            target = self.module.canonical_target("用户记忆/$AUDIT_DUMMY_SECRET.md")
            absolute = self.module.canonical_target(str(self.vault / "用户记忆" / "${HOME}.md"))
        self.assertEqual(target.rel_path, "用户记忆/$AUDIT_DUMMY_SECRET.md")
        self.assertNotIn("leaked-value", str(target.path))
        self.assertEqual(absolute.rel_path, "用户记忆/${HOME}.md")

    def test_configuration_paths_still_expand(self) -> None:
        with mock.patch.dict(os.environ, {"AUDIT_DUMMY_ROOT": "/tmp/configured"}):
            self.assertEqual(
                self.module._absolute_lexical(Path("$AUDIT_DUMMY_ROOT/vault")),
                Path("/tmp/configured/vault"),
            )


class TargetNameTests(unittest.TestCase):
    def test_control_characters_are_rejected(self) -> None:
        for name in ("项目/a\nb.md", "项目/a\rb.md", "项目/a\tb.md", "项目/a\x00b.md", "项目/a\x1bb.md"):
            with self.subTest(name=repr(name)):
                self.assertFalse(memory_write._target_name_is_safe(name))
                with self.assertRaises(memory_write.MemoryWriteError) as raised:
                    memory_write._formal_target(name)
                self.assertEqual(raised.exception.reason_code, "TARGET_NAME_INVALID")

    def test_backslash_is_rejected_only_on_posix(self) -> None:
        expected = os.sep != "/"
        self.assertEqual(memory_write._target_name_is_safe("项目\\a.md"), expected)

    def test_ordinary_names_pass(self) -> None:
        for name in ("项目/Agent记忆迭代.md", "工作流/A B (v2).md", "决策/2026-11-29-决定.md"):
            with self.subTest(name=name):
                self.assertTrue(memory_write._target_name_is_safe(name))


class IndexScopeNormalizationTests(unittest.TestCase):
    def test_variants_of_known_scopes_normalize(self) -> None:
        for raw, expected in (
            ("Codex", "codex"),
            (" CLAUDE ", "claude"),
            ("ａｎｔｉｇｒａｖｉｔｙ", "antigravity"),
            ("shared", "shared"),
            ("", "shared"),
            (None, "shared"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(memory_index.normalized_agent_scope(raw), expected)

    def test_unknown_scope_never_falls_back_to_shared(self) -> None:
        for raw in ("ailu", "codex-private", "everyone"):
            with self.subTest(raw=raw):
                self.assertEqual(
                    memory_index.normalized_agent_scope(raw),
                    memory_index.UNRECOGNIZED_AGENT_SCOPE,
                )

    def test_bom_does_not_hide_frontmatter_and_hash_covers_raw_text(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            vault = Path(raw_tmp).resolve()
            (vault / "项目").mkdir()
            target = vault / "项目" / "bom.md"
            raw = (
                "﻿---\nmemory_type: project\ntrack: project\nstatus: archived\n"
                "agent_scope: Codex\n---\n# 带 BOM 的文档\n\n正文。\n"
            )
            target.write_text(raw, encoding="utf-8")
            with mock.patch.object(memory_index, "VAULT_ROOT", vault):
                doc, _ = memory_index.load_doc(target, "2026-11-29T00:00:00+00:00")
        self.assertEqual(doc.agent_scope, "codex")
        self.assertEqual(doc.status, "archived")
        self.assertEqual(doc.sha256, memory_index.sha256_text(raw))


class IndexSearchBindingTests(unittest.TestCase):
    def run_memoryctl(self, actor: str, *forwarded: str) -> tuple[int, str, mock.Mock]:
        module = load_memoryctl()
        completed = subprocess.CompletedProcess([], 0)
        stderr = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["memoryctl", "--actor", actor, "index", *forwarded]),
            mock.patch.object(module.subprocess, "run", return_value=completed) as invoked,
            mock.patch.dict(os.environ, {"AGENT_MEMORY_OBSERVABILITY_ENABLED": "false"}),
            contextlib.redirect_stderr(stderr),
        ):
            returncode = module.main()
        return returncode, stderr.getvalue(), invoked

    def test_agent_actors_cannot_use_index_search(self) -> None:
        for actor in ("codex", "claude", "antigravity", "workbuddy", "dsh", "zcode"):
            for spelling in (["--search", "x"], ["--search=x"], ["--sea", "x"], ["--se", "x"]):
                with self.subTest(actor=actor, spelling=spelling):
                    returncode, stderr, invoked = self.run_memoryctl(actor, *spelling)
                    self.assertEqual(returncode, 2)
                    self.assertIn("index --search is not available", stderr)
                    invoked.assert_not_called()

    def test_maintenance_actor_and_other_index_commands_still_route(self) -> None:
        returncode, _stderr, invoked = self.run_memoryctl("migration", "--search", "x")
        self.assertEqual(returncode, 0)
        invoked.assert_called_once()
        returncode, _stderr, invoked = self.run_memoryctl("codex", "--scan")
        self.assertEqual(returncode, 0)
        invoked.assert_called_once()

    def test_detector_ignores_other_options(self) -> None:
        module = load_memoryctl()
        self.assertFalse(module.index_search_requested(["--scan", "--session-id", "s"]))
        self.assertFalse(module.index_search_requested(["--s"]))
        self.assertTrue(module.index_search_requested(["--searc=y"]))


class StopHookIsolationTests(unittest.TestCase):
    def test_closeout_child_is_isolated_and_still_targets_closeout(self) -> None:
        module = load_stop_hook()
        completed = subprocess.CompletedProcess([], 0, stdout=json.dumps({"status": "ok"}), stderr="")
        with mock.patch.object(module.subprocess, "run", return_value=completed) as invoked:
            result = module.run_closeout({"session_id": "s-1"}, "claude", 30)
        self.assertEqual(result["status"], "ok")
        command = invoked.call_args.args[0]
        self.assertEqual(command[1:4], ["-I", "-S", "-c"])
        self.assertTrue(str(command[5]).endswith("agent_memory_closeout.py"))
        self.assertIn("--claimed-only", command)

    def test_isolated_runner_imports_sibling_modules(self) -> None:
        module = load_stop_hook()
        with tempfile.TemporaryDirectory() as raw_tmp:
            folder = Path(raw_tmp)
            (folder / "sibling_dep.py").write_text("VALUE = 'imported'\n", encoding="utf-8")
            (folder / "entry.py").write_text(
                "import sys, sibling_dep\nprint(sibling_dep.VALUE, sys.argv[1:])\n",
                encoding="utf-8",
            )
            hostile = folder / "hostile"
            hostile.mkdir()
            (hostile / "sibling_dep.py").write_text("VALUE = 'hijacked'\n", encoding="utf-8")
            completed = subprocess.run(
                [sys.executable, "-I", "-S", "-c", module._ISOLATED_RUNNER, str(folder / "entry.py"), "--flag"],
                text=True,
                capture_output=True,
                env={**os.environ, "PYTHONPATH": str(hostile)},
                cwd=str(hostile),
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), "imported ['--flag']")


if __name__ == "__main__":
    unittest.main()
