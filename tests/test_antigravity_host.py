"""Round 3: Antigravity as the third interactive Agent host."""
from __future__ import annotations

import contextlib
import gc
import importlib.util
import io
import json
import re
import sys
import tempfile
import tomllib
import types
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import agent_memory_env as memory_env  # noqa: E402
import agent_memory_host_automation as automation  # noqa: E402
import agent_memory_hosts as agent_hosts  # noqa: E402
import agent_memory_migrate as migrate  # noqa: E402
import agent_memory_search as memory_search  # noqa: E402
import agent_memory_state as memory_state  # noqa: E402
import install_host_hooks as host_installer  # noqa: E402


def load_stop_hook():
    path = SCRIPTS / "agent_memory_stop_hook.py"
    spec = importlib.util.spec_from_file_location("test_antigravity_stop_hook_module", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class HostRegistryTests(unittest.TestCase):
    def test_every_canonical_writer_is_an_interactive_host(self) -> None:
        self.assertEqual(agent_hosts.CANONICAL_WRITER_ACTORS, ("codex", "claude", "antigravity", "workbuddy", "dsh", "zcode"))
        self.assertEqual(agent_hosts.CANONICAL_WRITER_ACTORS, agent_hosts.AGENT_HOSTS)
        self.assertEqual(
            agent_hosts.PREVIOUS_CANONICAL_WRITER_ACTORS,
            (("codex", "claude", "ailu"), ("codex", "claude", "antigravity", "workbuddy")),
        )

    def test_retired_ailu_client_has_no_identity_left(self) -> None:
        for collection in (
            agent_hosts.ALL_ACTORS,
            agent_hosts.ASSERTED_BY_VALUES,
            agent_hosts.AGENT_SCOPES,
            agent_hosts.SESSION_ENV_KEYS,
            memory_state.OBSERVABILITY_ACTOR_VALUES,
        ):
            self.assertNotIn("ailu", collection)
        import agent_memory_claim as memory_claim
        import agent_memory_write as memory_write

        self.assertNotIn("ailu", memory_claim.ACTOR_SESSION_ENV_KEYS)
        self.assertNotIn("ailu", memory_write.SUPPORTED_WRITER_ACTORS)

    def test_memoryctl_bootstrap_literal_matches_the_registry(self) -> None:
        # memoryctl validates the manifest before it may import siblings, so
        # the list is a literal there; it must never drift from the registry.
        text = (SCRIPTS / "memoryctl").read_text(encoding="utf-8")
        match = re.search(r'manifest\.get\("canonical_actors"\) != (\[[^\]]*\])', text)
        self.assertIsNotNone(match)
        self.assertEqual(json.loads(match.group(1)), list(agent_hosts.CANONICAL_WRITER_ACTORS))

    def test_example_config_and_windows_template_use_the_current_list(self) -> None:
        example = tomllib.loads((REPO_ROOT / "config" / "agent-memory.example.toml").read_text(encoding="utf-8"))
        self.assertEqual(
            example["write_gateway"]["canonical_actors"],
            list(agent_hosts.CANONICAL_WRITER_ACTORS),
        )
        windows = (SCRIPTS / "install-windows.ps1").read_text(encoding="utf-8")
        self.assertIn(
            "canonical_actors = " + json.dumps(list(agent_hosts.CANONICAL_WRITER_ACTORS)),
            windows,
        )

    def test_observability_guard_accepts_every_actor(self) -> None:
        self.assertTrue(set(agent_hosts.ALL_ACTORS).issubset(memory_state.OBSERVABILITY_ACTOR_VALUES))

    def test_antigravity_session_comes_from_its_conversation_id(self) -> None:
        self.assertEqual(
            agent_hosts.session_env_keys("antigravity"),
            ("AGENT_MEMORY_SESSION_ID", "ANTIGRAVITY_CONVERSATION_ID"),
        )
        self.assertIn("ANTIGRAVITY_CONVERSATION_ID", agent_hosts.HOST_NATIVE_SESSION_ENV_KEYS)
        self.assertNotIn("AGENT_MEMORY_SESSION_ID", agent_hosts.HOST_NATIVE_SESSION_ENV_KEYS)
        self.assertEqual(agent_hosts.actor_agent_scope("antigravity"), "antigravity")
        self.assertEqual(agent_hosts.actor_agent_scope("human"), "shared")
        self.assertIn("antigravity", agent_hosts.AGENT_SCOPES)

    def test_hosts_module_is_not_a_shadow_ranking_core_file(self) -> None:
        import agent_memory_shadow as shadow

        self.assertNotIn("agent_memory_hosts.py", shadow.CARRYFORWARD_RANKING_CORE_FILES)

    def test_hosts_module_is_installed_and_required(self) -> None:
        import agent_memory_check as check
        import agent_memory_doctor as doctor
        import install_runtime

        self.assertIn("agent_memory_hosts.py", install_runtime.CORE_FILES)
        self.assertIn("agent_memory_hosts.py", doctor.REQUIRED_RUNTIME_FILES)
        self.assertIn(SCRIPTS / "agent_memory_hosts.py", check.REQUIRED_LOCAL_FILES)


class AntigravityHookFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.home = Path(self.temporary.name).resolve()
        self.runtime = self.home / "runtime"
        self.python = self.runtime / ".venv" / "bin" / "python"
        (self.runtime / "scripts").mkdir(parents=True)
        self.python.parent.mkdir(parents=True)
        self.python.write_text("python\n", encoding="utf-8")
        (self.runtime / "scripts" / "memoryctl").write_text("memoryctl\n", encoding="utf-8")
        self.config_root = self.home / ".gemini" / "config"
        self.plugins = self.config_root / "plugins"
        self.plugins.mkdir(parents=True)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def canonical_entry(self) -> dict[str, object]:
        spec = automation.antigravity_stop_hook_spec()
        return {
            "type": "command",
            "command": automation.canonical_hook_command(self.python, self.runtime, spec),
            "timeout": spec.timeout,
        }

    def write_plugin(self, name: str, hooks: dict[str, object] | None, *, manifest: bool = True) -> Path:
        directory = self.plugins / name
        directory.mkdir(parents=True, exist_ok=True)
        if manifest:
            (directory / "plugin.json").write_text(json.dumps({"name": name}), encoding="utf-8")
        if hooks is not None:
            (directory / "hooks.json").write_text(json.dumps(hooks), encoding="utf-8")
        return directory

    def write_managed(self, extra: dict[str, object] | None = None) -> None:
        hooks: dict[str, object] = {automation.ANTIGRAVITY_HOOK_NAME: {"Stop": [self.canonical_entry()]}}
        hooks.update(extra or {})
        self.write_plugin(automation.ANTIGRAVITY_PLUGIN_NAME, hooks)

    def classify(self) -> dict[str, object]:
        return automation.classify_antigravity_hooks(
            automation.antigravity_hook_documents(self.home),
            runtime_python=self.python,
            runtime_root=self.runtime,
        )


class AntigravityClassifierTests(AntigravityHookFixture):
    def test_one_managed_route_is_healthy_and_unrelated_hooks_are_ignored(self) -> None:
        self.write_managed({"reminder": {"PreInvocation": [{"type": "command", "command": "./r.sh"}]}})
        self.write_plugin("other", {"lcu": {"Stop": [{"type": "command", "command": "node adapter.mjs --hook"}]}})
        result = self.classify()
        self.assertTrue(result["healthy"], result)
        stop = result["events"]["Stop"]
        self.assertEqual(stop["canonical_count"], 1)
        self.assertEqual(stop["managed_canonical_count"], 1)
        self.assertEqual(stop["unrelated_count"], 1)

    def test_missing_plugin_or_missing_manifest_is_unhealthy(self) -> None:
        self.assertFalse(self.classify()["healthy"])
        self.write_plugin(
            automation.ANTIGRAVITY_PLUGIN_NAME,
            {automation.ANTIGRAVITY_HOOK_NAME: {"Stop": [self.canonical_entry()]}},
            manifest=False,
        )
        self.assertFalse(self.classify()["healthy"])

    def test_plugin_disabled_in_antigravity_config_is_unhealthy(self) -> None:
        self.write_managed()
        (self.config_root / "config.json").write_text(
            json.dumps({"plugins": {automation.ANTIGRAVITY_PLUGIN_NAME: {"enabled": False}}}),
            encoding="utf-8",
        )
        result = self.classify()
        self.assertFalse(result["healthy"])
        self.assertEqual(result["events"]["Stop"]["disabled_count"], 1)

    def test_disabled_named_hook_is_unhealthy(self) -> None:
        self.write_plugin(
            automation.ANTIGRAVITY_PLUGIN_NAME,
            {automation.ANTIGRAVITY_HOOK_NAME: {"enabled": False, "Stop": [self.canonical_entry()]}},
        )
        self.assertFalse(self.classify()["healthy"])

    def test_duplicate_route_in_another_plugin_or_global_hooks_is_unhealthy(self) -> None:
        self.write_managed()
        self.write_plugin("copy", {"memory": {"Stop": [self.canonical_entry()]}})
        result = self.classify()
        self.assertFalse(result["healthy"])
        self.assertIn("HOOK_ROUTE_OUTSIDE_MANAGED_PLUGIN", result["events"]["Stop"]["reason_counts"])

        (self.plugins / "copy" / "hooks.json").write_text("{}", encoding="utf-8")
        (self.config_root / "hooks.json").write_text(
            json.dumps({"memory": {"Stop": [self.canonical_entry()]}}), encoding="utf-8"
        )
        self.assertFalse(self.classify()["healthy"])

    def test_grouped_stop_form_is_not_trusted(self) -> None:
        self.write_plugin(
            automation.ANTIGRAVITY_PLUGIN_NAME,
            {automation.ANTIGRAVITY_HOOK_NAME: {"Stop": [{"hooks": [self.canonical_entry()]}]}},
        )
        result = self.classify()
        self.assertFalse(result["healthy"])
        self.assertIn("HOOK_ROUTE_GROUPED_UNSUPPORTED", result["events"]["Stop"]["reason_counts"])

    def test_wrong_actor_or_timeout_is_not_canonical(self) -> None:
        entry = self.canonical_entry()
        entry["command"] = str(entry["command"]).replace("--actor antigravity", "--actor codex")
        self.write_plugin(automation.ANTIGRAVITY_PLUGIN_NAME, {automation.ANTIGRAVITY_HOOK_NAME: {"Stop": [entry]}})
        self.assertFalse(self.classify()["healthy"])
        entry = self.canonical_entry()
        entry["timeout"] = 30
        self.write_plugin(automation.ANTIGRAVITY_PLUGIN_NAME, {automation.ANTIGRAVITY_HOOK_NAME: {"Stop": [entry]}})
        self.assertFalse(self.classify()["healthy"])

    def test_symlinked_managed_hooks_file_is_unhealthy(self) -> None:
        target = self.home / "elsewhere.json"
        target.write_text(json.dumps({automation.ANTIGRAVITY_HOOK_NAME: {"Stop": [self.canonical_entry()]}}), encoding="utf-8")
        directory = self.write_plugin(automation.ANTIGRAVITY_PLUGIN_NAME, None)
        (directory / "hooks.json").symlink_to(target)
        self.assertFalse(self.classify()["healthy"])

    def test_default_required_hosts_follow_antigravity_presence(self) -> None:
        self.assertEqual(automation.default_required_hosts(self.home), ("antigravity", "claude", "codex"))
        with tempfile.TemporaryDirectory() as other:
            self.assertEqual(automation.default_required_hosts(Path(other)), ("claude", "codex"))


class AntigravityInstallerTests(AntigravityHookFixture):
    def test_hooks_payload_preserves_unrelated_hooks_and_removes_stale_routes(self) -> None:
        hooks = self.plugins / automation.ANTIGRAVITY_PLUGIN_NAME / "hooks.json"
        hooks.parent.mkdir(parents=True)
        stale = self.canonical_entry()
        hooks.write_text(json.dumps({
            "old-memory": {"Stop": [stale, {"type": "command", "command": "./keep.sh"}]},
            "reminder": {"PreInvocation": [{"type": "command", "command": "./r.sh"}]},
        }), encoding="utf-8")
        with mock.patch.object(host_installer, "RUNTIME_ROOT", self.runtime):
            content, operations = host_installer.antigravity_hooks_payload(hooks, self.python)
        payload = json.loads(content)
        self.assertIn("antigravity_duplicate_stop_removed", operations)
        self.assertEqual(payload["old-memory"]["Stop"], [{"type": "command", "command": "./keep.sh"}])
        self.assertIn("reminder", payload)
        self.assertEqual(payload[automation.ANTIGRAVITY_HOOK_NAME]["Stop"], [self.canonical_entry()])
        with (
            mock.patch.object(automation.Path, "home", return_value=self.home),
            mock.patch.object(host_installer, "RUNTIME_ROOT", self.runtime),
        ):
            health = host_installer.antigravity_planned_health(content, self.python)
        self.assertTrue(health["healthy"], health)

    def test_planned_health_refuses_a_disabled_plugin_or_outside_duplicate(self) -> None:
        with mock.patch.object(host_installer, "RUNTIME_ROOT", self.runtime):
            content, _operations = host_installer.antigravity_hooks_payload(
                self.plugins / automation.ANTIGRAVITY_PLUGIN_NAME / "hooks.json", self.python
            )
        (self.config_root / "config.json").write_text(
            json.dumps({"plugins": {automation.ANTIGRAVITY_PLUGIN_NAME: {"enabled": False}}}),
            encoding="utf-8",
        )
        with (
            mock.patch.object(automation.Path, "home", return_value=self.home),
            mock.patch.object(host_installer, "RUNTIME_ROOT", self.runtime),
            self.assertRaisesRegex(ValueError, "ANTIGRAVITY_PLUGIN_DISABLED"),
        ):
            host_installer.antigravity_planned_health(content, self.python)
        (self.config_root / "config.json").write_text("{}", encoding="utf-8")
        self.write_plugin("copy", {"memory": {"Stop": [self.canonical_entry()]}})
        with (
            mock.patch.object(automation.Path, "home", return_value=self.home),
            mock.patch.object(host_installer, "RUNTIME_ROOT", self.runtime),
            self.assertRaisesRegex(ValueError, "ANTIGRAVITY_HOOK_CANONICALIZATION_FAILED"),
        ):
            host_installer.antigravity_planned_health(content, self.python)

    def test_manifest_is_created_kept_or_refused_for_a_foreign_plugin(self) -> None:
        manifest = self.plugins / automation.ANTIGRAVITY_PLUGIN_NAME / "plugin.json"
        content, operations = host_installer.antigravity_manifest_payload(manifest)
        self.assertEqual(json.loads(content)["name"], automation.ANTIGRAVITY_PLUGIN_NAME)
        self.assertEqual(operations, ["antigravity_plugin_manifest_added"])
        manifest.parent.mkdir(parents=True)
        manifest.write_bytes(content)
        kept, operations = host_installer.antigravity_manifest_payload(manifest)
        self.assertEqual(kept, content)
        self.assertEqual(operations, ["antigravity_plugin_manifest_kept"])
        manifest.write_text(json.dumps({"name": "someone-else"}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "ANTIGRAVITY_PLUGIN_CONFLICT"):
            host_installer.antigravity_manifest_payload(manifest)

    def test_installer_hook_command_uses_the_named_host_actor(self) -> None:
        rendered = host_installer.command(
            self.python, "agent_memory_stop_hook.py",
            "--actor", "antigravity", "--protocol", "antigravity",
        )
        self.assertIn("--actor antigravity stop-hook --protocol antigravity", rendered)
        with self.assertRaisesRegex(ValueError, "HOST_HOOK_ACTOR_INVALID"):
            host_installer.command(self.python, "agent_memory_stop_hook.py", "--actor", "human")


class HostAttestationTests(AntigravityHookFixture):
    def write_codex(self, extra_stop: list[dict[str, object]] | None = None, managed: bool = True) -> None:
        codex = self.home / ".codex"
        codex.mkdir(exist_ok=True)
        entries: list[dict[str, object]] = []
        if managed:
            entries.append({
                "type": "command",
                "command": automation.canonical_hook_command(
                    self.python, self.runtime, automation.codex_stop_hook_spec()
                ),
                "timeout": 320,
            })
        hooks = {"Stop": [{"hooks": entries}]}
        if extra_stop:
            hooks["UserPromptSubmit"] = [{"hooks": extra_stop}]
        (codex / "hooks.json").write_text(json.dumps({"hooks": hooks}), encoding="utf-8")
        (codex / "config.toml").write_text('model = "x"\n[features]\nhooks = true\n', encoding="utf-8")

    def publish(self, hosts: tuple[str, ...]) -> dict[str, object]:
        with (
            mock.patch.object(migrate.Path, "home", return_value=self.home),
            mock.patch.object(migrate, "RUNTIME_ROOT", self.runtime),
        ):
            return migrate._host_hook_health(
                no_host_hooks=False,
                required_hosts=hosts,
                runtime_python=self.python,
            )

    def integrity(self, published: dict[str, object]) -> dict[str, object]:
        with (
            mock.patch.object(memory_env.Path, "home", return_value=self.home),
            mock.patch.object(memory_env, "RUNTIME_ROOT", self.runtime),
        ):
            return memory_env.managed_host_hook_integrity(
                {"preflight_attestation": {"host_hooks": published}}
            )

    def test_antigravity_attestation_round_trips_and_detects_removal(self) -> None:
        self.write_managed()
        published = self.publish(("antigravity",))
        self.assertEqual(published["hosts"], ["antigravity"])
        self.assertTrue(published["antigravity"]["semantic_routes"]["healthy"])
        self.assertTrue(self.integrity(published)["ok"])
        # An unrelated hook in another plugin does not matter.
        self.write_plugin("other", {"hint": {"PreInvocation": [{"type": "command", "command": "./h.sh"}]}})
        self.assertTrue(self.integrity(published)["ok"])
        # Removing the managed route does.
        (self.plugins / automation.ANTIGRAVITY_PLUGIN_NAME / "hooks.json").write_text("{}", encoding="utf-8")
        result = self.integrity(published)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason_code"], "HOST_HOOK_ATTESTATION_MISMATCH")

    def test_publish_refuses_an_unhealthy_antigravity_plugin(self) -> None:
        with self.assertRaisesRegex(ValueError, "ANTIGRAVITY_HOOKS_INVALID"):
            self.publish(("antigravity",))

    def test_codex_attestation_is_semantic_so_a_prompt_hint_keeps_it_ready(self) -> None:
        self.write_codex()
        published = self.publish(("codex",))
        self.assertTrue(published["codex"]["semantic_routes"]["healthy"])
        self.assertTrue(self.integrity(published)["ok"])
        self.write_codex(extra_stop=[{"type": "command", "command": "python3 memory_hint.py codex", "timeout": 5}])
        self.assertTrue(self.integrity(published)["ok"])
        self.write_codex(managed=False)
        self.assertFalse(self.integrity(published)["ok"])

    def test_legacy_codex_marker_with_bare_classification_still_upgrades(self) -> None:
        self.write_codex()
        published = self.publish(("codex",))
        legacy = json.loads(json.dumps(published))
        legacy["codex"].pop("semantic_routes")
        self.assertTrue(self.integrity(legacy)["ok"])
        legacy["codex"]["classification"]["healthy"] = False
        self.assertFalse(self.integrity(legacy)["ok"])

    def test_unknown_host_in_attestation_is_invalid(self) -> None:
        result = self.integrity({
            "policy": "required", "verified": True, "hosts": ["opencode"], "opencode": {},
        })
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason_code"], "HOST_HOOK_ATTESTATION_INVALID")


class GatewayActorMigrationTests(unittest.TestCase):
    TEXT = (
        "[write_gateway]\n"
        'mode = "enforce"\n'
        "writer_protocol_version = 2\n"
        f"state_schema_required = {memory_state.STATE_SCHEMA_VERSION}\n"
        'canonical_actors = ["codex", "claude", "ailu"]  # attested\n'
        "path_fencing = true\n"
        "claims_are_projection = true\n"
        "full_vault = true\n"
        "ttl_hours = 24\n"
        "\n[other]\nkeep = 1\n"
    )

    def test_exact_previous_list_is_rewritten_in_place(self) -> None:
        payload = tomllib.loads(self.TEXT)
        self.assertTrue(migrate._write_gateway_actor_upgradeable(payload))
        migrated = migrate._upgrade_write_gateway_canonical_actors(self.TEXT)
        parsed = tomllib.loads(migrated)
        self.assertEqual(parsed["write_gateway"]["canonical_actors"], list(agent_hosts.CANONICAL_WRITER_ACTORS))
        self.assertEqual(parsed["other"], {"keep": 1})
        self.assertIn("# attested", migrated)
        migrate._write_gateway_health(parsed)
        self.assertFalse(migrate._write_gateway_actor_upgradeable(parsed))

    def test_any_other_list_is_not_an_upgrade_source(self) -> None:
        for actors in (["codex", "claude"], ["claude", "codex", "ailu"], ["codex", "claude", "ailu", "x"]):
            with self.subTest(actors=actors):
                text = self.TEXT.replace('["codex", "claude", "ailu"]', json.dumps(actors))
                self.assertFalse(migrate._write_gateway_actor_upgradeable(tomllib.loads(text)))


class AntigravityStopProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_stop_hook()
        gc.collect()
        for name, value in (
            ("assert_runtime_ready", {"ready": True}),
            ("remind_usage_pending", None),
        ):
            patcher = mock.patch.object(self.module, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name, value in (("adopted_stale_without_verification", 0), ("record_task_completed", None)):
            patcher = mock.patch.object(self.module.observability, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def args(self) -> types.SimpleNamespace:
        return types.SimpleNamespace(
            actor="antigravity", protocol="antigravity", event="stop-hook",
            non_blocking=False, auto_closeout=True, timeout=300,
        )

    def run_main(self, payload: dict[str, object], *, own_claims: list[dict[str, object]]) -> tuple[int, str]:
        stdout = io.StringIO()
        with (
            mock.patch.object(self.module, "parse_args", return_value=self.args()),
            mock.patch.object(self.module, "read_payload", return_value=payload),
            mock.patch.object(self.module, "pending_paths", return_value=[Path("/tmp/pending.md")]),
            mock.patch.object(self.module, "active_claim_lease_rows", return_value=own_claims),
            mock.patch.object(self.module, "all_active_claim_lease_rows", return_value=[]),
            mock.patch.object(self.module, "run_closeout", return_value={"status": "error", "error": "synthetic"}),
            mock.patch.object(self.module, "notify") as notified,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = self.module.run()
        self.notified = notified
        return code, stdout.getvalue()

    def live_claim(self) -> list[dict[str, object]]:
        return [{"lease_state": "live", "path": "/tmp/pending.md", "rel_path": "项目/x.md"}]

    def base_payload(self, **extra: object) -> dict[str, object]:
        return {"conversationId": "c0ffee", "terminationReason": "NO_TOOL_CALL", **extra}

    def test_own_failed_closeout_requests_continuation_with_json(self) -> None:
        code, stdout = self.run_main(self.base_payload(), own_claims=self.live_claim())
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["decision"], "continue")
        self.assertIn("synthetic", payload["reason"])

    def test_session_without_own_claims_never_blocks(self) -> None:
        # Another session's dirty file must not trap a scheduled sidecar.
        code, stdout = self.run_main(self.base_payload(), own_claims=[])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout), {})
        self.notified.assert_called_once()

    def test_continued_or_abnormal_turns_never_block(self) -> None:
        for payload in (
            self.base_payload(continuationActive=True),
            self.base_payload(terminationReason="USER_CANCELED"),
            self.base_payload(terminationReason="MAX_INVOCATIONS"),
            {"conversationId": "c0ffee"},
        ):
            with self.subTest(payload=payload):
                code, stdout = self.run_main(payload, own_claims=self.live_claim())
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(stdout), {})

    def test_success_prints_exactly_one_empty_object(self) -> None:
        stdout = io.StringIO()
        with (
            mock.patch.object(self.module, "parse_args", return_value=self.args()),
            mock.patch.object(self.module, "read_payload", return_value=self.base_payload()),
            mock.patch.object(self.module, "pending_paths", return_value=[]),
            mock.patch.object(self.module, "active_claim_lease_rows", return_value=[]),
            mock.patch.object(self.module, "all_active_claim_lease_rows", return_value=[]),
            contextlib.redirect_stdout(stdout),
        ):
            self.assertEqual(self.module.run(), 0)
        self.assertEqual(stdout.getvalue(), "{}\n")

    def test_unexpected_exception_still_emits_json_for_antigravity(self) -> None:
        stdout = io.StringIO()
        with (
            mock.patch.object(self.module, "parse_args", return_value=self.args()),
            mock.patch.object(self.module, "read_payload", return_value=self.base_payload()),
            mock.patch.object(self.module, "active_claim_lease_rows", return_value=[]),
            mock.patch.object(self.module, "unresolved_closeout_incidents", side_effect=RuntimeError("boom")),
            mock.patch.object(self.module, "notify"),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(self.module.run(), 0)
        self.assertEqual(json.loads(stdout.getvalue()), {})

    def test_session_key_reads_the_conversation_id(self) -> None:
        self.assertEqual(self.module.session_key({"conversationId": "abc"}, "antigravity"), "abc")
        with mock.patch.dict(self.module.os.environ, {"ANTIGRAVITY_CONVERSATION_ID": "env-id"}, clear=False):
            self.assertEqual(self.module.session_key({}, "antigravity"), "env-id")

    def test_codex_and_claude_protocols_are_unchanged(self) -> None:
        stdout = io.StringIO()
        with (
            mock.patch.object(self.module, "notify"),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(self.module.report_failure("codex", {"status": "error", "error": "x"}), 2)
        self.assertEqual(stdout.getvalue(), "")


class RelevanceFloorTests(unittest.TestCase):
    def row(self, score: float) -> object:
        return types.SimpleNamespace(legacy_score=score)

    def test_rows_below_half_of_the_best_match_are_dropped(self) -> None:
        rows = [self.row(score) for score in (4.0, 2.5, 2.0, 1.99, 0.3)]
        kept, dropped = memory_search.apply_relevance_floor(rows)
        self.assertEqual([row.legacy_score for row in kept], [4.0, 2.5, 2.0])
        self.assertEqual(dropped, 2)

    def test_empty_or_zero_scores_are_returned_unchanged(self) -> None:
        self.assertEqual(memory_search.apply_relevance_floor([]), ([], 0))
        rows = [self.row(0.0), self.row(0.0)]
        self.assertEqual(memory_search.apply_relevance_floor(rows), (rows, 0))

    def test_cli_floor_is_on_by_default_and_can_be_disabled(self) -> None:
        with mock.patch.object(sys, "argv", ["agent_memory_search.py", "query"]):
            self.assertTrue(memory_search.parse_args().relevance_floor)
        with mock.patch.object(sys, "argv", ["agent_memory_search.py", "query", "--no-relevance-floor"]):
            self.assertFalse(memory_search.parse_args().relevance_floor)

    def test_reconciliation_search_opts_out(self) -> None:
        text = (SCRIPTS / "agent_memory_closeout.py").read_text(encoding="utf-8")
        self.assertIn('"--no-relevance-floor"', text)


class UserMemoryExclusionTests(unittest.TestCase):
    @staticmethod
    def namespace(**overrides: object) -> types.SimpleNamespace:
        values: dict[str, object] = {
            "agent_scope": "", "track": "", "memory_type": "", "user_id": "",
            "agent_id": "", "app_id": "", "session_id": "", "project_id": "",
            "current_project": "", "cross_project": False, "status": "",
            "include_inactive": False, "has_open_loop": False,
            "include_supporting": False, "as_of": "", "no_log": True,
            "query": "fixture", "ranking_version": "hybrid-v1",
            "semantic_mode": "off", "no_zvec": True, "force_rg": False,
            "relevance_floor": False,
        }
        values.update(overrides)
        return types.SimpleNamespace(**values)

    @staticmethod
    def result(rel_path: str, score: float) -> object:
        return memory_search.SearchResult(
            path=f"/vault/{rel_path}", rel_path=rel_path, status="active",
            memory_type="workflow", memory_id_value=f"{abs(hash(rel_path)):064d}"[-64:],
            sources={"sqlite"}, legacy_score=score,
        )

    def test_only_the_top_level_user_memory_folder_matches(self) -> None:
        self.assertTrue(memory_search.is_user_memory_path("用户记忆/偏好与边界.md"))
        self.assertTrue(memory_search.is_user_memory_path("/用户记忆/本机资料位置.md"))
        self.assertTrue(memory_search.is_user_memory_path("用户记忆\\长期画像.md"))
        self.assertFalse(memory_search.is_user_memory_path("项目/用户记忆迁移.md"))
        self.assertFalse(memory_search.is_user_memory_path("用户记忆说明.md"))
        self.assertFalse(memory_search.is_user_memory_path(""))

    def test_cli_excludes_by_default_and_flags_restore_it(self) -> None:
        with mock.patch.object(sys, "argv", ["agent_memory_search.py", "query"]):
            parsed = memory_search.parse_args()
        self.assertTrue(memory_search.user_memory_exclusion_active(parsed))
        with mock.patch.object(sys, "argv", ["agent_memory_search.py", "query", "--include-user-memory"]):
            parsed = memory_search.parse_args()
        self.assertFalse(memory_search.user_memory_exclusion_active(parsed))
        with mock.patch.object(sys, "argv", ["agent_memory_search.py", "query", "--track", "user"]):
            parsed = memory_search.parse_args()
        self.assertFalse(memory_search.user_memory_exclusion_active(parsed))

    def test_exclusion_runs_before_the_limit_and_after_shadow_ids(self) -> None:
        checkpoint = [
            self.result("用户记忆/偏好与边界.md", 5.0),
            self.result("项目/甲.md", 4.0),
            self.result("用户记忆/本机资料位置.md", 3.5),
            self.result("工作流/乙.md", 3.0),
            self.result("决策/丙.md", 2.5),
        ]
        namespace = self.namespace(limit=2, exclude_user_memory=True)
        with (
            mock.patch.object(memory_search, "index_projection_health", return_value={"status": "ok"}),
            mock.patch.object(memory_search, "legacy_sqlite_search", return_value=(checkpoint, [])),
        ):
            rows, _warnings, failed = memory_search.run_search(namespace)
        self.assertFalse(failed)
        self.assertEqual([row.rel_path for row in rows], ["项目/甲.md", "工作流/乙.md"])
        self.assertEqual(namespace._user_memory_excluded, 2)
        # Telemetry still records the unfiltered checkpoint order.
        self.assertEqual(len(namespace._v1_result_memory_ids), 2)
        self.assertEqual(namespace._v1_result_memory_ids[0], checkpoint[0].memory_id)

    def test_callers_without_the_attribute_see_everything(self) -> None:
        checkpoint = [self.result("用户记忆/偏好与边界.md", 5.0), self.result("项目/甲.md", 4.0)]
        namespace = self.namespace(limit=5)
        with (
            mock.patch.object(memory_search, "index_projection_health", return_value={"status": "ok"}),
            mock.patch.object(memory_search, "legacy_sqlite_search", return_value=(checkpoint, [])),
        ):
            rows, _warnings, _failed = memory_search.run_search(namespace)
        self.assertEqual(len(rows), 2)
        self.assertEqual(namespace._user_memory_excluded, 0)

    def test_reconciliation_and_retrieve_wiring(self) -> None:
        closeout = (SCRIPTS / "agent_memory_closeout.py").read_text(encoding="utf-8")
        self.assertIn('"--include-user-memory"', closeout)
        retrieve = (SCRIPTS / "agent_memory_retrieve.py").read_text(encoding="utf-8")
        self.assertIn(
            'exclude_user_memory=view == "query" and not synthetic_benchmark', retrieve
        )


class SessionBridgeTests(unittest.TestCase):
    def test_claude_bridge_clears_every_other_host_identity(self) -> None:
        import agent_memory_session_hook as session_hook

        with tempfile.TemporaryDirectory() as temporary:
            env_file = Path(temporary) / "env.sh"
            with (
                mock.patch.object(sys, "argv", ["agent_memory_session_hook.py", "--actor", "claude"]),
                mock.patch.object(session_hook, "assert_runtime_ready", return_value={"ready": True}),
                mock.patch.object(session_hook, "record_task_seen", create=True),
                mock.patch.dict(session_hook.os.environ, {"CLAUDE_ENV_FILE": str(env_file)}, clear=False),
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps({"session_id": "s-1"}))),
            ):
                self.assertEqual(session_hook.main(), 0)
            text = env_file.read_text(encoding="utf-8")
        self.assertIn("unset CODEX_THREAD_ID\n", text)
        self.assertIn("unset ANTIGRAVITY_CONVERSATION_ID\n", text)
        self.assertNotIn("unset CLAUDE_SESSION_ID", text)


if __name__ == "__main__":
    unittest.main()
