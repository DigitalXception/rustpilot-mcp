"""Validate Windows plan data without loading Windows APIs or provisioning anything."""

from dataclasses import FrozenInstanceError, asdict
import json
import unittest
from unittest.mock import patch

from rustpilot_mcp.launcher import (
    RollbackPlan,
    SecureDesktopChange,
    build_ingress_manifest,
    build_rollback_manifest,
    build_shortcut_manifest,
    build_task_manifest,
    plan_launch,
    plan_option_b,
    plan_rollback,
)


class LauncherPlanTests(unittest.TestCase):
    def test_launch_plan_is_fixed_interactive_owned_and_routes_only_to_the_aggregator(self):
        # Plans need no process, filesystem or environment access.
        with (patch("subprocess.Popen", side_effect=AssertionError("Unexpected process")),
              patch("builtins.open", side_effect=AssertionError("Unexpected file access")),
              patch("os.getenv", side_effect=AssertionError("Unexpected environment lookup"))):
            plan = plan_launch(ingress_config_path="fixture.env")
            self.assertEqual(plan, plan_launch(ingress_config_path="fixture.env"))
            self.assertIsNone(plan_option_b())
            self.assertEqual(plan_rollback(), RollbackPlan(None, None, None))
        self.assertEqual(plan.shortcut_task, plan.task_name)
        self.assertEqual(plan.desktop_shortcut, plan.task_name + ".lnk")
        self.assertEqual((plan.principal, plan.logon_type, plan.run_level),
                         ("interactive-owner", "InteractiveToken", "HighestAvailable"))
        self.assertEqual((plan.module, plan.module_args), ("rustpilot_mcp.server", ("--http",)))
        self.assertEqual(plan.aggregator_mcp_url, "http://127.0.0.1:23848/mcp")
        self.assertEqual(plan.ingress_config_path, "fixture.env")
        with self.assertRaises(FrozenInstanceError):
            plan.aggregator_mcp_url = "elsewhere"

    def test_ingress_config_path_is_required_and_does_not_select_the_route(self):
        with self.assertRaises(TypeError):
            plan_launch()
        for path in (None, "", "   "):
            with self.subTest(path=path), self.assertRaises(ValueError):
                plan_launch(ingress_config_path=path)
        plan = plan_launch(ingress_config_path="other-fixture.env")
        self.assertEqual(plan.ingress_config_path, "other-fixture.env")
        self.assertEqual(plan.aggregator_mcp_url, "http://127.0.0.1:23848/mcp")

    def test_option_b_requires_separate_explicit_approval_and_known_prior_setting(self):
        for approval in (False, None, 1, "yes"):
            with self.subTest(approval=approval):
                self.assertIsNone(plan_option_b(approved=approval, original_enabled=True, desired_enabled=False))
        with self.assertRaises(ValueError):
            plan_option_b(approved=True, desired_enabled=False)
        with self.assertRaises(ValueError):
            plan_option_b(approved=True, original_enabled=True, desired_enabled=0)
        self.assertIsNone(plan_option_b(approved=True, original_enabled=True, desired_enabled=True))

    def test_rollback_reverses_only_recorded_changes_with_expected_current_setting(self):
        plan = plan_launch(ingress_config_path="fixture.env")
        self.assertEqual(plan_rollback(owned_task_created=True), RollbackPlan(None, plan.task_name, None))
        self.assertEqual(plan_rollback(owned_shortcut_created=True), RollbackPlan(plan.desktop_shortcut, None, None))
        for original in (True, False):
            with self.subTest(original=original):
                change = plan_option_b(approved=True, original_enabled=original, desired_enabled=not original)
                self.assertEqual(change, SecureDesktopChange(original, not original))
                rollback = plan_rollback(owned_shortcut_created=True, owned_task_created=True, applied_option_b=change)
                self.assertEqual(rollback, RollbackPlan(plan.desktop_shortcut, plan.task_name,
                                                       SecureDesktopChange(not original, original)))
        with self.assertRaises(ValueError):
            plan_rollback(owned_task_created=1)
        with self.assertRaises(ValueError):
            plan_rollback(applied_option_b={"original_enabled": True})


class LauncherManifestTests(unittest.TestCase):
    def test_manifests_are_fixed_json_data_without_host_io(self):
        with (patch("subprocess.Popen", side_effect=AssertionError("Unexpected process")),
              patch("builtins.open", side_effect=AssertionError("Unexpected file access")),
              patch("os.getenv", side_effect=AssertionError("Unexpected environment lookup"))):
            task = asdict(build_task_manifest())
            shortcut = asdict(build_shortcut_manifest())
            ingress = asdict(build_ingress_manifest())
            rollback = asdict(build_rollback_manifest())
        self.assertEqual(json.loads(json.dumps((task, shortcut, ingress, rollback))), [
            {"name": "RustPilot MCP", "principal": "interactive-owner",
             "logon_type": "InteractiveToken", "run_level": "HighestAvailable",
             "action": "start-authenticated-aggregator"},
            {"name": "RustPilot MCP.lnk", "location": "owner-desktop", "target_task": task["name"]},
            {"target": "http://127.0.0.1:23848/mcp", "authentication_required": True,
             "runtime_id_source": ".env.local"},
            {"remove_owned_shortcut": None, "remove_owned_task": None, "restore_secure_desktop": None},
        ])

    def test_fixed_builders_reject_overrides_and_serialized_edits_do_not_persist(self):
        for build, field, override in (
            (build_task_manifest, "action", "unapproved"),
            (build_task_manifest, "principal", "SYSTEM"),
            (build_shortcut_manifest, "target_task", "other-task"),
            (build_shortcut_manifest, "location", "other-folder"),
            (build_ingress_manifest, "target", "http://127.0.0.1:23847/mcp"),
            (build_ingress_manifest, "runtime_id_source", "other.env"),
            (build_ingress_manifest, "authentication_required", False),
        ):
            with self.subTest(field=field):
                manifest = build()
                for constructor in (build, type(manifest)):
                    with self.assertRaises(TypeError):
                        constructor(**{field: override})
                with self.assertRaises(FrozenInstanceError):
                    setattr(manifest, field, override)
                serialized = asdict(manifest)
                serialized[field] = override
                self.assertEqual(build(), manifest)
                self.assertNotEqual(asdict(manifest), serialized)
        with self.assertRaises(TypeError):
            build_ingress_manifest(runtime_id="dummy")

    def test_rollback_manifest_removes_only_recorded_assets(self):
        for shortcut, task in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(shortcut=shortcut, task=task):
                self.assertEqual(build_rollback_manifest(owned_shortcut_created=shortcut,
                                                         owned_task_created=task), RollbackPlan(
                    build_shortcut_manifest().name if shortcut else None,
                    build_task_manifest().name if task else None,
                    None,
                ))
        for kwargs in ({"owned_task_created": 1}, {"owned_shortcut_created": []},
                       {"option_b_approved": "yes"},
                       {"option_b_approved": True, "applied_option_b": {"expected_enabled": True}}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                build_rollback_manifest(**kwargs)
        with self.assertRaises(TypeError):
            build_rollback_manifest(remove_owned_task="other-task")

    def test_option_b_rollback_requires_approval_and_snapshots_exact_prior_state(self):
        self.assertEqual(build_rollback_manifest(option_b_approved=True), RollbackPlan(None, None, None))
        for original in (True, False):
            with self.subTest(original=original):
                record = plan_option_b(approved=True, original_enabled=original, desired_enabled=not original)
                with self.assertRaises(ValueError):
                    build_rollback_manifest(applied_option_b=record)
                manifest = build_rollback_manifest(option_b_approved=True, applied_option_b=record)
                self.assertEqual(json.loads(json.dumps(asdict(manifest)))["restore_secure_desktop"],
                                 {"expected_enabled": not original, "desired_enabled": original})
                # Even a low-level bypass of the frozen record cannot alias the result.
                object.__setattr__(record, "expected_enabled", "invalid")
                self.assertEqual(manifest.restore_secure_desktop, SecureDesktopChange(not original, original))
                with self.assertRaises(ValueError):
                    build_rollback_manifest(option_b_approved=True, applied_option_b=record)
