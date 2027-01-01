"""Validate Windows plan data without loading Windows APIs or provisioning anything."""

from dataclasses import FrozenInstanceError
import unittest
from unittest.mock import patch

from rustpilot_mcp.launcher import RollbackPlan, SecureDesktopChange, plan_launch, plan_option_b, plan_rollback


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
