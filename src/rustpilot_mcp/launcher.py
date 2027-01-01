"""Inert Windows launch and rollback descriptions; no executor or host I/O."""

from dataclasses import dataclass

_TASK_NAME = "RustPilot MCP"
_SHORTCUT_NAME = "RustPilot MCP.lnk"


@dataclass(frozen=True, slots=True)
class LaunchPlan:
    task_name: str
    desktop_shortcut: str
    shortcut_task: str
    principal: str
    logon_type: str
    run_level: str
    module: str
    module_args: tuple[str, ...]
    aggregator_mcp_url: str
    ingress_config_path: str


@dataclass(frozen=True, slots=True)
class SecureDesktopChange:
    expected_enabled: bool
    desired_enabled: bool

    def __post_init__(self) -> None:
        if (type(self.expected_enabled) is not bool or type(self.desired_enabled) is not bool
                or self.expected_enabled == self.desired_enabled):
            raise ValueError("Option B requires distinct verified boolean settings.")


@dataclass(frozen=True, slots=True)
class RollbackPlan:
    remove_owned_shortcut: str | None
    remove_owned_task: str | None
    restore_secure_desktop: SecureDesktopChange | None


def plan_launch(*, ingress_config_path: str) -> LaunchPlan:
    """Describe launch with a caller-selected runtime config file; never read it here."""
    if not isinstance(ingress_config_path, str) or not ingress_config_path.strip():
        raise ValueError("Launch requires a runtime ingress configuration path.")
    return LaunchPlan(
        task_name=_TASK_NAME, desktop_shortcut=_SHORTCUT_NAME, shortcut_task=_TASK_NAME,
        principal="interactive-owner", logon_type="InteractiveToken", run_level="HighestAvailable",
        module="rustpilot_mcp.server", module_args=("--http",),
        aggregator_mcp_url="http://127.0.0.1:23848/mcp", ingress_config_path=ingress_config_path,
    )


def plan_option_b(*, approved: bool = False, original_enabled: bool | None = None,
                  desired_enabled: bool | None = None) -> SecureDesktopChange | None:
    """Describe a separately approved toggle; default launch leaves UAC alone."""
    if approved is not True:
        return None
    if type(original_enabled) is not bool or type(desired_enabled) is not bool:
        raise ValueError("Option B requires verified boolean settings.")
    if original_enabled == desired_enabled:
        return None
    return SecureDesktopChange(original_enabled, desired_enabled)


def plan_rollback(*, owned_shortcut_created: bool = False, owned_task_created: bool = False,
                  applied_option_b: SecureDesktopChange | None = None) -> RollbackPlan:
    """Plan only recorded changes; restore the setting only from the recorded post-change value."""
    if type(owned_shortcut_created) is not bool or type(owned_task_created) is not bool:
        raise ValueError("Rollback requires verified ownership of created assets.")
    if applied_option_b is not None and type(applied_option_b) is not SecureDesktopChange:
        raise ValueError("Rollback requires the recorded Option B change.")
    return RollbackPlan(
        remove_owned_shortcut=_SHORTCUT_NAME if owned_shortcut_created else None,
        remove_owned_task=_TASK_NAME if owned_task_created else None,
        restore_secure_desktop=None if applied_option_b is None else SecureDesktopChange(
            applied_option_b.desired_enabled, applied_option_b.expected_enabled,
        ),
    )
