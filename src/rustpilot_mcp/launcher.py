"""Inert Windows launch and rollback descriptions; no executor or host I/O."""

from dataclasses import dataclass, field
from typing import Literal

_TASK_NAME = "RustPilot MCP"
_SHORTCUT_NAME = "RustPilot MCP.lnk"
_AGGREGATOR_MCP_URL = "http://127.0.0.1:23848/mcp"
_PRINCIPAL = "interactive-owner"
_LOGON_TYPE = "InteractiveToken"
_RUN_LEVEL = "HighestAvailable"


@dataclass(frozen=True, slots=True)
class TaskManifest:
    name: str = field(init=False, default=_TASK_NAME)
    principal: str = field(init=False, default=_PRINCIPAL)
    logon_type: str = field(init=False, default=_LOGON_TYPE)
    run_level: str = field(init=False, default=_RUN_LEVEL)
    action: Literal["start-authenticated-aggregator"] = field(
        init=False, default="start-authenticated-aggregator",
    )


@dataclass(frozen=True, slots=True)
class ShortcutManifest:
    name: str = field(init=False, default=_SHORTCUT_NAME)
    location: Literal["owner-desktop"] = field(init=False, default="owner-desktop")
    target_task: str = field(init=False, default=_TASK_NAME)


@dataclass(frozen=True, slots=True)
class IngressManifest:
    target: str = field(init=False, default=_AGGREGATOR_MCP_URL)
    authentication_required: Literal[True] = field(init=False, default=True)
    runtime_id_source: Literal[".env.local"] = field(init=False, default=".env.local")


def build_task_manifest() -> TaskManifest:
    """Describe one owner-interactive action, not a command or registration request."""
    return TaskManifest()


def build_shortcut_manifest() -> ShortcutManifest:
    """Describe a shortcut to the fixed task, with no filesystem path input."""
    return ShortcutManifest()


def build_ingress_manifest() -> IngressManifest:
    """Describe the only permitted ingress; never resolve or serialize the ID."""
    return IngressManifest()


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
    """Legacy inert plan; the caller path is not an input to the fixed manifests."""
    if not isinstance(ingress_config_path, str) or not ingress_config_path.strip():
        raise ValueError("Launch requires a runtime ingress configuration path.")
    return LaunchPlan(
        task_name=_TASK_NAME, desktop_shortcut=_SHORTCUT_NAME, shortcut_task=_TASK_NAME,
        principal=_PRINCIPAL, logon_type=_LOGON_TYPE, run_level=_RUN_LEVEL,
        module="rustpilot_mcp.server", module_args=("--http",),
        aggregator_mcp_url=_AGGREGATOR_MCP_URL, ingress_config_path=ingress_config_path,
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


def build_rollback_manifest(*, owned_shortcut_created: bool = False,
                            owned_task_created: bool = False,
                            option_b_approved: bool = False,
                            applied_option_b: SecureDesktopChange | None = None) -> RollbackPlan:
    """Describe rollback from records; do not verify host ownership or applied state."""
    if type(option_b_approved) is not bool or (applied_option_b is not None and not option_b_approved):
        raise ValueError("Option B rollback requires explicit approval and a recorded change.")
    return plan_rollback(owned_shortcut_created=owned_shortcut_created,
                         owned_task_created=owned_task_created, applied_option_b=applied_option_b)
