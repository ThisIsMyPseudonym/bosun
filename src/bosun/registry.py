"""Everything Bosun can do, declared once.

Each action has a name, a typed input, a risk tier and (once bound) a handler. The HTTP API is generated from
these specs, and the MCP server and the assistant will be too, so the UI, Claude Code and the assistant can
never drift apart in what they may do or how inputs are checked.

    actions = Actions()

    @actions.bind("upgrade")
    def upgrade(ctx: ActionContext, body: UpgradeIn) -> dict: ...

    actions.call("upgrade", {"keys": [...]}, ActionContext(actor="user"))

Handlers raise ActionError subclasses rather than HTTP exceptions, so every surface can report them its own way.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import IntEnum
from typing import TYPE_CHECKING, Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import trace

if TYPE_CHECKING:
    from .store import Store

log = logging.getLogger(__name__)


class Risk(IntEnum):
    """Ordered: a surface allowed a tier is allowed everything below it."""
    READ = 0  # looks, changes nothing
    LOCAL = 1  # Bosun's own state: prefs, settings, its queue; or spends tokens (explain)
    INSTALL = 2  # changes software on this machine or a project's files (upgrade, pin, fix branch)
    SYSTEM = 3  # quits/opens apps or the OS updater
    EXTERNAL = 4  # leaves the machine: pushes a branch, opens a PR


# --- errors ------------------------------------------------------------------------------------------------
class ActionError(Exception):
    status = 400

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class Invalid(ActionError):
    status = 400


class NotFound(ActionError):
    status = 404


class Conflict(ActionError):
    status = 409


class Failed(ActionError):
    """Something outside Bosun failed (an external command, Claude, GitHub)."""
    status = 502


class Forbidden(ActionError):
    """Not for this actor: an agent asking for a tier the user hasn't opened, or for a user-only action."""
    status = 403


class NotBound(Exception):
    pass


# --- inputs --------------------------------------------------------------------------------------------------
class _In(BaseModel):
    model_config = ConfigDict(extra="ignore")  # what the browser always sent: unknown fields were never an error


class Empty(_In):
    pass


class KeysIn(_In):
    keys: list[str] = Field(min_length=1, max_length=500, description="Item keys, as listed in the snapshot")


class FixIn(_In):
    keys: list[str] = Field(min_length=1, max_length=100, description="Item keys from one project")


class PinIn(_In):
    keys: list[str] = Field(min_length=1, max_length=200, description="Keys of MCP findings Bosun can pin")


class BundleIn(_In):
    bundle_id: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$",
                           description="The bundle id of a Mac app Bosun kept an earlier copy of")


class KeyIn(_In):
    key: str = Field(min_length=1, max_length=1000, description="One item key")


class ProjectIn(_In):
    project: str = Field(min_length=1, max_length=1000, description="A project key")


class RelaunchIn(_In):
    app: str = Field(max_length=32, description="An app with a staged update, e.g. chrome")


class OnIn(_In):
    on: bool


class ViewIn(_In):
    mode: Literal["simple", "developer", "auto"]


class ListPrefsIn(_In):
    page: Literal["pc"] = "pc"
    group: Literal["route", "kind", "publisher", "none"] | None = None
    sort: Literal["risk", "name", "newest", "jump"] | None = None
    folds: dict[str, bool] | None = Field(default=None, max_length=50, description="Section key -> open?")


class PrefIn(_In):
    key: str = Field(description="An item key, or project:<key> for a whole project")
    auto_upgrade: bool | None = None
    ignored: bool | None = None
    # Putting an item away without updating it (items only, not projects). It comes back by itself when it gets
    # riskier: exploited, reported as malware, or its risk reaches the high band. A newer version alone does not
    # bring an acknowledged item back. Ignored comes back only when exploited or reported as malware.
    state: Literal["open", "ack", "snoozed", "skip", "ignored"] | None = Field(
        default=None, description="open = bring it back; ack = seen, not acting now (Autopilot still installs it); "
        "snoozed = ask again after `days` (Autopilot waits too); skip = until a version other than today's is offered; "
        "ignored = never show it, unless it is exploited or reported as malware")
    days: int | None = Field(default=None, ge=1, le=365, description="With state=snoozed: for how many days")


class JobIn(_In):
    job_id: int


class FixIdIn(_In):
    fix_id: int


class RunsIn(_In):
    kind: str | None = Field(None, max_length=40, description="refresh, recheck, upgrade, fix, pin, relaunch, action...")
    status: str | None = Field(None, max_length=20,
                               description="running, ok, partial, failed, interrupted, or problems (the last three)")
    subject: str | None = Field(None, max_length=1000, description="An item key, project, or action name")
    before: float | None = Field(None, description="Unix time: only runs that started earlier (paging)")
    limit: int = Field(100, ge=1, le=500)


class TraceIn(_In):
    trace_id: str = Field(min_length=6, max_length=64, pattern=r"^[0-9a-f]+$",
                          description="A trace id, or a unique prefix of one (the log shows the first 8 characters)")


class TriageIn(TraceIn):
    deep: bool = Field(default=False, description="Look deeper: skip rules and cache and ask an AI model directly")


class TriageFeedbackIn(TraceIn):
    feedback: Literal["helpful", "wrong"] = Field(description="Whether Bosun's triage verdict was helpful or wrong")


class TriageSettingsIn(_In):
    auto: bool | None = Field(
        default=None,
        description="Run automatic background model triage on unplaced failures (rules and cache always run)",
    )
    daily_limit: int | None = Field(
        default=None, ge=0, le=100,
        description="Maximum automatic background model triages per 24 hours (0-100)",
    )


class RunbookIn(_In):
    topic: str = Field(pattern=r"^[a-z0-9-]{1,60}$", description="A runbook topic name under docs/runbooks/")


class UsageIn(_In):
    days: float = Field(30, gt=0, le=366, description="How far back to look")


class QueryIn(_In):
    sql: str = Field(min_length=1, max_length=4000,
                     description="One SELECT over the views and tables in docs/data-model.md (start with v_current_items, "
                                 "v_item_history, v_open_vulns, v_failures, v_triage, v_llm_spend, v_ai_spend, v_actions, "
                                 "v_automations, v_automation_firings)")
    limit: int = Field(500, ge=1, le=5000, description="Most rows to return")


class AgentPolicyIn(_In):
    install: bool | None = Field(None, description="Let agents install updates, pin MCP servers, and start or discard fixes")
    system: bool | None = Field(None, description="Let agents quit and reopen apps and open system updaters")
    external: bool | None = Field(None, description="Let agents push branches and open pull requests")


# AI logins: which folder each CLI is pointed at. Ids are slugs (they become part of a quota bucket name).
_AI_PROVIDER = r"^[a-z]{2,20}$"


class AiLoginIn(_In):
    provider: str = Field(pattern=_AI_PROVIDER, description="A CLI that can hold more than one login: claude, codex, "
                          "gemini or grok")
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,19}$", description="A short name, unique for its CLI (e.g. work)")
    label: str = Field(min_length=1, max_length=30, description="What you call it, shown beside its windows")
    home: str = Field(min_length=1, max_length=500, description="The login's config folder, an absolute path the CLI "
                      "was signed in with (CLAUDE_CONFIG_DIR, CODEX_HOME, GEMINI_CLI_HOME or GROK_HOME)")


class AiLoginSetIn(_In):
    provider: str = Field(pattern=_AI_PROVIDER)
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,19}$", description="The login's id; default for the CLI's own")
    excluded: bool = Field(description="True: Bosun never routes a job to this login")


_AI_BUCKET = r"^[a-z]{2,20}(?:@[a-z][a-z0-9-]{1,19})?$"


class AiRoutingIn(_In):
    mode: Literal["default", "balance"] | None = Field(
        None, description="How Bosun picks a login: default (your order) or balance (furthest behind pace)")
    order: list[str] | None = Field(
        None, max_length=64, description="Preference order of login buckets (e.g. ['codex', 'claude'])")
    pins: dict[str, str | None] | None = Field(
        None, description="Job -> login bucket to pin it to, or null to unpin")
    job_modes: dict[str, str | None] | None = Field(
        None, description="Per-job mode override: default, balance, pinned:<bucket>, or null to clear")


class AiOverrideIn(_In):
    bucket: str = Field(pattern=_AI_BUCKET, description="Login bucket (e.g. claude or claude@work)")
    on: bool = Field(description="True: let background work past 75% until the window resets; False: clear")


class ScannerPolicyIn(_In):
    shell_history: bool | None = Field(None, description="Opt in to scanning ~/.zsh_history and ~/.bash_history for leaked credentials")
    browser_extensions: bool | None = Field(None, description="Opt in to auditing Chromium and Firefox browser extensions (skips Safari)")


class DiagnoseIn(TraceIn):
    facts: bool = Field(True, description="Include machine facts and tool versions (runs a few --version commands)")


# The Ask Bosun panel. Ids are what Bosun made up (hex); nothing here is free text except the question itself.
_HEX_ID = r"^[0-9a-f]{8,64}$"


class PageIn(_In):
    """What the user is looking at when they ask: identifiers only, never text from the page."""
    page: str | None = Field(None, max_length=40, pattern=r"^[a-z-]+$")
    item: str | None = Field(None, max_length=1000, description="An item key")
    run: str | None = Field(None, max_length=64, pattern=_HEX_ID, description="A run's trace id")
    project: str | None = Field(None, max_length=1000, description="A project key")


class AskIn(_In):
    # exclude: the question is stored once, in messages. It stays out of the audit trail and the run's attributes,
    # which `query` can read.
    text: str = Field(min_length=1, max_length=8000, exclude=True, description="The question")
    conversation_id: str | None = Field(None, pattern=_HEX_ID, description="Continue this conversation; none starts one")
    context: PageIn | None = None
    view: Literal["simple", "developer"] = "developer"


class DecideIn(_In):
    approval_id: str = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    approve: bool
    # exclude, like the question: your words are kept in messages, not in the audit trail
    reason: str = Field("", max_length=500, exclude=True, description="Why not, in the user's words (the assistant is told)")


class ConversationIn(_In):
    conversation_id: str = Field(pattern=_HEX_ID)


class ConversationsIn(_In):
    limit: int = Field(50, ge=1, le=200)


# Bosun's terminal (terminal.py). A run is named by an item and a recipe, never by a command.
class RecipesIn(_In):
    key: str | None = Field(None, min_length=1, max_length=1000, description="An item key")
    trace_id: str | None = Field(None, min_length=6, max_length=64, pattern=r"^[0-9a-f]+$",
                                 description="A run that failed: what Bosun can run to fix it")


class RunIn(_In):
    key: str = Field(min_length=1, max_length=1000, description="One item key")
    recipe: str = Field(pattern=r"^[a-z][a-z0-9-]{1,39}$", description="A recipe name list_recipes gave for this item")


class RunManyIn(_In):
    keys: list[str] = Field(min_length=1, max_length=20, description="Item keys of one suite")
    recipe: str = Field(pattern=r"^[a-z][a-z0-9-]{1,39}$", description="A recipe every one of them offers")


class CommandIn(_In):
    command: str = Field(min_length=1, max_length=500, description="One validated maintenance command to run in Bosun's terminal")


class TypeIn(_In):
    job_id: int
    # exclude: what you type goes to the command's terminal and nowhere else. Not the audit trail, not the run's
    # attributes, not the log line every action writes.
    data: str = Field(min_length=1, max_length=4096, exclude=True, description="What was typed")
    secret: bool = Field(False, description="True when the page sent password input while echo was hidden")


class RefreshIn(_In):
    only: list[str] | None = Field(
        default=None, max_length=30,
        description="Re-collect only these collectors (omit to re-scan everything)",
    )
    auto_upgrade: bool = Field(
        default=True,
        description="Run opted-in and Autopilot upgrades after the scan (false skips auto-upgrades)",
    )


class AutomationFiringsIn(_In):
    automation_id: int | None = Field(default=None, ge=1, description="Filter firings to one automation id")
    status: str | None = Field(default=None, max_length=32, description="Filter by firing status")
    limit: int = Field(100, ge=1, le=500, description="Most firing rows to return")


class SaveAutomationIn(_In):
    id: int | None = Field(default=None, ge=1, description="Existing automation id when editing; omit to create")
    name: str = Field(min_length=1, max_length=120, description="Short plain name for this automation")
    trigger: dict[str, Any] = Field(description="Trigger object (refresh, schedule, verdict, or in_app_update)")
    conditions: dict[str, Any] = Field(default_factory=dict, description="Conditions for the chosen trigger")
    action: str = Field(min_length=1, max_length=40, description="Allow-listed Bosun action name")
    scope: dict[str, Any] = Field(default_factory=dict, description="Fixed scope for the chosen action")
    mode: Literal["run", "ask"] = Field(default="run", description="run = runs on its own; ask = asks first")
    enabled: bool | None = Field(default=None, description="Whether this automation is turned on (omit to keep current state)")
    wait_s: int = Field(default=0, ge=0, le=86400, description="Seconds to wait before running after trigger fires")
    max_per_day: int = Field(default=6, ge=1, le=48, description="Maximum firings per 24 hours (1-48)")
    cooldown_s: int = Field(default=900, ge=0, le=86400, description="Minimum seconds between firings")
    model_jobs_per_day: int = Field(default=3, ge=0, le=48, description="Maximum AI model jobs per 24 hours (0-48)")
    confirm_grant: bool = Field(default=False, description="Owner checked the scope grant confirmation box")


class AutomationIdIn(_In):
    automation_id: int = Field(ge=1, description="Automation id")


class AutomationToggleIn(AutomationIdIn):
    enabled: bool = Field(description="True to enable, False to disable")
    confirm_grant: bool = Field(default=False, description="Owner confirmed the scope grant when enabling")


class OfferDecideIn(_In):
    firing_id: int = Field(ge=1, description="Offer firing id")
    approve: bool = Field(description="True to approve and run once; False to decline")
    reason: str = Field("", max_length=500, exclude=True, description="Optional note when declining")


# --- specs ---------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class ActionSpec:
    name: str
    summary: str
    risk: Risk
    input: type[BaseModel]
    method: Literal["GET", "POST"]
    path: str
    status_code: int = 200
    user_only: bool = False  # only a person at the dashboard: it sets a limit placed on agents and automation
    # the plumbing of a panel that is the user's own (Ask Bosun, the terminal): for the signed-in browser, never a
    # tool for any model
    panel: bool = False


def _specs(*specs: ActionSpec) -> dict[str, ActionSpec]:
    out: dict[str, ActionSpec] = {}
    for sp in specs:
        assert sp.name not in out, f"duplicate action {sp.name}"
        out[sp.name] = sp
    return out


SPECS: dict[str, ActionSpec] = _specs(
    # reading
    ActionSpec("status", "What needs attention today: counts by lane, anything exploited, runs that failed in the "
               "last 24 hours, whether a refresh is running, what agents may do", Risk.READ, Empty, "GET",
               "/api/status"),
    ActionSpec("get_item", "One item in full: versions, vulnerabilities, exposure, any cached assessment",
               Risk.READ, KeyIn, "GET", "/api/item"),
    ActionSpec("list_jobs", "Upgrade, pin and relaunch jobs, newest first, with a hint for failures",
               Risk.READ, Empty, "GET", "/api/jobs"),
    ActionSpec("list_fixes", "Branch + test fixes Claude Code made, newest first",
               Risk.READ, Empty, "GET", "/api/fixes"),
    ActionSpec("list_runs", "Recent runs (refreshes, upgrades, fixes, actions), newest first, with status and error",
               Risk.READ, RunsIn, "GET", "/api/runs"),
    ActionSpec("get_trace", "One run in full: its steps, commands, HTTP calls, warnings, jobs and linked runs",
               Risk.READ, TraceIn, "GET", "/api/runs/{trace_id}"),
    ActionSpec("diagnose", "A redacted troubleshooting bundle for one run: failed steps first, timeline, log "
               "lines, related failures, machine and tool versions", Risk.READ, DiagnoseIn, "GET",
               "/api/runs/{trace_id}/diagnose"),
    ActionSpec("get_triage", "Error triage verdict for one run, if one has been recorded",
               Risk.READ, TraceIn, "GET", "/api/runs/{trace_id}/triage"),
    ActionSpec("triage", "Ask an AI model to diagnose a failed run (skips rules and cache when deep=true)",
               Risk.LOCAL, TriageIn, "POST", "/api/runs/{trace_id}/triage", user_only=True),
    ActionSpec("triage_feedback", "Mark a triage verdict as helpful or wrong (removes wrong verdicts from the cache)",
               Risk.LOCAL, TriageFeedbackIn, "POST", "/api/runs/{trace_id}/triage/feedback", user_only=True),
    ActionSpec("triage_settings", "Automatic error triage settings: whether background model triage is on, daily limit, "
               "and today's count", Risk.READ, Empty, "GET", "/api/triage/settings"),
    ActionSpec("set_triage_settings", "Turn automatic background model triage on or off and set its daily limit "
               "(rules and cache always run)", Risk.LOCAL, TriageSettingsIn, "POST", "/api/triage/settings", user_only=True),
    ActionSpec("get_runbook", "Read one Bosun troubleshooting runbook by topic name",
               Risk.READ, RunbookIn, "GET", "/api/runbooks/{topic}"),
    ActionSpec("llm_usage", "AI plan usage windows, pace, Bosun's share, top jobs, notices, and token detail",
               Risk.READ, UsageIn, "GET", "/api/usage"),
    ActionSpec("query", "Ask the database a question: one read-only SELECT over the documented views and tables "
               "(row cap, 2-second limit)", Risk.READ, QueryIn, "GET", "/api/query"),
    ActionSpec("agent_prompt", "A ready-to-paste prompt for your own coding agent to fix these items",
               Risk.READ, FixIn, "POST", "/api/prompt"),
    ActionSpec("list_recipes", "What Bosun can run in its own terminal for an item, or to fix a run that failed: "
               "named recipes the user starts with a button", Risk.READ, RecipesIn, "GET", "/api/recipes"),
    ActionSpec("list_automations", "Owner-defined automations, presets, pause status, 90-day grant expiry and today's counts",
               Risk.READ, Empty, "GET", "/api/automations"),
    ActionSpec("list_automation_firings", "Recent automation firing history, newest first, with status, reason and trace id",
               Risk.READ, AutomationFiringsIn, "GET", "/api/automations/firings"),
    ActionSpec("save_automation", "Create or edit an automation and record its owner scope grant",
               Risk.LOCAL, SaveAutomationIn, "POST", "/api/automations", user_only=True),
    ActionSpec("set_automation_enabled", "Turn one automation on or off",
               Risk.LOCAL, AutomationToggleIn, "POST", "/api/automations/{automation_id}/enabled", user_only=True),
    ActionSpec("renew_automation", "Renew a 90-day INSTALL automation grant",
               Risk.LOCAL, AutomationIdIn, "POST", "/api/automations/{automation_id}/renew", user_only=True),
    ActionSpec("delete_automation", "Delete an automation while keeping its firing history",
               Risk.LOCAL, AutomationIdIn, "POST", "/api/automations/{automation_id}/delete", user_only=True),
    ActionSpec("pause_automations", "Pause or resume all automations at once (global kill switch)",
               Risk.LOCAL, OnIn, "POST", "/api/automations/pause", user_only=True),
    ActionSpec("decide_offer", "Approve or decline a waiting automation offer",
               Risk.LOCAL, OfferDecideIn, "POST", "/api/automations/firings/{firing_id}/decide", user_only=True),
    # Bosun's own state
    ActionSpec("set_pref", "Acknowledge, snooze or ignore an item (or ignore a project), bring it back, or opt it "
               "into automatic upgrades", Risk.LOCAL, PrefIn, "POST", "/api/prefs",
               user_only=True),  # putting an item away hides a finding; auto-upgrade loosens a limit
    ActionSpec("set_autopilot", "Turn Autopilot (unattended drop-in machine upgrades) on or off",
               Risk.LOCAL, OnIn, "POST", "/api/autopilot", user_only=True),
    ActionSpec("set_view", "Simple view, developer view, or auto", Risk.LOCAL, ViewIn, "POST", "/api/view"),
    # how the page's lists are laid out: the browser's own plumbing, not something to hand a model
    ActionSpec("set_list_prefs", "Remember how the machine page is grouped and sorted, and which sections are folded",
               Risk.LOCAL, ListPrefsIn, "POST", "/api/list-prefs", user_only=True, panel=True),
    ActionSpec("set_notify", "Turn desktop notifications on or off", Risk.LOCAL, OnIn, "POST", "/api/notify",
               user_only=True),  # off would silence "actively exploited" for you
    ActionSpec("ai_logins", "Each installed AI CLI's logins (its own folder plus added ones), with its version, "
               "whether it passed its lockdown check, and whether you excluded it", Risk.READ, Empty, "GET",
               "/api/ai/logins"),
    # which company's CLI sees this machine's data, and whose plan pays: the owner's call alone
    ActionSpec("add_ai_login", "Add another login of an AI CLI: a config folder it was signed in with",
               Risk.LOCAL, AiLoginIn, "POST", "/api/ai/logins", user_only=True),
    ActionSpec("set_ai_login", "Exclude an AI login from Bosun's jobs, or bring it back",
               Risk.LOCAL, AiLoginSetIn, "POST", "/api/ai/logins/{provider}/{id}", user_only=True),
    ActionSpec("ai_routing", "How Bosun picks an AI login: default order or balance by pace, per-job pins, and "
               "active 75% line overrides", Risk.READ, Empty, "GET", "/api/ai/routing"),
    ActionSpec("set_ai_routing", "Set AI routing mode (default or balance), login preference order, and per-job pins",
               Risk.LOCAL, AiRoutingIn, "POST", "/api/ai/routing", user_only=True),
    ActionSpec("set_quota_override", "Let background AI work go past the 75% line on one login until its window "
               "resets, or clear that override", Risk.LOCAL, AiOverrideIn, "POST", "/api/ai/override", user_only=True),
    ActionSpec("dismiss_ai_notice", "Dismiss the one-time retired-budget notice on the AI usage page",
               Risk.LOCAL, Empty, "POST", "/api/ai/notice/dismiss", user_only=True),
    ActionSpec("set_agent_policy", "Choose whether agents (Claude Code over MCP) may quit and reopen apps and open "
               "system updaters, and whether they may push branches and open pull requests",
               Risk.LOCAL, AgentPolicyIn, "POST", "/api/agents/policy", user_only=True),
    ActionSpec("set_scanner_policy", "Turn opt-in local workstation scanners on or off (shell history credentials and "
               "Chromium/Firefox browser extensions)",
               Risk.LOCAL, ScannerPolicyIn, "POST", "/api/scanners/policy", user_only=True),
    ActionSpec("refresh", "Re-scan everything (2-4 minutes)", Risk.LOCAL, RefreshIn, "POST", "/api/refresh", 202),
    ActionSpec("recheck_project", "Re-scan one project now (seconds)",
               Risk.LOCAL, ProjectIn, "POST", "/api/projects/recheck"),
    ActionSpec("cancel_job", "Cancel an upgrade that is still waiting for an app to close",
               Risk.LOCAL, JobIn, "POST", "/api/jobs/{job_id}/cancel"),
    ActionSpec("explain_item", "Ask Claude whether upgrading would break anything (spends tokens)",
               Risk.LOCAL, FixIn, "POST", "/api/explain"),
    ActionSpec("discard_fix", "Throw away a fix's branch and worktree",
               Risk.LOCAL, FixIdIn, "POST", "/api/fixes/{fix_id}/discard"),
    # changing software
    ActionSpec("upgrade", "Upgrade items, one at a time (may ask for your password)",
               Risk.INSTALL, KeysIn, "POST", "/api/upgrade", 202),
    ActionSpec("pin_mcp", "Pin unpinned MCP servers to the newest version that has been published for three days",
               Risk.INSTALL, PinIn, "POST", "/api/mcp/pin", 202),
    ActionSpec("start_fix", "Let Claude Code fix vulnerable dependencies on a new branch, then test",
               Risk.INSTALL, FixIn, "POST", "/api/fix", 202),
    # apps and the OS
    ActionSpec("relaunch_app", "Quit and reopen an app so its staged update applies",
               Risk.SYSTEM, RelaunchIn, "POST", "/api/relaunch", 202),
    ActionSpec("open_app", "Open a Mac app that updates itself, so its updater runs",
               Risk.SYSTEM, KeyIn, "POST", "/api/open-app"),
    ActionSpec("watch_app", "Watch a Mac app you are updating by hand, so Bosun notices when the new version is there",
               Risk.LOCAL, KeyIn, "POST", "/api/watch-app"),
    ActionSpec("check_app", "Look now at the Mac apps being watched for a manual update",
               Risk.LOCAL, Empty, "POST", "/api/check-app"),
    ActionSpec("restore_app", "Go back: put the copy Bosun kept of a Mac app in place of the version that replaced it",
               Risk.INSTALL, BundleIn, "POST", "/api/restore-app", user_only=True),  # it replaces an app: a person's call
    ActionSpec("open_os_updates", "Open the OS's own updater (Windows Update, Software Update)",
               Risk.SYSTEM, Empty, "POST", "/api/open-updates"),
    # leaving the machine
    ActionSpec("open_pr", "Push a fix's branch and open a pull request",
               Risk.EXTERNAL, FixIdIn, "POST", "/api/fixes/{fix_id}/pr"),
    # Bosun's terminal: yours alone. A manual update can ask for your password, so only the person at the dashboard
    # starts one, types into it or ends it: not an agent, and not the assistant even with an approval.
    ActionSpec("run_recipe", "Run a manual update in Bosun's terminal (it may ask for your password)",
               Risk.INSTALL, RunIn, "POST", "/api/terminal/run", 202, user_only=True, panel=True),
    ActionSpec("run_recipes", "Run one manual update for several items of a suite, as one command in Bosun's terminal",
               Risk.INSTALL, RunManyIn, "POST", "/api/terminal/run-all", 202, user_only=True, panel=True),
    ActionSpec("run_command", "Run a validated maintenance command in Bosun's terminal (it may ask for your password)",
               Risk.INSTALL, CommandIn, "POST", "/api/terminal/run-command", 202, user_only=True, panel=True),
    ActionSpec("terminal_input", "Type into the command running in Bosun's terminal",
               Risk.LOCAL, TypeIn, "POST", "/api/terminal/{job_id}/input", user_only=True, panel=True),
    ActionSpec("terminal_stop", "End the command running in Bosun's terminal",
               Risk.LOCAL, JobIn, "POST", "/api/terminal/{job_id}/stop", user_only=True, panel=True),
    # the Ask Bosun panel: yours alone. An agent can't ask, approve, stop, read or delete, and neither can the assistant
    ActionSpec("assistant_ask", "Ask Bosun: send the assistant a message (spends Claude tokens)",
               Risk.LOCAL, AskIn, "POST", "/api/assistant/ask", 202, user_only=True, panel=True),
    ActionSpec("assistant_decide", "Approve or decline one action the assistant proposed",
               Risk.LOCAL, DecideIn, "POST", "/api/assistant/approvals/{approval_id}", user_only=True, panel=True),
    ActionSpec("assistant_stop", "Stop the assistant's answer in one conversation",
               Risk.LOCAL, ConversationIn, "POST", "/api/assistant/conversations/{conversation_id}/stop",
               user_only=True, panel=True),
    ActionSpec("assistant_conversations", "Your conversations with the assistant, newest first",
               Risk.READ, ConversationsIn, "GET", "/api/assistant/conversations", user_only=True, panel=True),
    ActionSpec("assistant_conversation", "One conversation: its messages, tool calls and approvals",
               Risk.READ, ConversationIn, "GET", "/api/assistant/conversations/{conversation_id}",
               user_only=True, panel=True),
    ActionSpec("assistant_delete", "Delete a conversation and its messages",
               Risk.LOCAL, ConversationIn, "POST", "/api/assistant/conversations/{conversation_id}/delete",
               user_only=True, panel=True),
)

# Routes that are deliberately not actions: page plumbing, not a capability.
EXEMPT_ROUTES = {
    ("GET", "/"), ("GET", "/favicon.ico"),
    ("GET", "/health"),  # "is Bosun on this port": the one route that answers without a session
    ("GET", "/api/state"),  # the dashboard's whole-page poll (it also marks the page as seen for notifications)
    # one assistant turn as Server-Sent Events: a stream, not a call with an answer. The guard gives it the same
    # session cookie as everything else and refuses agents; it carries nothing an action didn't put there.
    ("GET", "/api/assistant/conversations/{conversation_id}/events"),
    # the output of the command in Bosun's terminal, as Server-Sent Events: also a stream, under the same guard
    # (session cookie, agents refused). It carries the command's output and how it ended; nothing goes in this way.
    ("GET", "/api/terminal/{job_id}/events"),
    # an app's own icon as a PNG, for the page's rows: bytes, not an answer. Same guard (session cookie, agents
    # refused). It takes an item key and serves only the cached icon of that item in the current snapshot.
    ("GET", "/api/icon"),
}


# --- runtime -------------------------------------------------------------------------------------------------
Actor = str  # "user" | "autopilot" | "schedule" | "assistant" | "agent:<name>"

# What an agent may do without being asked twice: read and non-destructive local queries/refreshes only.
# Installing/modifying software (including discarding fixes), system actions, and external actions are each
# behind an off-by-default setting only the user can change (set_agent_policy).
AGENT_TIER_SETTINGS = {
    Risk.INSTALL: "agents_allow_install",
    Risk.SYSTEM: "agents_allow_system",
    Risk.EXTERNAL: "agents_allow_external",
}
AGENT_TIER_WORDS = {
    Risk.INSTALL: "install updates, pin MCP servers, or start and discard fixes",
    Risk.SYSTEM: "quit and reopen apps and open system updaters",
    Risk.EXTERNAL: "push branches and open pull requests",
}
# Actions beyond Risk.INSTALL that mutate or destroy workspace/queue state and require the `install` switch too
AGENT_INSTALL_ACTIONS = frozenset({"upgrade", "pin_mcp", "start_fix", "discard_fix", "cancel_job"})
# Explicit server-side allowlist of non-destructive LOCAL actions a read-only agent may invoke by default
AGENT_SAFE_LOCAL_ACTIONS = frozenset({
    "refresh", "recheck_project", "explain_item", "set_view", "watch_app", "check_app",
})


ASSISTANT = "assistant"  # the built-in Ask Bosun assistant (assistant.py)
TRIAGE = "triage"  # read-only error triage worker (triage/model.py)
TRIAGE_ALLOWED_ACTIONS = frozenset({"diagnose", "get_trace", "get_triage", "get_runbook"})
AUTOMATION_PREFIX = "automation:"

# What `bosun demo` refuses, besides everything that installs, upgrades, pins, fixes, quits, opens or restores
# (Risk.INSTALL and above): the small actions that would look at, or run something on, the real computer.
DEMO_REFUSED = frozenset({"refresh", "recheck_project", "explain_item", "triage", "set_triage_settings", "discard_fix",
                          "watch_app", "check_app", "assistant_ask", "terminal_input", "terminal_stop",
                          "ai_logins", "add_ai_login", "set_ai_login",
                          "ai_routing", "set_ai_routing", "set_quota_override",
                          "save_automation", "set_automation_enabled", "renew_automation",
                          "delete_automation", "pause_automations", "decide_offer"})


def is_agent(actor: Actor) -> bool:
    return actor.startswith("agent:")


def is_automation(actor: Actor) -> bool:
    return actor.startswith(AUTOMATION_PREFIX)


def automation_id(actor: Actor) -> int | None:
    if not is_automation(actor):
        return None
    raw = actor.removeprefix(AUTOMATION_PREFIX)
    return int(raw) if raw.isdigit() else None


class Granted(Protocol):
    """What a spent approval says about itself (approvals.Approval)."""
    id: str
    decided_by: str


class ApprovalBook(Protocol):
    """Where permit looks an approval up (approvals.Approvals). Spending one is final: it never answers yes twice."""
    def consume(self, approval_id: str | None, action: str, body: BaseModel) -> Granted | None: ...


def agent_policy(store: Store | None) -> dict[str, bool]:
    """Which of the gated tiers the user has opened to agents. With no store there is nothing to say yes."""
    return {risk.name.lower(): bool(store) and store.setting(key) == "1" for risk, key in AGENT_TIER_SETTINGS.items()}


def set_agent_policy(store: Store, *, install: bool | None = None, system: bool | None = None,
                     external: bool | None = None) -> dict[str, bool]:
    for risk, on in ((Risk.INSTALL, install), (Risk.SYSTEM, system), (Risk.EXTERNAL, external)):
        if on is not None:
            store.set_setting(AGENT_TIER_SETTINGS[risk], "1" if on else "0")
    return agent_policy(store)


SCANNER_SETTINGS = {
    "shell_history": "scan_shell_history",
    "browser_extensions": "scan_browser_extensions",
}


def scanner_policy(store: Store | None) -> dict[str, bool]:
    """Which opt-in local scanners the user has turned on (both off by default)."""
    return {name: bool(store) and store.setting(key) == "1" for name, key in SCANNER_SETTINGS.items()}


def set_scanner_policy(store: Store, *, shell_history: bool | None = None,
                       browser_extensions: bool | None = None) -> dict[str, bool]:
    for name, on in (("shell_history", shell_history), ("browser_extensions", browser_extensions)):
        if on is not None:
            store.set_setting(SCANNER_SETTINGS[name], "1" if on else "0")
    return scanner_policy(store)


@dataclass
class ActionContext:
    actor: Actor = "user"
    trace_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    surface: str = "http"  # http | cli | mcp | assistant
    # The id of a one-call approval the user gave in the Ask Bosun panel. Only permit reads it, and it checks it
    # against the approvals the server holds: naming an id that isn't there, or is for another call, gets nothing.
    approval: str | None = None
    # For actor == TRIAGE: the single failed run's trace_id bound to the per-job triage token.
    triage_trace_id: str | None = None
    # For actor == automation:<id>: the firing row id(s) (used to verify "failed item / failed project" & merged scopes).
    firing_id: int | None = None
    firing_ids: tuple[int, ...] = ()
    # Optional deterministic clock for in-process callers (e.g. Automator.tick(now=...)).
    now: float | None = None


Handler = Callable[[ActionContext, Any], Any]


class Actions:
    """The handlers one running Bosun has bound to SPECS."""

    def __init__(self, specs: dict[str, ActionSpec] = SPECS, store: Store | None = None,
                 approvals: ApprovalBook | None = None, demo: bool = False):
        self.demo = demo  # `bosun demo`: made-up data, so nothing that touches the real machine may run
        self.specs = specs
        self.store = store  # where the audit trail goes; without one (some tests) actions still run
        self.approvals = approvals  # the user's one-call approvals; without one the assistant can only read
        self._handlers: dict[str, Handler] = {}

    def bind(self, name: str) -> Callable[[Handler], Handler]:
        if name not in self.specs:
            raise KeyError(f"no action spec named {name!r}")

        def deco(fn: Handler) -> Handler:
            self._handlers[name] = fn
            return fn
        return deco

    def unbound(self) -> list[str]:
        return [n for n in self.specs if n not in self._handlers]

    def validate(self, name: str, payload: dict[str, Any] | None) -> BaseModel:
        """Raises pydantic.ValidationError; callers report it in their own format."""
        return self.specs[name].input.model_validate(payload or {})

    def permit(self, spec: ActionSpec, ctx: ActionContext, body: BaseModel | None = None) -> Granted | None:
        """The one place that decides who may run what. Raises Forbidden; returns the approval it spent, if any.

        A person at the dashboard may do anything. Nobody else may change a limit placed on them (user_only).
        An agent may read, change Bosun's own state and install; the system and external tiers each need the
        user's switch. The assistant may read; anything else needs an approval the user gave in the panel for
        exactly this action and this input, and each approval is spent by one call. The rule lives here, in the
        dashboard, not in the MCP process or the assistant module: neither is more trustworthy than whatever is
        driving it.

        In demo mode nobody may do anything that installs, opens, fixes, restores or looks at the real computer,
        the person at the dashboard included: what is on the page is not real, so acting on it would be a mistake."""
        if self.demo and (spec.risk >= Risk.INSTALL or spec.name in DEMO_REFUSED):
            raise Forbidden("This is demo data: nothing here is installed on your computer, so there is nothing to "
                            f"{spec.name.replace('_', ' ')}. Run `bosun serve` to see your own machine")
        if ctx.actor == "user":
            return None
        if spec.user_only:
            why = ("it belongs to your own panels in the dashboard (Ask Bosun, the terminal)" if spec.panel else
                   "it sets a limit on what agents and automation may do")
            raise Forbidden(f"{spec.name} can only be done by you, in the Bosun dashboard: {why}")
        if is_agent(ctx.actor):
            policy = agent_policy(self.store)
            required: Risk | None = (
                Risk.INSTALL if spec.name in AGENT_INSTALL_ACTIONS
                else spec.risk if spec.risk in AGENT_TIER_SETTINGS
                else None
            )
            if required is not None:
                if not policy[required.name.lower()]:
                    raise Forbidden(f"{spec.name} is refused for agents: Bosun doesn't let agents {AGENT_TIER_WORDS[required]} "
                                    "until the user turns that on in the dashboard (AI usage, Agents). Ask the user to do "
                                    "this step themselves, or to turn the switch on")
                return None
            if spec.risk == Risk.READ or spec.name in AGENT_SAFE_LOCAL_ACTIONS:
                return None
            raise Forbidden(f"{spec.name} is refused for agents: only explicitly allowed read-only and non-destructive "
                            "actions are open to agents by default")
        if ctx.actor == TRIAGE:
            if spec.risk == Risk.READ and spec.name in TRIAGE_ALLOWED_ACTIONS:
                return None
            raise Forbidden(f"{spec.name} is refused for triage: triage may only read this run and Bosun runbooks")
        if ctx.actor == ASSISTANT:
            if spec.risk == Risk.READ:
                return None
            granted = (self.approvals.consume(ctx.approval, spec.name, body)
                       if self.approvals is not None and ctx.approval and body is not None else None)
            if granted is None:
                raise Forbidden(f"{spec.name} was not run: the assistant needs the user's approval in the Ask Bosun "
                                "panel for exactly this action and input, and each approval covers one call")
            return granted
        if is_automation(ctx.actor):
            return self._permit_automation(spec, ctx, body)
        if ctx.actor in ("autopilot", "schedule"):
            return None
        raise Forbidden(f"{spec.name} is refused for unknown actor {ctx.actor!r}")

    def _verify_automation_rule(self, action_name: str, ctx: ActionContext) -> tuple[int, Any]:
        from .automations import store as astore
        from .automations.schema import ALLOWLIST, grant_digest, grant_digest_matches, grant_expired, has_unset_project

        if self.store is None:
            raise Forbidden(f"{action_name} is refused for automation: no store")
        if astore.is_paused(self.store):
            raise Forbidden(f"{action_name} is refused: all automations are paused")
        aid = automation_id(ctx.actor)
        row = astore.get(self.store, aid) if aid is not None else None
        if aid is None or row is None:
            raise Forbidden(f"{action_name} is refused for unknown automation {ctx.actor!r}")
        if not row["enabled"] or row["paused_reason"]:
            raise Forbidden(f"{action_name} is refused: automation {aid} is disabled or paused")
        try:
            defn = astore.parse_def(row)
        except (ValueError, ValidationError):
            raise Forbidden(f"{action_name} is refused: automation {aid} has an invalid definition") from None
        if has_unset_project(defn):
            raise Forbidden(f"{action_name} is refused: automation {aid} has no project selected")
        if not grant_digest_matches(row["grant_digest"], grant_digest(defn)):
            raise Forbidden(f"{action_name} is refused: automation {aid} grant does not match its current definition")
        if grant_expired(defn.action, defn.mode, row["granted_at"], now=ctx.now):
            raise Forbidden(f"{action_name} is refused: automation {aid} grant has expired; renew it in the dashboard")
        if action_name not in ALLOWLIST or action_name != defn.action:
            raise Forbidden(f"{action_name} is not allowed for automation {aid}")
        return aid, defn

    def permit_automation_notify(self, ctx: ActionContext) -> None:
        """Enforce allow-list, grant digest, expiry, pause, and enabled checks for internal `notify` automations."""
        from .automations.schema import NotifyScope

        if self.demo:
            raise Forbidden("notify is refused in demo mode")
        aid, defn = self._verify_automation_rule("notify", ctx)
        if defn.mode != "run" or not isinstance(defn.scope, NotifyScope):
            raise Forbidden(f"notify is refused: invalid scope or mode for automation {aid}")

    def _permit_automation(self, spec: ActionSpec, ctx: ActionContext, body: BaseModel | None) -> Granted | None:
        from .automations import match as amatch

        aid, defn = self._verify_automation_rule(spec.name, ctx)
        assert self.store is not None
        if spec.user_only or spec.risk >= Risk.EXTERNAL:
            raise Forbidden(f"{spec.name} is not allowed for automation {aid}")
        if body is None or not amatch.input_in_scope(
            self.store, defn, body, firing_id=ctx.firing_id, firing_ids=ctx.firing_ids, automation_id=aid,
        ):
            if self.approvals is not None and ctx.approval and body is not None:
                self.approvals.consume(ctx.approval, spec.name, body)
            raise Forbidden(f"{spec.name} is refused: input is outside automation {aid}'s granted scope")
        if spec.risk == Risk.SYSTEM or defn.mode == "ask":
            granted = (self.approvals.consume(ctx.approval, spec.name, body)
                       if self.approvals is not None and ctx.approval else None)
            if granted is None:
                raise Forbidden(f"{spec.name} was not run: automation {aid} requires your approval in the dashboard")
            return granted
        return None

    def run(self, name: str, body: BaseModel, ctx: ActionContext) -> Any:
        handler = self._handlers.get(name)
        if handler is None:
            raise NotBound(name)
        spec = self.specs[name]
        if spec.risk == Risk.READ:
            self.permit(spec, ctx, body)
            return handler(ctx, body)
        # anything that changes something is a run: what it queues (an upgrade, a refresh) links back to it
        args = body.model_dump(mode="json", exclude_defaults=True)
        started, outcome, error = time.time(), "error", "interrupted"
        granted: Granted | None = None
        try:
            with trace.run("action", subject=name, actor=ctx.actor, trace_id=ctx.trace_id, input=args,
                           risk=spec.risk.name.lower(), surface=ctx.surface) as run:
                log.info("action %s by %s via %s: %s", name, ctx.actor, ctx.surface, json.dumps(args)[:500])
                try:
                    granted = self.permit(spec, ctx, body)  # inside the run: a refused attempt is in the runs and the audit trail
                    if granted is not None:
                        run.root.set(approved_by=granted.decided_by, approval=granted.id)
                    result = handler(ctx, body)
                except ActionError as exc:
                    error = f"{exc.__class__.__name__}: {exc.message}"
                    run.fail(error)
                    raise
                except Exception as exc:
                    error = f"{exc.__class__.__name__}: {exc}"
                    raise
                run.note(_asked(args))
                run.root.set(result=result if len(json.dumps(result, default=str)) < 4000 else "(large)")
                outcome, error = "ok", ""
                return result
        finally:
            self._audit(spec, ctx, args, outcome, error, (time.time() - started) * 1000, granted)

    def _audit(self, spec: ActionSpec, ctx: ActionContext, args: dict[str, Any], outcome: str, error: str,
               duration_ms: float, granted: Granted | None = None) -> None:
        """The audit trail must never cost the action: if the row can't be written, say so and carry on."""
        if self.store is None:
            return
        try:
            self.store.record_action(actor=ctx.actor, action=spec.name, args=args, risk=spec.risk.name.lower(),
                                     surface=ctx.surface, trace_id=ctx.trace_id, outcome=outcome, error=error,
                                     duration_ms=round(duration_ms, 1),
                                     approved_by=granted.decided_by if granted else "",
                                     approval_id=granted.id if granted else "")
        except Exception:
            log.exception("audit row for %s by %s could not be written", spec.name, ctx.actor)

    def call(self, name: str, payload: dict[str, Any] | None, ctx: ActionContext) -> Any:
        return self.run(name, self.validate(name, payload), ctx)


def _asked(args: dict[str, Any]) -> str:
    """What was asked for, in a line: "brew:jq, brew:mise" or "mode: simple"."""
    if not args:
        return ""
    if set(args) == {"keys"}:
        keys = args["keys"]
        return ", ".join(keys[:5]) + (f" and {len(keys) - 5} more" if len(keys) > 5 else "")
    return ", ".join(f"{k}: {v}" for k, v in args.items())[:300]


def describe(specs: dict[str, ActionSpec] = SPECS) -> list[dict[str, Any]]:
    """The registry as data: for `bosun actions`, and later the MCP tool list."""
    return [{"name": sp.name, "summary": sp.summary, "risk": sp.risk.name.lower(), "http": f"{sp.method} {sp.path}",
             "user_only": sp.user_only, "panel": sp.panel, "input": sp.input.model_json_schema()}
            for sp in specs.values()]


__all__ = ["ActionContext", "ActionError", "ActionSpec", "Actions", "Conflict", "EXEMPT_ROUTES", "Failed",
           "Forbidden", "Invalid", "NotBound", "NotFound", "Risk", "SPECS", "ValidationError", "describe"]
