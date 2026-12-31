"""Tests for Actions.permit with automation:<id> actors."""

import time

import pytest

from bosun import approvals as approving
from bosun.automations import store as astore
from bosun.automations.schema import (
    ALLOWLIST,
    GRANT_TTL_S,
    AutomationDef,
    RefreshConditions,
    RefreshScope,
    RefreshTrigger,
    ScheduleConditions,
    ScheduleTrigger,
    StartFixScope,
    grant_digest,
)
from bosun.models import Item, Source
from bosun.registry import (
    SPECS,
    ActionContext,
    Actions,
    AgentPolicyIn,
    AiLoginIn,
    AiLoginSetIn,
    AiOverrideIn,
    AiRoutingIn,
    AskIn,
    AutomationIdIn,
    AutomationToggleIn,
    BundleIn,
    CommandIn,
    ConversationIn,
    ConversationsIn,
    DecideIn,
    Empty,
    FixIdIn,
    FixIn,
    Forbidden,
    JobIn,
    KeyIn,
    ListPrefsIn,
    OfferDecideIn,
    ScannerPolicyIn,
    OnIn,
    PrefIn,
    QueryIn,
    RefreshIn,
    RelaunchIn,
    Risk,
    RunIn,
    RunManyIn,
    SaveAutomationIn,
    TriageFeedbackIn,
    TriageIn,
    TriageSettingsIn,
    TypeIn,
    ViewIn,
)
from bosun.serialize import item_to_dict
from bosun.store import Store


def test_permit_enforces_grant_scope_expiry_pause_system_approval_and_blocks_user_only(tmp_path):
    st = Store(tmp_path / "bosun.db")
    now = time.time()
    it = Item(Source.REPO, "lodash", "lodash", "4.0", "4.17.21", ecosystem="npm", project="p1", lane="now")
    other = Item(Source.REPO, "axios", "axios", "1.0", "1.7", ecosystem="npm", project="p2", lane="now")
    st.save_snapshot([item_to_dict(it), item_to_dict(other)], [])
    book = approving.Approvals()
    actions = Actions(store=st, approvals=book)

    defn = AutomationDef(
        name="Nightly fix",
        trigger=ScheduleTrigger(kind="schedule", time="02:00", days=()),
        conditions=ScheduleConditions(project="p1", lane="now"),
        action="start_fix",
        scope=StartFixScope(project="p1", lane="now"),
        mode="run",
    )
    aid = astore.save(st, defn, enabled=True, grant_digest=grant_digest(defn), granted_by="user", now=now)
    ctx = ActionContext(actor=f"automation:{aid}", surface="automation")

    # Allowed within scope and grant window
    assert actions.permit(SPECS["start_fix"], ctx, FixIn(keys=[it.key])) is None
    # Out-of-scope key refused
    with pytest.raises(Forbidden):
        actions.permit(SPECS["start_fix"], ctx, FixIn(keys=[other.key]))
    # Action mismatch (even another allow-listed action) refused
    with pytest.raises(Forbidden):
        actions.permit(SPECS["refresh"], ctx, RefreshIn(only=None, auto_upgrade=False))

    # Kill switch refuses everything
    astore.set_paused(st, True)
    with pytest.raises(Forbidden):
        actions.permit(SPECS["start_fix"], ctx, FixIn(keys=[it.key]))
    astore.set_paused(st, False)

    # Disabled or circuit-breaker-paused automation refused
    astore.set_enabled(st, aid, False, now=now)
    with pytest.raises(Forbidden):
        actions.permit(SPECS["start_fix"], ctx, FixIn(keys=[it.key]))
    astore.set_enabled(st, aid, True, now=now)
    astore.set_paused_reason(st, aid, "paused after 3 failures", now=now)
    with pytest.raises(Forbidden):
        actions.permit(SPECS["start_fix"], ctx, FixIn(keys=[it.key]))
    astore.set_paused_reason(st, aid, "", now=now)

    # Tampered grant digest refused
    with st._tx(write=True) as db:
        db.execute("UPDATE automations SET grant_digest = 'stale' WHERE id = ?", (aid,))
    with pytest.raises(Forbidden):
        actions.permit(SPECS["start_fix"], ctx, FixIn(keys=[it.key]))

    # Expired 90-day INSTALL grant refused
    with st._tx(write=True) as db:
        db.execute(
            "UPDATE automations SET grant_digest = ?, granted_at = ? WHERE id = ?",
            (grant_digest(defn), now - GRANT_TTL_S - 10, aid),
        )
    with pytest.raises(Forbidden, match="expired"):
        actions.permit(SPECS["start_fix"], ctx, FixIn(keys=[it.key]))

    # LOCAL grant never expires even after > 90 days
    loc_def = AutomationDef(
        name="Scan brew",
        trigger=ScheduleTrigger(kind="schedule", time="02:00", days=()),
        conditions=ScheduleConditions(),
        action="refresh",
        scope=RefreshScope(only=("brew",)),
        mode="run",
    )
    lid = astore.save(
        st, loc_def, enabled=True, grant_digest=grant_digest(loc_def),
        granted_by="user", granted_at=1.0, now=1.0,
    )
    lctx = ActionContext(actor=f"automation:{lid}", surface="automation")
    assert actions.permit(SPECS["refresh"], lctx, RefreshIn(only=["brew"], auto_upgrade=False)) is None

    # SYSTEM action always requires a spent approval (even if DB mode were tampered to 'run')
    sys_defn = AutomationDef(
        name="Offer Chrome",
        trigger=RefreshTrigger(kind="refresh"),
        conditions=RefreshConditions(),
        action="relaunch_app",
        scope={"app": "chrome"},  # type: ignore[arg-type]
        mode="ask",
    )
    sid = astore.save(st, sys_defn, enabled=True, grant_digest=grant_digest(sys_defn), granted_by="user", now=now)
    sctx = ActionContext(actor=f"automation:{sid}", surface="automation")
    with pytest.raises(Forbidden):
        actions.permit(SPECS["relaunch_app"], sctx, RelaunchIn(app="chrome"))
    asked = book.request("relaunch_app", RelaunchIn(app="chrome"))
    book.decide(asked.id, True, by="user")
    spent = actions.permit(
        SPECS["relaunch_app"],
        ActionContext(actor=f"automation:{sid}", surface="automation", approval=asked.id),
        RelaunchIn(app="chrome"),
    )
    assert spent is not None and spent.decided_by == "user"
    # Second use of the same approval is refused (one-call)
    with pytest.raises(Forbidden):
        actions.permit(
            SPECS["relaunch_app"],
            ActionContext(actor=f"automation:{sid}", surface="automation", approval=asked.id),
            RelaunchIn(app="chrome"),
        )

    # Malformed or unknown automation actor refused
    with pytest.raises(Forbidden):
        actions.permit(SPECS["refresh"], ActionContext(actor="automation:abc", surface="automation"), RefreshIn(auto_upgrade=False))
    with pytest.raises(Forbidden):
        actions.permit(SPECS["refresh"], ActionContext(actor="automation:9999", surface="automation"), RefreshIn(auto_upgrade=False))


def test_non_ascii_grant_digest_is_refused_never_raises_type_error(tmp_path):
    from bosun.automations.engine import Automator
    from bosun.config import load_settings
    from bosun.server import create_app

    st = Store(tmp_path / "bosun.db")
    now = time.time()
    defn = AutomationDef(
        name="Scan brew",
        trigger=RefreshTrigger(kind="refresh"),
        conditions=RefreshConditions(),
        action="refresh",
        scope=RefreshScope(only=("brew",)),
        mode="run",
    )
    aid = astore.save(st, defn, enabled=True, grant_digest="café🔒", granted_by="user", now=now)
    actions = Actions(store=st)
    ctx = ActionContext(actor=f"automation:{aid}", surface="automation")
    with pytest.raises(Forbidden):
        actions.permit(SPECS["refresh"], ctx, RefreshIn(only=["brew"], auto_upgrade=False))

    app = create_app(load_settings(), st, "t" * 32)
    eng = Automator(st, load_settings(), app.state.actions)
    fid = astore.insert_firing(st, aid, defn.name, "refresh", "snap:1", "na:1", status="scheduled", due=now, now=now)
    assert fid is not None
    rep = eng.tick(now=now + 1)
    assert rep.failed == 0 and rep.errors == 0
    row = astore.get_firing(st, fid)
    assert row is not None and row["status"] == "refused"


FORBIDDEN_AUTOMATION_ACTIONS = [
    # Limit-loosening & user-only settings
    ("set_ai_routing", AiRoutingIn(mode="balance")),
    ("set_quota_override", AiOverrideIn(bucket="claude", on=True)),
    ("set_triage_settings", TriageSettingsIn(auto=False, daily_limit=5)),
    ("set_agent_policy", AgentPolicyIn(system=True, external=True)),
    ("set_notify", OnIn(on=False)),
    ("add_ai_login", AiLoginIn(provider="claude", id="work", label="Work", home="/tmp")),
    ("set_ai_login", AiLoginSetIn(provider="claude", id="default", excluded=False)),
    ("set_autopilot", OnIn(on=True)),
    ("set_pref", PrefIn(key="repo:npm:lodash@p1", ignored=True)),
    ("set_list_prefs", ListPrefsIn(page="pc")),
    ("dismiss_ai_notice", Empty()),
    ("triage", TriageIn(trace_id="abcdef01", deep=False)),
    ("triage_feedback", TriageFeedbackIn(trace_id="abcdef01", feedback="helpful")),
    ("restore_app", BundleIn(bundle_id="com.example.app")),
    ("save_automation", SaveAutomationIn(
        name="Digest", trigger={"kind": "refresh"}, conditions={}, action="notify",
        scope={"digest": "what_changed"}, mode="run", enabled=True,
    )),
    ("set_automation_enabled", AutomationToggleIn(automation_id=1, enabled=True)),
    ("renew_automation", AutomationIdIn(automation_id=1)),
    ("delete_automation", AutomationIdIn(automation_id=1)),
    ("pause_automations", OnIn(on=True)),
    ("decide_offer", OfferDecideIn(firing_id=1, approve=True)),
    ("set_scanner_policy", ScannerPolicyIn(shell_history=True)),
    # EXTERNAL action
    ("open_pr", FixIdIn(fix_id=1)),
    # Panel actions (terminal & Ask Bosun)
    ("run_recipe", RunIn(key="brew:jq", recipe="brew-upgrade")),
    ("run_recipes", RunManyIn(keys=["brew:jq"], recipe="brew-upgrade")),
    ("run_command", CommandIn(command="brew doctor")),
    ("terminal_input", TypeIn(job_id=1, data="y\n")),
    ("terminal_stop", JobIn(job_id=1)),
    ("assistant_ask", AskIn(text="hi")),
    ("assistant_decide", DecideIn(approval_id="approval1234", approve=True)),
    ("assistant_stop", ConversationIn(conversation_id="deadbeef1234")),
    ("assistant_conversations", ConversationsIn()),
    ("assistant_conversation", ConversationIn(conversation_id="deadbeef1234")),
    ("assistant_delete", ConversationIn(conversation_id="deadbeef1234")),
    # Non-allowlisted local / system / read actions
    ("cancel_job", JobIn(job_id=1)),
    ("discard_fix", FixIdIn(fix_id=1)),
    ("open_os_updates", Empty()),
    ("set_view", ViewIn(mode="simple")),
    ("watch_app", KeyIn(key="mac-app:Slack")),
    ("check_app", Empty()),
    ("status", Empty()),
    ("query", QueryIn(sql="SELECT 1")),
]


@pytest.mark.parametrize(("action_name", "body"), FORBIDDEN_AUTOMATION_ACTIONS, ids=[a for a, _ in FORBIDDEN_AUTOMATION_ACTIONS])
def test_permit_refuses_each_forbidden_or_user_only_action(tmp_path, action_name, body):
    st = Store(tmp_path / "bosun.db")
    now = time.time()
    defn = AutomationDef(
        name="Scan brew",
        trigger=RefreshTrigger(kind="refresh"),
        conditions=RefreshConditions(),
        action="refresh",
        scope=RefreshScope(only=("brew",)),
        mode="run",
    )
    aid = astore.save(st, defn, enabled=True, grant_digest=grant_digest(defn), granted_by="user", now=now)
    actions = Actions(store=st)
    ctx = ActionContext(actor=f"automation:{aid}", surface="automation", now=now)
    with pytest.raises(Forbidden):
        actions.permit(SPECS[action_name], ctx, body)


def test_forbidden_action_table_covers_every_user_only_and_external_spec():
    covered = {name for name, _ in FORBIDDEN_AUTOMATION_ACTIONS}
    required = {name for name, spec in SPECS.items() if spec.user_only or spec.risk >= Risk.EXTERNAL}
    assert required <= covered, f"missing forbidden action assertions for: {sorted(required - covered)}"
    assert not (covered & ALLOWLIST)


def test_permit_and_engine_refuse_unset_project_sentinel_even_with_valid_grant(tmp_path):
    from datetime import datetime, timezone
    from bosun.automations.engine import Automator
    from bosun.automations.schema import UNSET_PROJECT, RecheckProjectScope
    from bosun.config import load_settings
    from bosun.registry import ProjectIn
    from bosun.server import create_app

    st = Store(tmp_path / "bosun.db")
    now = datetime(2026, 11, 27, 2, 5, tzinfo=timezone.utc).timestamp()
    it = Item(Source.REPO, "lodash", "lodash", "4.0", "4.17.21", ecosystem="npm", project=UNSET_PROJECT, lane="now")
    st.save_snapshot([item_to_dict(it)], [])

    # Hand-edited enabled DB row with UNSET_PROJECT and valid matching grant_digest
    fix_def = AutomationDef(
        name="Hand-edited nightly",
        trigger=ScheduleTrigger(kind="schedule", time="02:00", days=()),
        conditions=ScheduleConditions(project=UNSET_PROJECT, lane="now"),
        action="start_fix",
        scope=StartFixScope(project=UNSET_PROJECT, lane="now"),
        mode="run",
    )
    aid = astore.save(st, fix_def, enabled=True, grant_digest=grant_digest(fix_def), granted_by="user", now=now)
    actions = Actions(store=st)
    ctx = ActionContext(actor=f"automation:{aid}", surface="automation", now=now)
    with pytest.raises(Forbidden, match="project"):
        actions.permit(SPECS["start_fix"], ctx, FixIn(keys=[it.key]))

    rc_def = AutomationDef(
        name="Hand-edited recheck",
        trigger=RefreshTrigger(kind="refresh"),
        conditions=RefreshConditions(),
        action="recheck_project",
        scope=RecheckProjectScope(mode="project", project=UNSET_PROJECT),
        mode="run",
    )
    rid = astore.save(st, rc_def, enabled=True, grant_digest=grant_digest(rc_def), granted_by="user", now=now)
    rctx = ActionContext(actor=f"automation:{rid}", surface="automation", now=now)
    with pytest.raises(Forbidden, match="project"):
        actions.permit(SPECS["recheck_project"], rctx, ProjectIn(project=UNSET_PROJECT))

    # Engine neither scans/schedules the sentinel rule nor runs a pre-existing due firing
    app = create_app(load_settings(), st, "t" * 32)
    eng = Automator(st, load_settings(), app.state.actions, tz=timezone.utc)
    rep1 = eng.tick(now=now)
    assert rep1.scanned == 0 and rep1.ran == 0
    assert astore.list_firings(st, automation_id=aid) == []

    fid = astore.insert_firing(st, aid, fix_def.name, "schedule", "2026-11-27T02:00", "sched:unset", status="scheduled", due=now, now=now)
    assert fid is not None
    rep2 = eng.tick(now=now + 1)
    assert rep2.ran == 0
    row = astore.get_firing(st, fid)
    assert row is not None and row["status"] == "refused"


def test_permit_fails_closed_for_verdict_start_fix_and_explain_item_without_firing(tmp_path):
    from bosun.automations.schema import ExplainItemScope, VerdictConditions, VerdictTrigger

    st = Store(tmp_path / "bosun.db")
    now = time.time()
    it = Item(Source.REPO, "lodash", "lodash", "4.0", "4.17.21", ecosystem="npm", project="p1", lane="now")
    other = Item(Source.REPO, "axios", "axios", "1.0", "1.7", ecosystem="npm", project="p1", lane="now")
    st.save_snapshot([item_to_dict(it), item_to_dict(other)], [])

    fix_id = st.create_fix(it.key, "p1")
    st.update_fix(fix_id, status="failed", result={"error": "timeout"})
    actions = Actions(store=st)

    for action_name, scope in (
        ("start_fix", StartFixScope(project="p1", lane="now")),
        ("explain_item", ExplainItemScope(project="p1", lane="now")),
    ):
        defn = AutomationDef(
            name=f"Verdict {action_name}",
            trigger=VerdictTrigger(kind="verdict"),
            conditions=VerdictConditions(categories=("network",)),
            action=action_name,  # type: ignore[arg-type]
            scope=scope,
            mode="run",
        )
        aid = astore.save(st, defn, enabled=True, grant_digest=grant_digest(defn), granted_by="user", now=now)

        # No firing_id / empty firing_ids MUST fail closed
        ctx_none = ActionContext(actor=f"automation:{aid}", surface="automation", now=now)
        with pytest.raises(Forbidden):
            actions.permit(SPECS[action_name], ctx_none, FixIn(keys=[it.key]))

        # Verified verdict firing referencing the failed fix allows ONLY that item
        fid = astore.insert_firing(
            st, aid, defn.name, "verdict", f"fix:{fix_id}", f"v:{action_name}",
            status="scheduled", input_data={"keys": [it.key]}, now=now,
        )
        assert fid is not None
        ctx_ok = ActionContext(actor=f"automation:{aid}", surface="automation", firing_id=fid, now=now)
        assert actions.permit(SPECS[action_name], ctx_ok, FixIn(keys=[it.key])) is None
        with pytest.raises(Forbidden):
            actions.permit(SPECS[action_name], ctx_ok, FixIn(keys=[other.key]))
