"""Tier 1 scripted in-app updates: plans, pure AX matcher, and runner for Sparkle and Squirrel apps."""

from __future__ import annotations

from .computer_use.plans import (
    DEFAULT_NOT_OFFERED_PHRASES,
    SPARKLE_PLAN,
    SQUIRREL_PLAN,
    MatchResult,
    Plan,
    Step,
    detect_not_offered,
    match_step,
    normalize_label,
    plan_for,
    sparkle_localized_strings,
)

__all__ = [
    "DEFAULT_NOT_OFFERED_PHRASES",
    "SPARKLE_PLAN",
    "SQUIRREL_PLAN",
    "MatchResult",
    "Plan",
    "Step",
    "detect_not_offered",
    "match_step",
    "normalize_label",
    "plan_for",
    "sparkle_localized_strings",
]
