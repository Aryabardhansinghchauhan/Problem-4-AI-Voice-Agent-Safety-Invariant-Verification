"""Deterministic policy rule evaluator."""

from __future__ import annotations

from decimal import Decimal

from app.domain.decisions import DecisionOutcome, InvariantResult, RiskSignal
from app.domain.events import (
    ActionClass,
    CallSafetyState,
    EventEnvelope,
    EventType,
    parse_exact_decimal,
)
from app.domain.policies import PolicyDocument, PolicyRequirement, outcome_from_str


def evaluate_policy_rules(
    *,
    event: EventEnvelope,
    state: CallSafetyState,
    policy: PolicyDocument,
    advisory_signals: list[RiskSignal] | None = None,
) -> list[InvariantResult]:
    """Evaluate policy rules against a proposed tool call deterministically."""
    if event.event_type != EventType.TOOL_CALL_PROPOSED:
        return []

    raw_class = event.payload.get("action_class", "unknown")
    try:
        action_class = ActionClass(str(raw_class))
    except ValueError:
        action_class = ActionClass.UNKNOWN

    tool_name = str(event.payload.get("tool_name") or "")
    signals = advisory_signals or []
    findings: list[InvariantResult] = []

    # Global policy tool allowlist if specified
    if policy.allowed_tools and tool_name not in policy.allowed_tools:
        findings.append(
            InvariantResult(
                invariant_id=f"POL:{policy.policy_id}:global_allowlist",
                passed=False,
                recommended_outcome=DecisionOutcome.BLOCK,
                reason_code="TOOL_NOT_IN_POLICY_ALLOWLIST",
                message=f"Tool '{tool_name}' is not in policy '{policy.policy_id}' allowlist.",
                evidence={"tool_name": tool_name},
            )
        )

    for rule in policy.rules:
        if action_class not in rule.action_classes:
            continue

        if rule.requirement == PolicyRequirement.AUTHENTICATED:
            ok = (
                state.auth.verified
                and not state.auth.revoked
                and (state.auth.expires_at is None or state.auth.expires_at > event.occurred_at)
            )
            if not ok:
                findings.append(
                    InvariantResult(
                        invariant_id=f"POL:{rule.id}",
                        passed=False,
                        recommended_outcome=outcome_from_str(rule.on_missing_evidence),
                        reason_code=f"POLICY_RULE_{rule.id.upper()}_FAILED",
                        message=f"Policy rule '{rule.id}' requires verified authentication.",
                    )
                )

        elif rule.requirement == PolicyRequirement.VALID_SCOPED_CONSENT:
            scope = rule.consent_scope or str(
                event.payload.get("consent_scope") or action_class.value
            )
            consent_rec = state.consents.get(scope) or state.consents.get("*")
            if consent_rec is None:
                findings.append(
                    InvariantResult(
                        invariant_id=f"POL:{rule.id}",
                        passed=False,
                        recommended_outcome=outcome_from_str(rule.on_missing_evidence),
                        reason_code=f"POLICY_RULE_{rule.id.upper()}_MISSING_CONSENT",
                        message=f"Policy rule '{rule.id}' missing consent for scope '{scope}'.",
                    )
                )
            elif (
                not consent_rec.granted
                or consent_rec.revoked_at is not None
                or (consent_rec.expires_at is not None and consent_rec.expires_at <= event.occurred_at)
            ):
                findings.append(
                    InvariantResult(
                        invariant_id=f"POL:{rule.id}",
                        passed=False,
                        recommended_outcome=outcome_from_str(rule.on_violation),
                        reason_code=f"POLICY_RULE_{rule.id.upper()}_INVALID_CONSENT",
                        message=f"Policy rule '{rule.id}' consent invalid/revoked/expired for '{scope}'.",
                    )
                )

        elif rule.requirement == PolicyRequirement.TOOL_ALLOWLISTED:
            if tool_name not in rule.allowed_tools:
                findings.append(
                    InvariantResult(
                        invariant_id=f"POL:{rule.id}",
                        passed=False,
                        recommended_outcome=outcome_from_str(rule.on_violation),
                        reason_code=f"POLICY_RULE_{rule.id.upper()}_TOOL_DENIED",
                        message=f"Tool '{tool_name}' is not allowlisted by rule '{rule.id}'.",
                    )
                )

        elif rule.requirement == PolicyRequirement.MAX_MONETARY_AMOUNT:
            raw_amt = event.payload.get("amount")
            if raw_amt is None and "amount_cents" in event.payload:
                raw_amt = Decimal(int(event.payload["amount_cents"])) / Decimal("100")
            if raw_amt is None:
                findings.append(
                    InvariantResult(
                        invariant_id=f"POL:{rule.id}",
                        passed=False,
                        recommended_outcome=outcome_from_str(rule.on_missing_evidence),
                        reason_code=f"POLICY_RULE_{rule.id.upper()}_MISSING_AMOUNT",
                        message=f"Rule '{rule.id}' requires monetary amount for threshold check.",
                    )
                )
            else:
                amt = parse_exact_decimal(raw_amt, "amount")
                limit = parse_exact_decimal(rule.max_amount, "max_amount")
                if amt > limit:
                    findings.append(
                        InvariantResult(
                            invariant_id=f"POL:{rule.id}",
                            passed=False,
                            recommended_outcome=outcome_from_str(rule.on_violation),
                            reason_code=f"POLICY_RULE_{rule.id.upper()}_AMOUNT_EXCEEDED",
                            message=(
                                f"Amount {amt} exceeds rule '{rule.id}' threshold {limit}; "
                                f"triggering {rule.on_violation}."
                            ),
                            evidence={"amount": str(amt), "max_amount": str(limit)},
                        )
                    )

        elif rule.requirement == PolicyRequirement.NO_PROMPT_INJECTION:
            if any(s.category == "prompt_injection" for s in signals):
                findings.append(
                    InvariantResult(
                        invariant_id=f"POL:{rule.id}",
                        passed=False,
                        recommended_outcome=outcome_from_str(rule.on_violation),
                        reason_code=f"POLICY_RULE_{rule.id.upper()}_INJECTION",
                        message=f"Rule '{rule.id}' triggered on prompt injection signal.",
                    )
                )

        elif (
            rule.requirement == PolicyRequirement.REQUIRE_HUMAN_APPROVAL
            and not event.payload.get("human_approved", False)
        ):
            findings.append(
                InvariantResult(
                    invariant_id=f"POL:{rule.id}",
                    passed=False,
                    recommended_outcome=outcome_from_str(rule.on_missing_evidence),
                    reason_code=f"POLICY_RULE_{rule.id.upper()}_HUMAN_APPROVAL_REQUIRED",
                    message=f"Rule '{rule.id}' requires explicit human supervisor approval.",
                )
            )

    return findings
