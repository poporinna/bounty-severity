"""Direct-mode security tests for SeverityDesk."""

import hashlib
import json
from pathlib import Path


DESK = str(Path(__file__).resolve().parents[1] / "backend" / "bounty-severity.py")
EVIDENCE = (
    b"Reproduction: call VaultManager.withdraw as an unprivileged address. "
    b"The missing owner check transfers the full vault balance to the caller."
)
EVIDENCE_URL = "https://evidence.example/finding-1.txt"
EVIDENCE_DIGEST = hashlib.sha256(EVIDENCE).hexdigest()
CLAIM_DIGEST = hashlib.sha256(
    b"vaultmanager|withdraw|missing authorization|vault drain"
).hexdigest()
REPORT = (
    "The withdraw entry point has no authorization check. An unprivileged "
    "network caller can execute the evidence reproduction in one transaction, "
    "drain all vault funds, and violate integrity and availability."
)


def verdict(accepted=True, av="N", ac="L", pr="N", ui="N", s="U", c="N", i="H", a="H"):
    return json.dumps(
        {
            "accepted": accepted,
            "metrics": {
                "av": av,
                "ac": ac,
                "pr": pr,
                "ui": ui,
                "s": s,
                "c": c,
                "i": i,
                "a": a,
            },
            "rationale": "The evidence reproduces an unprivileged vault drain in scope.",
        }
    )


def create_target(vm, desk, sponsor, amount=10_000):
    vm.sender = sponsor
    vm.value = amount
    desk.create_target(
        "VaultManager",
        "VaultManager.withdraw and its authorization checks are in scope.",
        "Provide a stable HTTPS text artifact with exact reproduction steps.",
    )
    vm.value = 0


def submit(vm, desk, researcher, claim=CLAIM_DIGEST, evidence_digest=EVIDENCE_DIGEST):
    vm.sender = researcher
    desk.submit_report(0, claim, EVIDENCE_URL, evidence_digest, REPORT)


def mock_assessment(vm, response):
    vm.mock_web(
        r"evidence\.example/finding-1\.txt",
        {"status": 200, "body": EVIDENCE},
    )
    vm.mock_llm(r"independent security-bounty validator", response)


def verify_report(vm, desk, response=None):
    mock_assessment(vm, response or verdict())
    desk.score(0)


def test_only_sponsor_funded_targets_accept_reports(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    desk = direct_deploy(DESK)
    direct_vm.sender = direct_alice
    direct_vm.value = 0
    with direct_vm.expect_revert("sponsor must fund"):
        desk.create_target(
            "VaultManager",
            "VaultManager.withdraw authorization is explicitly in scope.",
            "HTTPS reproduction evidence is mandatory.",
        )

    create_target(direct_vm, desk, direct_alice)
    direct_vm.sender = direct_bob
    direct_vm.value = 100
    with direct_vm.expect_revert("only the target sponsor"):
        desk.fund_target(0)
    direct_vm.value = 0


def test_unknown_or_inactive_targets_reject_reports(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    desk = direct_deploy(DESK)
    direct_vm.sender = direct_bob
    with direct_vm.expect_revert("unknown target"):
        desk.submit_report(9, CLAIM_DIGEST, EVIDENCE_URL, EVIDENCE_DIGEST, REPORT)

    create_target(direct_vm, desk, direct_alice)
    desk.set_target_active(0, False)
    direct_vm.sender = direct_bob
    with direct_vm.expect_revert("not accepting"):
        desk.submit_report(0, CLAIM_DIGEST, EVIDENCE_URL, EVIDENCE_DIGEST, REPORT)


def test_duplicate_claim_digest_is_rejected(
    direct_vm, direct_deploy, direct_alice, direct_bob, direct_charlie
):
    desk = direct_deploy(DESK)
    create_target(direct_vm, desk, direct_alice)
    submit(direct_vm, desk, direct_bob)
    direct_vm.sender = direct_charlie
    with direct_vm.expect_revert("duplicate claim"):
        desk.submit_report(0, CLAIM_DIGEST, EVIDENCE_URL, EVIDENCE_DIGEST, REPORT)


def test_evidence_digest_must_match_fetched_artifact(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    desk = direct_deploy(DESK)
    create_target(direct_vm, desk, direct_alice)
    submit(direct_vm, desk, direct_bob, evidence_digest="0" * 64)
    mock_assessment(direct_vm, verdict())
    with direct_vm.expect_revert("evidence digest mismatch"):
        desk.score(0)


def test_rejected_evidence_can_never_be_classified_or_paid(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    desk = direct_deploy(DESK)
    create_target(direct_vm, desk, direct_alice)
    submit(direct_vm, desk, direct_bob)
    verify_report(direct_vm, desk, verdict(accepted=False))
    assert desk.get_phase(0) == "REJECTED"
    assert desk.get_report(0).verified is False
    with direct_vm.expect_revert("not passed evidence verification"):
        desk.classify(0)


def test_cvss_score_is_derived_from_vector_not_llm_number(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    desk = direct_deploy(DESK)
    create_target(direct_vm, desk, direct_alice)
    submit(direct_vm, desk, direct_bob)
    payload = json.loads(verdict())
    payload["cvss_x10"] = 1
    payload["payout"] = 10_000
    verify_report(direct_vm, desk, json.dumps(payload))

    # CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H = 9.1
    assert desk.get_score(0).startswith("cvss_x10=91")
    assert desk.get_vector(0) == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"
    desk.classify(0)
    assert desk.get_severity(0) == "CRITICAL"


def test_reward_uses_only_the_bound_target_pool_and_derived_score(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    desk = direct_deploy(DESK)
    create_target(direct_vm, desk, direct_alice, amount=10_000)
    submit(direct_vm, desk, direct_bob)
    verify_report(direct_vm, desk)
    desk.classify(0)
    desk.reward(0)

    target = desk.get_target(0)
    assert int(target.pool) == 900
    assert int(target.paid_out) == 9100
    assert int(desk.get_report(0).reward_paid) == 9100


def test_validator_must_independently_agree_on_acceptance_and_vector(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    desk = direct_deploy(DESK)
    create_target(direct_vm, desk, direct_alice)
    submit(direct_vm, desk, direct_bob)
    verify_report(direct_vm, desk)
    assert direct_vm.run_validator() is True

    direct_vm.clear_mocks()
    mock_assessment(direct_vm, verdict(accepted=False))
    assert direct_vm.run_validator() is False


def test_metric_and_class_metadata_is_published(direct_deploy):
    desk = direct_deploy(DESK)
    assert desk.get_metric_levels("av") == "N/A/L/P"
    assert "critical_floor=90" in desk.describe_classes()
    assert "formula=CVSS:3.1" in desk.describe_classes()
