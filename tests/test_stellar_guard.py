import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from stellar_guard import (  # noqa: E402
    analyze, build_report, render_text, risk_score,
    DEMO_ACCOUNT, DEMO_OPS, ACCOUNT_ID_RE, CONTRACT_ID_RE,
)


def titles(findings):
    return [f["title"] for f in findings]


def base_account(**over):
    acct = {
        "account_id": "GCLEAN",
        "thresholds": {"low_threshold": 1, "med_threshold": 1, "high_threshold": 1},
        "signers": [{"key": "GCLEAN", "weight": 1}],
        "flags": {"auth_immutable": True},
        "home_domain": "example.org",
        "balances": [{"asset_type": "native", "balance": "10"}],
    }
    acct.update(over)
    return acct


def test_demo_flags_clawback_and_extra_signer():
    t = titles(analyze(DEMO_ACCOUNT, DEMO_OPS))
    assert any("Clawback" in x for x in t)
    assert any("additional signer" in x for x in t)
    assert any("set_options" in x for x in t)


def test_clean_account_passes():
    findings = analyze(base_account())
    assert all(f["severity"] == "info" for f in findings)
    assert risk_score(findings)["grade"] in ("CLEAN", "LOW")


def test_master_bypasses_multisig():
    acct = base_account(
        thresholds={"low_threshold": 1, "med_threshold": 2, "high_threshold": 3},
        signers=[{"key": "GCLEAN", "weight": 3}, {"key": "GOTHER", "weight": 1}],
    )
    assert any("Master key alone" in x for x in titles(analyze(acct)))


def test_extra_signer_can_take_over():
    acct = base_account(
        thresholds={"low_threshold": 1, "med_threshold": 2, "high_threshold": 3},
        signers=[{"key": "GCLEAN", "weight": 1}, {"key": "GOTHER", "weight": 3}],
    )
    f = analyze(acct)
    assert any(x["severity"] == "high" and "extra signer" in x["title"] for x in f)


def test_locked_account_is_critical():
    acct = base_account(signers=[{"key": "GCLEAN", "weight": 0}])
    f = analyze(acct)
    assert any(x["severity"] == "critical" for x in f)
    assert risk_score(f)["score"] >= 35


def test_payments_impossible():
    acct = base_account(
        thresholds={"low_threshold": 1, "med_threshold": 5, "high_threshold": 5},
        signers=[{"key": "GCLEAN", "weight": 1}],
    )
    assert any("Payments are impossible" in x for x in titles(analyze(acct)))


def test_trustline_checks():
    acct = base_account(balances=[
        {"asset_type": "native", "balance": "10"},
        {"asset_type": "credit_alphanum4", "asset_code": "USDC",
         "asset_issuer": "GISSUER", "balance": "5",
         "limit": "922337203685.4775807",
         "is_authorized": False, "is_clawback_enabled": True},
    ])
    t = titles(analyze(acct))
    assert any("unlimited limit" in x for x in t)
    assert any("not authorized" in x for x in t)
    assert any("subject to clawback" in x for x in t)


def test_flags_and_identity():
    acct = base_account(
        flags={"auth_clawback_enabled": True, "auth_revocable": True,
               "auth_required": True, "auth_immutable": False},
        home_domain="",
    )
    t = titles(analyze(acct))
    assert any("Clawback enabled" in x for x in t)
    assert any("revocable" in x for x in t)
    assert any("mutable" in x for x in t)
    assert any("No home domain" in x for x in t)


def test_score_bounds_and_order():
    clean = risk_score(analyze(base_account()))["score"]
    demo = risk_score(analyze(DEMO_ACCOUNT, DEMO_OPS))["score"]
    assert 0 <= clean < demo <= 100


def test_report_shape_and_text():
    report = build_report("GCLEAN", "testnet", base_account())
    assert report["risk"]["grade"]
    assert report["could_not_verify"]
    text = render_text(report)
    assert "Soroban Guard report" in text and "Could not verify" in text


def test_id_validation():
    assert ACCOUNT_ID_RE.match(
        "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN")
    assert not ACCOUNT_ID_RE.match("GSHORT")
    assert CONTRACT_ID_RE.match("C" + "A" * 55)


TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_")]

if __name__ == "__main__":
    for fn in TESTS:
        fn()
        print(f"ok {fn.__name__}")
    print(f"{len(TESTS)} tests passed")
