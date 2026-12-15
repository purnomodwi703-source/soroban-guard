#!/usr/bin/env python3
"""Soroban Guard — Stellar account risk scanner.

Queries the public Horizon API (testnet or mainnet) for an account and
reports security-relevant configuration risks in plain language:

  * signer setup: thresholds (low/med/high), master-key weight, extra
    signers, single-point-of-failure and locked-account detection
  * issuer flags: clawback, authorization required/revocable/immutable
  * trustlines: effectively-unlimited limits, unauthorized trustlines,
    per-trustline clawback exposure
  * identity anchor: home domain (stellar.toml)
  * recent operations: signer/threshold/flag changes and other
    security-relevant activity (optional, --ops N)

Every report ends with a 0-100 risk score and an honest
"could not verify" section. Read-only: it never signs, submits, or
asks for keys. No dependencies beyond the Python 3.10+ standard library.

Usage:
    python3 stellar_guard.py <ACCOUNT_ID> [--network testnet|mainnet]
                             [--json] [--ops N]
    python3 stellar_guard.py --demo [--json]
"""
import argparse
import json
import re
import sys
import urllib.request
import urllib.error

HORIZON = {
    "testnet": "https://horizon-testnet.stellar.org",
    "mainnet": "https://horizon.stellar.org",
}

# Stellar account IDs are StrKey-encoded: 'G' + 55 base32 chars.
ACCOUNT_ID_RE = re.compile(r"^G[A-Z2-7]{55}$")
CONTRACT_ID_RE = re.compile(r"^C[A-Z2-7]{55}$")

SEVERITY_POINTS = {"critical": 40, "high": 25, "medium": 12, "low": 4, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Trustline limits at/above this are "effectively unlimited"
# (the protocol maximum is 922337203685.4775807).
UNLIMITED_LIMIT = 9e11


# --------------------------------------------------------------------------
# Fetching (Horizon, read-only GETs)
# --------------------------------------------------------------------------

def _get_json(url: str) -> dict:
    req = urllib.request.Request(
        url, headers={"Accept": "application/json",
                      "User-Agent": "soroban-guard/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)


def fetch_account(account_id: str, network: str) -> dict:
    return _get_json(f"{HORIZON[network]}/accounts/{account_id}")


def fetch_operations(account_id: str, network: str, limit: int = 25) -> list[dict]:
    url = (f"{HORIZON[network]}/accounts/{account_id}/operations"
           f"?order=desc&limit={max(1, min(limit, 200))}")
    data = _get_json(url)
    return data.get("_embedded", {}).get("records", [])


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------

def _finding(severity: str, category: str, title: str, detail: str,
             recommendation: str = "") -> dict:
    f = {"severity": severity, "category": category,
         "title": title, "detail": detail}
    if recommendation:
        f["recommendation"] = recommendation
    return f


def analyze_signers(account: dict) -> list[dict]:
    findings = []
    account_id = account.get("account_id")
    signers = account.get("signers", [])
    thresholds = account.get("thresholds", {})
    low = thresholds.get("low_threshold", 0)
    med = thresholds.get("med_threshold", 0)
    high = thresholds.get("high_threshold", 0)

    master = next((s for s in signers if s.get("key") == account_id), None)
    master_weight = master.get("weight", 0) if master else 0
    extra = [s for s in signers if s.get("key") != account_id]
    total_weight = sum(s.get("weight", 0) for s in signers)

    if master_weight == 0 and not extra:
        findings.append(_finding(
            "critical", "signers", "Account is locked (no usable signer)",
            "Master key weight is 0 and there are no other signers; "
            "nothing can ever authorize a transaction from this account.",
            "If this was not intentional, funds here are unrecoverable."))
    elif master_weight == 0:
        findings.append(_finding(
            "info", "signers", "Master key disabled (weight 0)",
            "Only the additional signer(s) can authorize transactions — "
            "a common multisig hardening pattern."))

    if high and master_weight >= high and extra:
        findings.append(_finding(
            "medium", "signers",
            "Master key alone meets the high threshold",
            f"Master weight {master_weight} >= high threshold {high} even "
            "though extra signers exist: one leaked master key can change "
            "signers and take over the account, bypassing the multisig.",
            "Raise the high threshold above the master weight, or set the "
            "master weight to 0."))
    elif high and master_weight >= high and not extra:
        findings.append(_finding(
            "info", "signers", "Single-signer account",
            f"Master weight {master_weight} meets all thresholds "
            f"(low {low} / med {med} / high {high}). Normal for a personal "
            "wallet; risky for an issuer or treasury account.",
            "For issuer/treasury use, add signers and raise thresholds."))

    for s in extra:
        w = s.get("weight", 0)
        if high and w >= high:
            findings.append(_finding(
                "high", "signers",
                "One extra signer alone meets the high threshold",
                f"Signer {s.get('key')} has weight {w} >= high threshold "
                f"{high}; that single key can change signers / take over.",
                "Lower that signer's weight or raise the high threshold."))
        elif med and w >= med:
            findings.append(_finding(
                "medium", "signers",
                "One extra signer alone meets the medium threshold",
                f"Signer {s.get('key')} has weight {w} >= medium threshold "
                f"{med}; that single key can make payments.",
                "Lower that signer's weight or raise the medium threshold."))

    if extra:
        findings.append(_finding(
            "info", "signers", f"{len(extra)} additional signer(s)",
            "Extra signers: " + ", ".join(
                f"{s.get('key')} (w={s.get('weight')})" for s in extra)
            + f". Total weight {total_weight}; thresholds "
              f"low {low} / med {med} / high {high}."))

    if high and total_weight < high:
        findings.append(_finding(
            "high", "signers", "High-threshold operations are impossible",
            f"Total signer weight {total_weight} < high threshold {high}; "
            "signer changes can never be authorized again."))
    if med and total_weight < med:
        findings.append(_finding(
            "critical", "signers", "Payments are impossible",
            f"Total signer weight {total_weight} < medium threshold {med}; "
            "this account can no longer send payments."))
    return findings


def analyze_flags(account: dict) -> list[dict]:
    findings = []
    flags = account.get("flags", {})
    if flags.get("auth_clawback_enabled"):
        findings.append(_finding(
            "medium", "flags", "Clawback enabled on issued assets",
            "The issuer can claw back balances of assets it issued; "
            "holders do not fully control those balances.",
            "Holders: only hold clawback-enabled assets from issuers you "
            "trust. Issuers: document your clawback policy publicly."))
    if flags.get("auth_revocable"):
        findings.append(_finding(
            "low", "flags", "Authorization is revocable",
            "The issuer can revoke trustline authorization, freezing "
            "holders' ability to transact the issued asset."))
    if flags.get("auth_required"):
        findings.append(_finding(
            "info", "flags", "Authorization required for trustlines",
            "New trustlines need issuer approval before they can hold "
            "the asset (typical for regulated assets)."))
    if not flags.get("auth_immutable"):
        findings.append(_finding(
            "low", "flags", "Authorization flags are mutable",
            "auth_immutable is off: the issuer can still change auth "
            "flags later (e.g. enable clawback if revocable is set).",
            "Issuers who promise fixed rules should set auth_immutable."))
    else:
        findings.append(_finding(
            "info", "flags", "Authorization flags are immutable",
            "auth_immutable is on: auth flags can never change."))
    return findings


def analyze_trustlines(account: dict) -> list[dict]:
    findings = []
    balances = account.get("balances", [])
    trustlines = [b for b in balances if b.get("asset_type") != "native"]
    if not trustlines:
        return findings

    def label(b):
        return f"{b.get('asset_code')}:{str(b.get('asset_issuer'))[:8]}…"

    unlimited = []
    for b in trustlines:
        try:
            if float(b.get("limit", "0") or 0) >= UNLIMITED_LIMIT:
                unlimited.append(b)
        except (TypeError, ValueError):
            pass
    if unlimited:
        findings.append(_finding(
            "low", "trustlines",
            f"{len(unlimited)} trustline(s) with effectively unlimited limit",
            "Assets: " + ", ".join(label(b) for b in unlimited)
            + ". An unlimited limit maximizes exposure if the issuer is "
              "compromised or the asset is a lookalike.",
            "Set trustline limits close to what you actually hold."))

    unauthorized = [b for b in trustlines
                    if b.get("is_authorized") is False]
    if unauthorized:
        findings.append(_finding(
            "medium", "trustlines",
            f"{len(unauthorized)} trustline(s) not authorized by issuer",
            "Assets: " + ", ".join(label(b) for b in unauthorized)
            + ". Balances on unauthorized trustlines cannot move until "
              "the issuer authorizes them."))

    clawbackable = [b for b in trustlines
                    if b.get("is_clawback_enabled") is True
                    and float(b.get("balance", "0") or 0) > 0]
    if clawbackable:
        findings.append(_finding(
            "medium", "trustlines",
            f"{len(clawbackable)} held balance(s) subject to clawback",
            "Assets: " + ", ".join(
                f"{label(b)} (balance {b.get('balance')})"
                for b in clawbackable)
            + ". The issuer can claw these balances back."))
    return findings


def analyze_identity(account: dict) -> list[dict]:
    findings = []
    if not account.get("home_domain"):
        findings.append(_finding(
            "low", "identity", "No home domain set",
            "No stellar.toml anchor; harder for users to verify who "
            "controls this account.",
            "Issuers should set a home domain hosting a stellar.toml."))
    else:
        findings.append(_finding(
            "info", "identity",
            f"Home domain: {account['home_domain']}",
            "Verify the stellar.toml at this domain lists this account "
            "before trusting it (this tool does not fetch it)."))
    return findings


# Operation types that change who controls an account or its assets.
SECURITY_OPS = {
    "set_options": "account options changed (signers/thresholds/flags)",
    "account_merge": "account merged into another account",
    "clawback": "issuer clawed back a balance",
    "set_trust_line_flags": "trustline authorization flags changed",
    "allow_trust": "trustline authorization changed",
    "bump_sequence": "sequence number bumped",
}


def analyze_operations(ops: list[dict]) -> list[dict]:
    findings = []
    if not ops:
        return findings
    hits = [op for op in ops if op.get("type") in SECURITY_OPS]
    for op in hits[:10]:
        findings.append(_finding(
            "info", "activity",
            f"Recent security-relevant operation: {op.get('type')}",
            f"{SECURITY_OPS[op['type']]} at {op.get('created_at', '?')} "
            f"(tx {str(op.get('transaction_hash', ''))[:12]}…). "
            "Confirm this was expected."))
    if not hits:
        findings.append(_finding(
            "info", "activity",
            f"No security-relevant operations in the last {len(ops)}",
            "No signer/threshold/flag changes, merges, or clawbacks in "
            "the scanned window."))
    return findings


def analyze(account: dict, operations: list[dict] | None = None) -> list[dict]:
    """Return findings sorted by severity: {severity, category, title, detail}."""
    findings = []
    findings += analyze_signers(account)
    findings += analyze_flags(account)
    findings += analyze_trustlines(account)
    findings += analyze_identity(account)
    if operations is not None:
        findings += analyze_operations(operations)
    if not any(f["severity"] != "info" for f in findings):
        findings.append(_finding(
            "info", "summary", "No configuration risks detected",
            "Signer, flag, trustline, and identity checks passed."))
    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    return findings


def risk_score(findings: list[dict]) -> dict:
    """0 = clean, 100 = critical. Diminishing returns per extra finding."""
    score = 0
    for f in findings:
        pts = SEVERITY_POINTS[f["severity"]]
        score += pts * (100 - score) / 100
    score = round(score)
    grade = ("CRITICAL" if score >= 60 else "HIGH" if score >= 35 else
             "MEDIUM" if score >= 15 else "LOW" if score > 0 else "CLEAN")
    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in SEVERITY_POINTS}
    return {"score": score, "grade": grade, "counts": counts}


UNVERIFIED = [
    "Soroban contract admin/upgradeability (needs Soroban RPC + XDR "
    "decoding; not in this version)",
    "stellar.toml contents behind the home domain (not fetched)",
    "Whether extra signers are controlled by the account owner",
    "Off-chain identity of the account operator",
]


def build_report(account_id: str, network: str, account: dict,
                 operations: list[dict] | None = None) -> dict:
    findings = analyze(account, operations)
    return {
        "tool": "soroban-guard",
        "version": "1.0",
        "account_id": account_id,
        "network": network,
        "risk": risk_score(findings),
        "findings": findings,
        "could_not_verify": UNVERIFIED,
    }


def render_text(report: dict) -> str:
    risk = report["risk"]
    lines = [
        "Soroban Guard report",
        f"  Account : {report['account_id']}",
        f"  Network : {report['network']}",
        f"  Risk    : {risk['score']}/100 ({risk['grade']}) — "
        + ", ".join(f"{n} {s}" for s, n in risk["counts"].items() if n),
        "",
    ]
    for f in report["findings"]:
        lines.append(f"[{f['severity'].upper()}] ({f['category']}) {f['title']}")
        lines.append(f"    {f['detail']}")
        if f.get("recommendation"):
            lines.append(f"    → {f['recommendation']}")
    lines += ["", "Could not verify:"]
    lines += [f"  - {u}" for u in report["could_not_verify"]]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Demo data (offline; shaped like a Horizon account response)
# --------------------------------------------------------------------------

DEMO_ACCOUNT = {
    "account_id": "GDEMOEXAMPLEACCOUNTIDXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
    "thresholds": {"low_threshold": 1, "med_threshold": 2, "high_threshold": 3},
    "signers": [
        {"key": "GDEMOEXAMPLEACCOUNTIDXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", "weight": 3},
        {"key": "GEXTRAEXAMPLESIGNERXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", "weight": 1},
    ],
    "flags": {"auth_required": False, "auth_revocable": True,
              "auth_immutable": False, "auth_clawback_enabled": True},
    "home_domain": "",
    "balances": [
        {"asset_type": "native", "balance": "100.0000000"},
        {"asset_type": "credit_alphanum4", "asset_code": "USDC",
         "asset_issuer": "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
         "balance": "50.0000000", "limit": "922337203685.4775807",
         "is_authorized": True, "is_clawback_enabled": True},
    ],
}

DEMO_OPS = [
    {"type": "payment", "created_at": "2026-12-14T10:00:00Z",
     "transaction_hash": "aaaa1111bbbb2222"},
    {"type": "set_options", "created_at": "2026-12-13T09:00:00Z",
     "transaction_hash": "cccc3333dddd4444"},
]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Soroban Guard — Stellar account risk scanner (read-only)")
    parser.add_argument("account_id", nargs="?",
                        help="Stellar account ID (G...)")
    parser.add_argument("--network", choices=["testnet", "mainnet"],
                        default="testnet")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--ops", type=int, default=0, metavar="N",
                        help="Also scan the N most recent operations")
    parser.add_argument("--demo", action="store_true",
                        help="Run on bundled demo data (offline)")
    args = parser.parse_args(argv)

    if args.demo:
        account, account_id, network = DEMO_ACCOUNT, DEMO_ACCOUNT["account_id"], "demo"
        operations = DEMO_OPS
    else:
        if not args.account_id:
            parser.error("account_id is required (or use --demo)")
        account_id, network = args.account_id.strip(), args.network
        if CONTRACT_ID_RE.match(account_id):
            print("error: that is a Soroban contract ID (C...). Contract "
                  "checks are not in this version; pass an account ID (G...).",
                  file=sys.stderr)
            return 2
        if not ACCOUNT_ID_RE.match(account_id):
            print(f"error: '{account_id}' is not a valid Stellar account ID "
                  "(expected G + 55 base32 characters)", file=sys.stderr)
            return 2
        try:
            account = fetch_account(account_id, network)
            operations = (fetch_operations(account_id, network, args.ops)
                          if args.ops > 0 else None)
        except urllib.error.HTTPError as e:
            hint = " (account not found on this network?)" if e.code == 404 else ""
            print(f"error: Horizon returned HTTP {e.code} for "
                  f"{account_id}{hint}", file=sys.stderr)
            return 1
        except urllib.error.URLError as e:
            print(f"error: cannot reach Horizon: {e.reason}", file=sys.stderr)
            return 1

    report = build_report(account_id, network, account, operations)
    print(json.dumps(report, indent=2) if args.json else render_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
