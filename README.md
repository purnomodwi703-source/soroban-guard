# Soroban Guard

**A read-only security scanner for Stellar accounts** — built for
[Stellar Hacks: Full Orbit](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail)
(14–29 Dec 2026).

Paste any Stellar account ID and get a plain-language risk report with a
0–100 risk score: signer thresholds and extra signers (including
single-key takeover paths and locked accounts), clawback / authorization
flags, trustline limits and clawback exposure, home-domain identity
anchor, and recent security-relevant operations. Every report ends with
an honest "could not verify" section.

It queries the public Horizon API only — it never signs, submits, or asks
for keys. CLI is Python 3.10+ standard library only; the web UI is one
static HTML file. No build step, no dependencies.

Account-layer guard for the Soroban era — most Stellar value still sits in classic accounts (issuers, multisigs, trustlines), and that is the layer this scans today. Soroban contract-admin checks are on the roadmap and are listed as unverified in every report until they ship.

## Who it is for

- Wallet users checking an issuer or counterparty before trusting it
- Teams auditing their own multisig / issuer configuration
- Security researchers triaging Stellar accounts quickly

## Why now

Real-world assets on Stellar grew from roughly $785M to over $5B during 2026, and stablecoin payment volume passed $18B/month. Every new issuer, anchor, and multisig is an account configuration someone has to trust — signer weights, clawback flags, trustline limits. Those settings are public on Horizon but unreadable to most users. Soroban Guard turns them into a plain-language verdict in one command, and says plainly what it could not verify instead of guessing.

## Run it

```bash
# Demo data (offline, no network)
python3 src/stellar_guard.py --demo

# Live mainnet account + scan its 25 most recent operations
python3 src/stellar_guard.py GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN --network mainnet --ops 25

# Live testnet account, JSON output
python3 src/stellar_guard.py <ACCOUNT_ID> --network testnet --json

# Web UI (then open http://localhost:8000)
python3 -m http.server 8000 --directory web
```

## Example: real output (Circle USDC issuer, mainnet, 15 Dec 2026)

```
Soroban Guard report
  Account : GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN
  Network : mainnet
  Risk    : 12/100 (LOW) — 3 low, 4 info

[LOW] (flags) Authorization is revocable
    The issuer can revoke trustline authorization, freezing holders' ability to transact the issued asset.
[LOW] (flags) Authorization flags are mutable
    auth_immutable is off: the issuer can still change auth flags later (e.g. enable clawback if revocable is set).
    → Issuers who promise fixed rules should set auth_immutable.
[LOW] (trustlines) 1 trustline(s) with effectively unlimited limit
    Assets: USDCAllow:GDIEKKIQ…. An unlimited limit maximizes exposure if the issuer is compromised or the asset is a lookalike.
    → Set trustline limits close to what you actually hold.
[INFO] (signers) Master key disabled (weight 0)
    Only the additional signer(s) can authorize transactions — a common multisig hardening pattern.
[INFO] (signers) 4 additional signer(s)
    Extra signers: GAUKFO2N… (w=1), GAXFRO4M… (w=1), GB73YPMX… (w=1), GC6ANHZD… (w=1). Total weight 4; thresholds low 2 / med 2 / high 2.
[INFO] (identity) Home domain: circle.com
    Verify the stellar.toml at this domain lists this account before trusting it (this tool does not fetch it).
[INFO] (activity) No security-relevant operations in the last 25
    No signer/threshold/flag changes, merges, or clawbacks in the scanned window.
```

In plain language: the USDC issuer runs a 2-of-4 multisig with the master
key disabled — good practice — and the scanner's only flags are the
revocable/mutable auth settings. Full captured outputs live in
[`examples/`](examples/).

## What it checks

| Category | Checks |
|---|---|
| Signers | Master weight vs low/med/high thresholds; master bypassing a multisig; one extra signer meeting med/high alone; locked account; payments/signer-changes impossible |
| Flags | Clawback enabled, auth required, auth revocable, auth immutable |
| Trustlines | Effectively-unlimited limits, unauthorized trustlines, held balances subject to clawback |
| Identity | Home domain present (stellar.toml anchor) |
| Activity (`--ops N`) | Recent `set_options`, account merges, clawbacks, trustline-flag changes |

Risk score: severity-weighted (critical 40 / high 25 / medium 12 / low 4)
with diminishing returns, graded CLEAN / LOW / MEDIUM / HIGH / CRITICAL.

## Tests

```bash
python3 tests/test_stellar_guard.py   # 11 tests, no network needed
```

## Status / honesty box

Working now, verified live 15 Dec 2026: Horizon account + operations
fetch (testnet + mainnet), all checks above, text + JSON reports, risk
score, web UI, 11 unit tests, real mainnet scan in `examples/`.

Not in this version (stated in every report's "could not verify"):
Soroban contract admin/upgradeability checks (needs Soroban RPC + XDR
decoding), stellar.toml fetching, and any claim about who controls extra
signers. Testnet verification artifact (17 Dec 2026): account GDGPFV6SXDGT5SPGX7UDQMRB2J42VHBMXC2TNQ5JPSBSX5RQAWXOULTF funded via Friendbot, tx e42093fb79725998a7c468169e8f8e5c24ffead793400ef91b4bbeab1241e753 (ledger 6291290). Live scan of that account with this tool: risk 8/100 (LOW) — full output in examples/testnet-scan.txt.

## License

MIT — see [LICENSE](LICENSE).
