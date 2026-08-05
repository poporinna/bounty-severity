# SeverityDesk

Evidence-verified vulnerability bounties on GenLayer.

SeverityDesk binds every report to a sponsor-created, sponsor-funded target. A
validator jury independently fetches immutable evidence, verifies that the
finding is real and inside the approved scope, and returns only a CVSS v3.1 base
metric vector. The contract computes the score and payout deterministically.

## Why this design is payout-safe

1. A sponsor calls `create_target` with an explicit scope, evidence policy, and
   attached GEN. Reports cannot target arbitrary text or an unfunded program.
2. A report supplies a target ID, a canonical claim digest, an HTTPS evidence
   URL, and the SHA-256 digest of the exact evidence bytes.
3. The `(target_id, claim_digest)` pair is a one-time nullifier. A second claim
   with the same canonical vulnerability identity is rejected.
4. GenLayer validators independently fetch the evidence, verify its SHA-256
   digest, and assess reproduction, scope, root cause, exploitability, and
   concrete impact.
5. The jury returns `accepted` plus the eight CVSS v3.1 base metrics. It does not
   return a trusted score or payout.
6. The contract derives the official CVSS v3.1 base score with deterministic
   fixed-point arithmetic and pays only from the bound target's pool.

Rejected reports enter the terminal `REJECTED` phase and cannot be classified or
paid.

## Claim and evidence commitments

`claim_digest` must be the SHA-256 of a sponsor-defined canonical vulnerability
identity. A recommended canonical form is:

```text
lowercase(target component)|lowercase(root cause)|lowercase(security impact)
```

`evidence_digest` must be the SHA-256 of the raw bytes returned by
`evidence_url`. Use immutable content-addressed storage or a pinned release URL;
mutable pages will fail verification when their bytes change.

Example:

```bash
python -c "import hashlib; print(hashlib.sha256(open('poc.txt','rb').read()).hexdigest())"
```

## Contract lifecycle

```text
create_target (payable)
  -> submit_report
  -> score (fetch evidence + consensus verification + deterministic CVSS)
  -> classify
  -> reward (bound target pool only)
```

Sponsor controls:

- `create_target(name, scope, evidence_policy)` - payable; creates target.
- `fund_target(target_id)` - payable; sponsor only.
- `set_target_active(target_id, active)` - sponsor only.

Researcher and settlement:

- `submit_report(target_id, claim_digest, evidence_url, evidence_digest, report)`
- `score(report_id)`
- `classify(report_id)`
- `reward(report_id)`

Views include `get_target`, `get_report`, `get_phase`, `get_vector`,
`get_score`, `get_reward_estimate`, `get_stats`, and `get_total_paid_out`.

## Architecture

```text
backend/bounty-severity.py   GenLayer Intelligent Contract
tests/                       GenLayer direct-mode security tests
frontend/                    React + Vite dashboard using genlayer-js
```

The GenVM dependency is pinned to:

```text
py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6
```

## Verify locally

```bash
genvm-lint check backend/bounty-severity.py --json
pytest -q
cd frontend
npm install
npm run build
```

## Deploy

Select the intended network and account, then deploy:

```bash
genlayer network set testnet-asimov
genlayer account use <account-name>
genlayer deploy --contract backend/bounty-severity.py
```

After a successful deployment, set `VITE_CONTRACT_ADDRESS` in
`frontend/.env`, rebuild the frontend, and deploy the static site.

## Live deployment

- **App**: https://poporinna.github.io/bounty-severity/

## License

MIT
