# HonestPool — The Pool That Can't Steal

**Parano1d BEYONDQUANTUM · Mining & Infrastructure track concept**
*Payouts split by proof, not by trust.*

> ⚠️ **LOCAL SIMULATION ONLY.** Nothing here touches a real chain, wallet, pool, or
> funds. No transaction is sent, signed for a network, or spent. Every receipt, balance,
> and screen is labelled simulation. Real enforcement depends on the Jan ABI3 spike below.

## The idea

Miners hand earnings to a pool operator and trust the split. Skimming, quietly changed
fees, and delayed payouts are hard to prove after the fact — and a miner's family has no
protected share if something happens to the miner.

The four existing Mining & Infrastructure rivals (PoolScope, LodeLine, Nakamoto1d,
ProofPulse) all **watch**: profitability intel, payout watchdog, decentralization radar,
node console. None of them **moves or protects the money**. HonestPool is a payout
splitter for existing pool payouts (honest MVP scope — not a full stratum pool):

1. At setup the **miner** signs a policy fixing the split — e.g. **70% miner / 20% family
   / 10% pool fee** (basis points, fee capped at 20% at setup, family payee must differ
   from miner payee).
2. Every payout routes through that policy. The operator's key alone cannot redirect a
   payee, change the fee, skim a unit, replay a round, or double-pay a receipt.
3. Every split — and every rejected attack — emits a **signed receipt** the miner or
   family can verify **offline**.
4. **Ghost-share proof (proof of omission):** every accepted share returns a signed,
   sequence-numbered share-ack; every payout receipt is hash-chained to the previous
   one and commits to a Merkle root of the acked shares it paid on. Silently dropping
   a miner's shares — the classic upstream pool theft — or deleting a payout receipt
   leaves a gap anyone can prove offline. Watchdogs can only suspect silence; here
   silence is evidence.
5. **Heartbeat reroute:** if the miner's heartbeat is silent past the policy grace, the
   miner portion automatically reroutes to the family wallet on later payouts. Family
   share and fee never change; the operator has no switch for this.
6. **Self-auditing payout math (v2):** every receipt also commits to a manifest root over
   (seq, miner, difficulty) for the whole paid window, the total reward, and both dust
   carries — anyone with the manifest recomputes gross + split offline
   (`verifyPayoutMath`). Present-but-unpaid shares and shaved gross fail recomputation
   even when the split itself looks perfect.
7. **Reward attestation (v2):** the claimed reward is bound to a block reference under a
   chain-data key distinct from operator/engine; each block pays once. Under-reporting
   "the block paid 10k" is rejected. Production replaces the attestation key with reading
   the real coinbase/block reward from Parano1d (Jan spike).
8. **Dust-carry escrow (v2):** fractional family/fee (and per-miner gross) entitlements
   accumulate in visible escrow instead of rounding away — splitting a payout into 100
   rounds of 1 unit still pays exactly 70/20/10.
9. **Timelocked rotation with family veto (v2):** the miner is not trapped forever, but a
   rotation that weakens the family (new family payee, lower family %, longer grace)
   needs the family co-signature and only applies after the policy timelock, during
   which the family can veto. Signed checkpoints (chain head + balances root) make
   tail-truncation and balance rewrites detectable.

Watchdogs report theft after it happens. HonestPool makes the theft invalid before it
happens — and the demo is adversarial: the operator tries to steal, live, and fails.

## Run it

```bash
npm test            # 57 tests, node --test, zero dependencies
npm run demo        # terminal adversarial demo
npm run build-ui    # rebuild public/index.html (core engine inlined, no deps)
# then open public/index.html in any browser (works from file://, cheap-phone friendly)
```

## What's built (this prototype)

| Piece | File | Notes |
|---|---|---|
| Policy + split engine | `src/core.js` | Miner-signed, frozen policy; largest-remainder split (exact conservation, <1 unit rounding error, deterministic dust); pure-JS SHA-256/HMAC so the *same* engine runs in Node tests and the browser dashboard |
| Share accounting | `src/core.js` (`ShareLedger`) | Difficulty-weighted PPLNS window; proportional, sybil-neutral (± dust), old shares slide out |
| Operator attacks | `src/core.js` (`HonestPool`) | Redirect, fee-change, skim, replay, double-pay, force-reroute, fake heartbeat — all rejected with signed rejection receipts, balances provably unchanged |
| Offline receipt verifier | `src/core.js`, `src/receipts-ed25519.js` | HMAC simulation verifier in core; real Ed25519 (public-key-only) verifier in Node showing the production shape; any tampered field fails |
| Chain adapter seam | `src/adapter.js` | `SimulatedAdapter` (working, labelled) + `Abi3Adapter` stub that throws `NOT_IMPLEMENTED` — never silently fakes |
| Completeness / ghost-share proof | `src/core.js` (`submitShare`, `verifyOmissionProof`, `verifyReceiptChain`, Merkle) | Signed sequenced share-acks (nonce single-use), hash-chained payout receipts, Merkle root of acked share window + ack-seq range in every receipt; omission and receipt-deletion provable offline |
| Self-auditing math + attestation + rotation | `src/core.js` (`verifyPayoutMath`, `createRewardAttestation`, `rotatePolicy`/`vetoRotation`, `checkpoint`/`verifyCheckpoint`, dust-carry) | Manifest-root recompute, block-bound reward, escrowed dust, family co-sign + timelock + veto, checkpoint anti-truncation |
| Miner dashboard | `public/index.html` | Single page, no dependencies: shares → split bar → balances, attack buttons (incl. rotation + under-report), heartbeat reroute demo, receipt verifier + tamper button |

## Adversarial table (all covered by tests)

| Operator attempt | Result | Rejection code |
|---|---|---|
| Redirect family share to operator wallet | ✋ Rejected | `REDIRECT_REJECTED_PAYEE_LOCKED_BY_POLICY` |
| Raise fee 10% → 90% (operator-signed) | ✋ Rejected | `FEE_CHANGE_REJECTED_NOT_MINER_SIGNED` |
| Skim 5,000 units into fee / shave total | ✋ Rejected | `SKIM_REJECTED_SPLIT_MISMATCH` |
| Replay a settled round / paid receipt | ✋ Rejected | `REPLAY_ROUND_ALREADY_SETTLED` / `REPLAY_REJECTED_RECEIPT_ALREADY_PAID` |
| Double-pay a receipt | ✋ Rejected | `DOUBLE_PAY_REJECTED_ALREADY_CREDITED` |
| Force heartbeat reroute by hand | ✋ Rejected | `REROUTE_IS_CLOCK_AND_POLICY_ONLY` |
| Fake miner heartbeat with operator key | ✋ Rejected | `HEARTBEAT_NOT_MINER_SIGNED` |
| Tamper a receipt (zero family share) | ❌ Verify fails | `RECEIPT_TAMPERED_HASH_MISMATCH` |
| Silently drop an acked share before paying | 👻 **Omission proven offline** | `OMISSION_PROVEN_ACKED_SHARE_MISSING_FROM_PAID_WINDOW` |
| Delete a payout receipt from the chain | ❌ Chain check fails | `CHAIN_GAP_DELETED_OR_REORDERED` / `CHAIN_DOES_NOT_START_AT_GENESIS` |
| Replay an acked share nonce | ✋ Rejected | `SHARE_REPLAY_NONCE_ALREADY_ACKED` |
| Forge shares in a victim's name (no miner signature) | ✋ Rejected | `SHARE_NOT_MINER_SIGNED` |
| Under-report block reward / replay a block | ✋ Rejected | `REWARD_ATTESTATION_MISMATCH` / `BLOCK_REF_ALREADY_PAID` |
| Present-but-unpaid share / shave gross, split perfect | ❌ Math fails offline | `GROSS_SHAVED_VS_MANIFEST` / `MANIFEST_ENTRY_SHAVED_VS_ACK` |
| Split payout into 1-unit rounds to starve family/fee | 💧 Dust escrow pays exact % | 100×1 unit = 70/20/10 |
| Rotate policy cutting family, no family co-sign | ✋ Rejected | `ROTATION_WEAKENS_FAMILY_NEEDS_FAMILY_COSIGN` |
| Delete newest receipts (tail truncation) | ❌ Checkpoint mismatch | `CHAIN_HEAD_MISMATCH_TAIL_TRUNCATED_OR_FORKED` |
| Backdate payout to dodge heartbeat reroute | ✋ Rejected | `CLOCK_ROLLBACK_REJECTED` |
| Negative-part / split-ignoring signed receipt | ❌ Verify fails | `NEGATIVE_OR_NONINTEGER_PART_*` / `PARTS_DO_NOT_MATCH_POLICY_SPLIT` |

## Self-analysis vs the four rivals (why this upgrade)

PoolScope (profitability intel), LodeLine (payout watchdog), Nakamoto1d
(decentralization radar), ProofPulse (node console) all **monitor**. HonestPool
already differed by enforcing the split — but honest self-audit found the split
receipt only proved the **claimed** gross was split correctly. Weaknesses found
and addressed: (1) **upstream silent theft** — operator drops shares before
accounting, or deletes a receipt; standalone receipts show no gap → fixed by the
ghost-share completeness chain above, the one feature no rival (and no prior
HonestPool version) had; (2) empty/invalid rounds burned their roundId forever →
rejected without settling; (3) fee payee could quietly equal the family payee,
policy nonce/createdAt unvalidated → validated; (4) stale/rolled-back heartbeat
timestamp could clear a reroute → rejected; (5) malformed receipts/proposals
could crash the verifier → guarded rejections. Still open, honestly: ack proves
operator *accepted* a share claim, not valid proof-of-work or a truthful block
reward; omission proof needs the operator to disclose the window hash list
(refusal is a red flag, not a proof) and yields dispute evidence, not automatic
repayment; heartbeat reroute is still a cliff (false-positive silence reroutes
until the miner heartbeats again); no policy rotation/exit path yet; HMAC
simulation keys remain forgeable by the verifier until ABI3/Ed25519 production
signing. Those are Jan-spike questions, not demo claims.

## Simulated vs real — honest ledger

**Real in this prototype:** the policy/accounting logic, split math and rounding,
attack-rejection rules, receipt canonicalisation + tamper evidence, Ed25519
public-key verification flow, PPLNS fairness properties. These are tested (57/57).

**Simulated, not real:** balances are an in-memory ledger; "signatures" in the core/UI
are HMAC with labelled simulation keys (a verifier holding the HMAC key could forge —
that's exactly why production needs asymmetric/ABI3 proofs, demonstrated separately
with Ed25519); payees are strings, not addresses; there is no stratum server, no pool
integration, no chain state, no pruning-survival proof, and the heartbeat clock is
advanced by hand in the demo. **A local rejection proves the rules, not that Parano1d
enforces them.** That proof is the spike.

## Jan kill gate (non-negotiable)

- **Jan 1–3 spike:** prove on Parano1d mainnet with tiny amounts that an ABI3 policy
  (1) splits miner/family/fee by fixed bps, (2) rejects operator redirect/skim/
  fee-change, (3) emits an offline-verifiable receipt. Fallback if multi-branch split
  is unsupported: sequential single-payee policies chained per payout, same guarantee.
- **Jan 4 kill gate:** if a skim attempt cannot be made to fail on mainnet by Jan 4
  (fallback included, 1 day max), HonestPool effort is **cut** and hours return to the
  flagship entry. No mock demo, no simulation presented as enforcement.
- If no live pool payout can be routed in-window, the demo uses real mainnet test
  payouts through the same policy with tiny amounts, disclosed as such.

## Tests

57 tests (`test/honestpool.test.js`, `node --test`, no npm dependencies): SHA-256/HMAC
known vectors; split conservation + rounding across policies/amounts; policy validation
(bps sum, fee cap, distinct family payee) and signature binding; accounting fairness
(proportionality, zero-share, sybil neutrality, PPLNS window slide); happy-path and
multi-miner payouts conserving every unit; all seven operator attacks rejected with
verifiable receipts and unchanged balances; heartbeat reroute engage/clear/within-grace;
receipt tamper evidence (HMAC + Ed25519, wrong-key failure); completeness (Merkle
inclusion, ack chain + nonce replay, omission proven / honest-window / lying-list /
forged-ack / outside-window, receipt-chain deletion + reorder); gap fixes (empty
round not settled, malformed-input guards, fee≠family payee, stale heartbeat);
adapter seam (simulation labelled, ABI3 stub throws incl. new methods); dashboard
artifact checks (simulation label, attack/verifier/ghost-share controls, zero
external dependencies); v2 adversarial (negative/split-ignoring receipts, dust
round-splitting exactness, share impersonation, pool-brick difficulty, __proto__
miner, clock rollback, manifest-math gross/difficulty shaving, reward
attestation under-report/block-replay, checkpoint tail-truncation, rotation
co-sign/timelock/veto, canonical collisions, key collisions/cross-pool replay).

## BEYONDQUANTUM disclosure (rules)
Parano1d Global Hackathon, Mining & Infrastructure track. Pre-existing
work disclosed: this local prototype was built in December 2026, before
the 1-14 Jan 2027 build period (86 passing tests including mining
bug-hunt vNext/vNext2, local simulation only, no mainnet integration yet).
January in-window work: ABI3 payout-split policy spike on tiny mainnet
amounts, live payout routing proof, demo and polish. No backdated
commits; commit dates are real. Distinct product from Paper NOID
(different user, problem and codebase), same solo builder, fully disclosed.
Project: https://hackathon.parano1d.org/projects/honestpool---the-pool-that-can-t-steal-975200ca
