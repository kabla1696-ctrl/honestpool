'use strict';
/* HonestPool simulation tests — node --test, zero dependencies. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  sha256Hex, hmacSha256Hex, createPolicy, verifyPolicySignature, validatePolicy,
  splitByWeights, splitPayout, ShareLedger, verifyReceipt, HonestPool,
  SimulatedAdapter, Abi3Adapter,
  generateEngineKeypair, signReceiptEd25519, verifyReceiptEd25519,
  signShareClaim, signReceipt,
} = require('../src/index.js');
const signedShare = (minerId, difficulty, shareNonce, now, key = 'sim-miner-key') => ({
  minerId, difficulty, shareNonce, now,
  minerSignature: signShareClaim({ minerId, difficulty, shareNonce }, key),
});

const ENGINE = 'sim-engine-key', OPERATOR = 'sim-operator-key';
function makePolicy(minerId = 'miner-rahim', bps = { miner: 7000, family: 2000, fee: 1000 }, key = 'sim-miner-key') {
  return createPolicy({
    minerId, minerPayee: minerId + '-wallet', familyPayee: minerId + '-family-wallet',
    feePayee: 'pool-fee-wallet', splitBps: bps,
    heartbeat: { graceMs: 60000, rerouteTo: 'family' },
    createdAt: 1700000000000, nonce: 'nonce-' + minerId,
  }, key);
}
function makePool() {
  const pool = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR, windowShares: 100 });
  pool.registerMiner(makePolicy(), 'sim-miner-key', 1000);
  return pool;
}
function seededPool() {
  const pool = makePool();
  for (let i = 0; i < 60; i++) pool.ledger.addShare('miner-rahim', 1, 1000 + i);
  return pool;
}
const balancesSnapshot = (pool) => JSON.stringify([...pool.balances.entries()].sort());

/* ---- crypto primitives ---- */
test('sha256 known vectors', () => {
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(sha256Hex('a'.repeat(1000000)),
    'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
});
test('hmac-sha256 RFC 4231 vector', () => {
  assert.equal(hmacSha256Hex('\x0b'.repeat(20), 'Hi There'),
    'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
});

/* ---- split math / rounding ---- */
test('split conserves total exactly for many amounts and policies', () => {
  const policies = [
    { miner: 7000, family: 2000, fee: 1000 },
    { miner: 3333, family: 3333, fee: 3334 },
    { miner: 9800, family: 100, fee: 100 },
    { miner: 0, family: 10000, fee: 0 },
    { miner: 1, family: 1, fee: 9998 },
  ];
  for (const bps of policies) {
    const p = makePolicy('m', bps.fee <= 2000 ? bps : { miner: 8000, family: 0, fee: 2000 });
    const use = bps.fee <= 2000 ? p : { splitBps: bps };
    for (const amt of [0, 1, 2, 3, 7, 10, 99, 100, 101, 999, 100000, 123456789, 9007199254740991 % 1000000007]) {
      const parts = splitPayout(amt, use);
      assert.equal(parts.miner + parts.family + parts.fee, amt, `bps=${JSON.stringify(bps)} amt=${amt}`);
      for (const k of ['miner', 'family', 'fee']) {
        const exact = amt * bps[k] / 10000;
        assert.ok(Math.abs(parts[k] - exact) < 1, `${k} within 1 unit of exact`);
        assert.ok(Number.isInteger(parts[k]) && parts[k] >= 0);
      }
    }
  }
});
test('split rounding is deterministic and dust goes to largest remainder', () => {
  const p = { splitBps: { miner: 3333, family: 3333, fee: 3334 } }; // raw math; a real policy caps fee at 2000
  // 100 units: exact 33.33/33.33/33.34 -> fee (largest remainder) gets dust
  assert.deepEqual(splitPayout(100, p), { miner: 33, family: 33, fee: 34 });
  assert.deepEqual(splitPayout(100, p), splitPayout(100, p));
  assert.deepEqual(splitPayout(1, makePolicy()), { miner: 1, family: 0, fee: 0 });
  assert.deepEqual(splitPayout(0, makePolicy()), { miner: 0, family: 0, fee: 0 });
});
test('split rejects negative / non-integer amounts', () => {
  assert.throws(() => splitByWeights(-1, { a: 1 }));
  assert.throws(() => splitByWeights(1.5, { a: 1 }));
  assert.throws(() => splitByWeights(10, { a: 0 }));
});

/* ---- policy validation / immutability ---- */
test('policy validation: bps sum, fee cap, distinct family payee', () => {
  assert.ok(validatePolicy({ minerId: 'm', minerPayee: 'a', familyPayee: 'b', feePayee: 'c',
    splitBps: { miner: 7000, family: 2000, fee: 999 }, heartbeat: { graceMs: 1, rerouteTo: 'family' } })
    .some(e => e.includes('sum to exactly 10000')));
  assert.throws(() => makePolicy('m', { miner: 5000, family: 2000, fee: 3000 }), /fee cap/);
  assert.throws(() => createPolicy({ minerId: 'm', minerPayee: 'same', familyPayee: 'same', feePayee: 'c',
    splitBps: { miner: 7000, family: 2000, fee: 1000 }, heartbeat: { graceMs: 1, rerouteTo: 'family' },
    createdAt: 0, nonce: 'n' }, 'k'), /must differ/);
});
test('policy is frozen and miner signature binds every field', () => {
  const p = makePolicy();
  assert.ok(Object.isFrozen(p) && Object.isFrozen(p.splitBps));
  assert.deepEqual(verifyPolicySignature(p, 'sim-miner-key'), { ok: true });
  assert.equal(verifyPolicySignature(p, OPERATOR).ok, false);
  const tampered = { ...p, familyPayee: 'operator-wallet' };
  assert.equal(verifyPolicySignature(tampered, 'sim-miner-key').reason, 'POLICY_HASH_MISMATCH');
  const tamperedBps = { ...p, splitBps: { miner: 1000, family: 0, fee: 9000 } };
  assert.equal(verifyPolicySignature(tamperedBps, 'sim-miner-key').ok, false);
});

/* ---- share accounting fairness ---- */
test('accounting: payout proportional to difficulty-weighted shares', () => {
  const l = new ShareLedger(1000);
  for (let i = 0; i < 75; i++) l.addShare('a', 1, i);
  for (let i = 0; i < 25; i++) l.addShare('b', 1, i);
  assert.deepEqual(l.expectedPayouts(10000), { a: 7500, b: 2500 });
  const l2 = new ShareLedger(1000);
  l2.addShare('a', 3, 0); l2.addShare('b', 1, 0); // difficulty weights
  assert.deepEqual(l2.expectedPayouts(10000), { a: 7500, b: 2500 });
});
test('accounting: zero shares = zero payout; totals conserved with dust', () => {
  const l = new ShareLedger(1000);
  l.addShare('a', 1, 0); l.addShare('b', 1, 0); l.addShare('c', 1, 0);
  const out = l.expectedPayouts(100);
  assert.equal(out.a + out.b + out.c, 100);
  assert.equal(l.expectedPayouts(100).ghost, undefined);
  assert.deepEqual(new ShareLedger(10).expectedPayouts(100), {});
});
test('accounting: sybil split does not create money (same total ± dust)', () => {
  const one = new ShareLedger(1000), many = new ShareLedger(1000);
  for (let i = 0; i < 100; i++) { one.addShare('solo', 1, i); many.addShare('sybil-' + (i % 10), 1, i); }
  one.addShare('other', 100, 0); many.addShare('other', 100, 0);
  const a = one.expectedPayouts(99991), b = many.expectedPayouts(99991);
  const sybilTotal = Object.entries(b).filter(([k]) => k.startsWith('sybil')).reduce((s, [, v]) => s + v, 0);
  assert.ok(Math.abs(sybilTotal - a.solo) <= 10, 'only rounding dust may differ');
  assert.equal(Object.values(b).reduce((s, v) => s + v, 0), 99991);
});
test('accounting: PPLNS window slides — old shares stop earning', () => {
  const l = new ShareLedger(10);
  for (let i = 0; i < 10; i++) l.addShare('early', 1, i);
  for (let i = 0; i < 10; i++) l.addShare('late', 1, 100 + i);
  assert.deepEqual(l.expectedPayouts(1000), { late: 1000 });
});

/* ---- happy path payout ---- */
test('distribute: reward -> shares -> policy split -> balances + receipts', () => {
  const pool = seededPool();
  const r = pool.distributeRound({ roundId: 'round-1', rewardUnits: 100000, now: 2000 });
  assert.equal(r.ok, true);
  assert.equal(pool.balanceOf('miner-rahim-wallet'), 70000);
  assert.equal(pool.balanceOf('miner-rahim-family-wallet'), 20000);
  assert.equal(pool.balanceOf('pool-fee-wallet'), 10000);
  assert.equal(r.receipts.length, 1);
  assert.deepEqual(verifyReceipt(r.receipts[0], ENGINE), { ok: true, receiptId: r.receipts[0].receiptId });
  assert.equal(r.receipts[0].simulation, true);
});
test('distribute: multi-miner round conserves every unit', () => {
  const pool = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR, windowShares: 1000 });
  pool.registerMiner(makePolicy('miner-a', { miner: 7000, family: 2000, fee: 1000 }, 'key-a'), 'key-a', 0);
  pool.registerMiner(makePolicy('miner-b', { miner: 6000, family: 3500, fee: 500 }, 'key-b'), 'key-b', 0);
  for (let i = 0; i < 30; i++) pool.ledger.addShare('miner-a', 2, i);
  for (let i = 0; i < 40; i++) pool.ledger.addShare('miner-b', 1, i);
  const r = pool.distributeRound({ roundId: 'r', rewardUnits: 99999, now: 100 });
  assert.equal(r.ok, true);
  const total = [...pool.balances.values()].reduce((a, b) => a + b, 0);
  assert.equal(total, 99999);
  for (const rc of r.receipts) assert.equal(verifyReceipt(rc, ENGINE).ok, true);
});
test('distribute: shares from unregistered miner rejected, nothing credited', () => {
  const pool = makePool();
  pool.ledger.addShare('ghost-miner', 10, 0);
  const before = balancesSnapshot(pool);
  const r = pool.distributeRound({ roundId: 'r', rewardUnits: 1000, now: 1000 });
  assert.equal(r.ok, false); assert.equal(r.code, 'SHARES_FROM_UNREGISTERED_MINER');
  assert.equal(balancesSnapshot(pool), before);
});

/* ---- operator attacks: all rejected, signed, state untouched ---- */
function assertAttackRejected(pool, result, code) {
  assert.equal(result.ok, false);
  assert.equal(result.code, code);
  assert.equal(result.receipt.kind, 'rejection');
  assert.equal(verifyReceipt(result.receipt, ENGINE).ok, true, 'rejection receipt must verify offline');
}
test('ATTACK redirect family payee -> rejected, balances unchanged', () => {
  const pool = seededPool();
  pool.distributeRound({ roundId: 'r1', rewardUnits: 50000, now: 2000 });
  const before = balancesSnapshot(pool);
  assertAttackRejected(pool,
    pool.attemptRedirect({ minerId: 'miner-rahim', newFamilyPayee: 'operator-wallet', now: 3000 }),
    'REDIRECT_REJECTED_PAYEE_LOCKED_BY_POLICY');
  assert.equal(balancesSnapshot(pool), before);
  assert.equal(pool.miners.get('miner-rahim').policy.familyPayee, 'miner-rahim-family-wallet');
});
test('ATTACK fee-change with operator signature -> rejected', () => {
  const pool = seededPool();
  const before = balancesSnapshot(pool);
  const operatorSig = hmacSha256Hex(OPERATOR, 'honestpool-policy:whatever');
  assertAttackRejected(pool,
    pool.attemptFeeChange({ minerId: 'miner-rahim', newSplitBps: { miner: 1000, family: 0, fee: 9000 },
      presentedSignature: operatorSig, now: 3000 }),
    'FEE_CHANGE_REJECTED_NOT_MINER_SIGNED');
  assert.deepEqual({ ...pool.miners.get('miner-rahim').policy.splitBps }, { miner: 7000, family: 2000, fee: 1000 });
  assert.equal(balancesSnapshot(pool), before);
});
test('ATTACK skim (fee inflated / total shaved) -> rejected', () => {
  const pool = seededPool();
  const before = balancesSnapshot(pool);
  assertAttackRejected(pool,
    pool.attemptSkim({ minerId: 'miner-rahim', grossUnits: 100000,
      proposedParts: { miner: 65000, family: 20000, fee: 15000 }, now: 3000 }),
    'SKIM_REJECTED_SPLIT_MISMATCH');
  assertAttackRejected(pool,
    pool.attemptSkim({ minerId: 'miner-rahim', grossUnits: 100000,
      proposedParts: { miner: 70000, family: 20000, fee: 9000 }, now: 3001 }), // 1000 quietly kept
    'SKIM_REJECTED_SPLIT_MISMATCH');
  assert.equal(balancesSnapshot(pool), before);
});
test('ATTACK replay settled round + replay paid receipt -> rejected', () => {
  const pool = seededPool();
  const r = pool.distributeRound({ roundId: 'r1', rewardUnits: 50000, now: 2000 });
  const before = balancesSnapshot(pool);
  assertAttackRejected(pool, pool.distributeRound({ roundId: 'r1', rewardUnits: 50000, now: 3000 }),
    'REPLAY_ROUND_ALREADY_SETTLED');
  assertAttackRejected(pool, pool.attemptReplay({ receipt: r.receipts[0], now: 3001 }),
    'REPLAY_REJECTED_RECEIPT_ALREADY_PAID');
  assert.equal(balancesSnapshot(pool), before);
});
test('ATTACK double-pay same receipt -> rejected, credited exactly once', () => {
  const pool = seededPool();
  const r = pool.distributeRound({ roundId: 'r1', rewardUnits: 50000, now: 2000 });
  const before = balancesSnapshot(pool);
  assertAttackRejected(pool, pool.attemptDoublePay({ receipt: r.receipts[0], now: 3000 }),
    'DOUBLE_PAY_REJECTED_ALREADY_CREDITED');
  assert.equal(balancesSnapshot(pool), before);
  assert.equal(pool.balanceOf('miner-rahim-family-wallet'), 10000);
});
test('ATTACK force heartbeat reroute / fake heartbeat -> rejected', () => {
  const pool = seededPool();
  assertAttackRejected(pool, pool.attemptForceReroute({ minerId: 'miner-rahim', now: 3000 }),
    'REROUTE_IS_CLOCK_AND_POLICY_ONLY');
  assertAttackRejected(pool, pool.heartbeat('miner-rahim', OPERATOR, 3000),
    'HEARTBEAT_NOT_MINER_SIGNED');
  assert.equal(pool.miners.get('miner-rahim').rerouted, false);
});

/* ---- heartbeat reroute demo ---- */
test('heartbeat: silence past grace reroutes miner portion to family, conserved', () => {
  const pool = seededPool(); // registered at t=1000, grace 60000
  pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000 });
  assert.equal(pool.balanceOf('miner-rahim-wallet'), 70000);
  const events = pool.tick(1000 + 60001);
  assert.equal(events.length, 1);
  assert.equal(events[0].type, 'HEARTBEAT_REROUTE_ENGAGED');
  const r2 = pool.distributeRound({ roundId: 'r2', rewardUnits: 100000, now: 1000 + 61000 });
  assert.equal(r2.receipts[0].rerouted, true);
  assert.equal(r2.receipts[0].parts.miner.units, 0);
  assert.equal(r2.receipts[0].parts.family.units, 90000); // 20% family + 70% rerouted
  assert.equal(r2.receipts[0].parts.fee.units, 10000);    // fee never grows
  assert.equal(pool.balanceOf('miner-rahim-wallet'), 70000);          // unchanged
  assert.equal(pool.balanceOf('miner-rahim-family-wallet'), 110000);  // 20k + 90k
  assert.equal(verifyReceipt(r2.receipts[0], ENGINE).ok, true);
});
test('heartbeat: miner heartbeat clears reroute for next payout', () => {
  const pool = seededPool();
  pool.tick(1000 + 60001);
  assert.equal(pool.miners.get('miner-rahim').rerouted, true);
  const hb = pool.heartbeat('miner-rahim', 'sim-miner-key', 70000);
  assert.deepEqual(hb, { ok: true, minerId: 'miner-rahim', rerouteCleared: true });
  const r = pool.distributeRound({ roundId: 'r', rewardUnits: 100000, now: 71000 });
  assert.equal(r.receipts[0].rerouted, false);
  assert.equal(pool.balanceOf('miner-rahim-wallet'), 70000);
});
test('heartbeat: silence within grace does not reroute', () => {
  const pool = seededPool();
  assert.deepEqual(pool.tick(1000 + 60000), []);
  const r = pool.distributeRound({ roundId: 'r', rewardUnits: 10000, now: 1000 + 60000 });
  assert.equal(r.receipts[0].rerouted, false);
});

/* ---- receipt verifier: tamper evidence ---- */
test('receipt verifier: any tampered field fails', () => {
  const pool = seededPool();
  const rc = pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000 }).receipts[0];
  assert.equal(verifyReceipt(rc, ENGINE).ok, true);
  const tamper = (fn) => { const c = JSON.parse(JSON.stringify(rc)); fn(c); return verifyReceipt(c, ENGINE); };
  assert.equal(tamper(c => { c.parts.family.units = 0; c.parts.fee.units += 20000; }).ok, false);
  assert.equal(tamper(c => { c.parts.family.payee = 'operator-wallet'; }).reason, 'RECEIPT_TAMPERED_HASH_MISMATCH');
  assert.equal(tamper(c => { c.grossUnits = 1; }).ok, false);
  assert.equal(tamper(c => { c.splitBps.fee = 9000; }).ok, false);
  assert.equal(tamper(c => { c.rerouted = true; }).ok, false);
  assert.equal(verifyReceipt(rc, OPERATOR).reason, 'SIGNATURE_INVALID');
  assert.equal(verifyReceipt(null, ENGINE).ok, false);
  assert.equal(verifyReceipt({}, ENGINE).ok, false);
});
test('ed25519 receipts verify with public key only; tamper + wrong key fail', () => {
  const { publicKeyPem, privateKeyPem } = generateEngineKeypair();
  const rc = signReceiptEd25519({ kind: 'payout', roundId: 'r1', minerId: 'm', grossUnits: 1000,
    parts: { miner: { payee: 'a', units: 700 }, family: { payee: 'b', units: 200 }, fee: { payee: 'c', units: 100 } } },
    privateKeyPem);
  assert.equal(verifyReceiptEd25519(rc, publicKeyPem).ok, true);
  const tampered = JSON.parse(JSON.stringify(rc)); tampered.parts.family.units = 0;
  assert.equal(verifyReceiptEd25519(tampered, publicKeyPem).ok, false);
  const other = generateEngineKeypair();
  assert.equal(verifyReceiptEd25519(rc, other.publicKeyPem).reason, 'SIGNATURE_INVALID');
});

/* ---- adapter seam ---- */
test('SimulatedAdapter works and labels itself simulation', async () => {
  const a = new SimulatedAdapter({ engineSimKey: ENGINE, operatorSimKey: OPERATOR });
  assert.equal(a.simulation, true);
  const reg = await a.registerPolicy(makePolicy(), 'sim-miner-key', 0);
  assert.equal(reg.simulation, true); assert.equal(reg.txRef, null);
  a.pool.ledger.addShare('miner-rahim', 1, 0);
  const pay = await a.submitPayout({ roundId: 'r', rewardUnits: 10000, now: 10 });
  assert.equal(pay.ok, true); assert.equal(pay.simulation, true);
  assert.deepEqual(await a.getBalances(['miner-rahim-family-wallet']), { 'miner-rahim-family-wallet': 2000 });
});
test('Abi3Adapter stub throws NOT_IMPLEMENTED with kill-gate text, never fakes', async () => {
  const a = new Abi3Adapter();
  assert.equal(a.simulation, false);
  await assert.rejects(() => a.submitPayout({}), /NOT_IMPLEMENTED.*Jan 4/s);
  await assert.rejects(() => a.registerPolicy(), /NOT_IMPLEMENTED/);
});

/* ---- UI artifact ---- */
test('dashboard HTML exists, is simulation-labelled, has attack + verifier UI', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  assert.match(html, /SIMULATION/);
  assert.match(html, /no real chain/i);
  for (const id of ['btn-redirect', 'btn-fee', 'btn-skim', 'btn-replay', 'btn-double',
                    'btn-heartbeat', 'btn-reroute', 'btn-verify', 'btn-tamper', 'btn-payout'])
    assert.ok(html.includes(id), 'missing UI control ' + id);
  assert.ok(!/<script[^>]+src=/.test(html), 'no external scripts (no deps)');
  assert.ok(!/<link[^>]+href="http/.test(html), 'no external stylesheets (no deps)');
});

/* ---- completeness: ghost-share proof of omission (wow) ---- */
const { merkleRoot, merkleProof, verifyMerkleProof, verifyReceiptChain, verifyOmissionProof } =
  require('../src/index.js');
function ackedPool(n = 10) {
  const pool = makePool(); const acks = [];
  for (let i = 0; i < n; i++)
    acks.push(pool.submitShare(signedShare('miner-rahim', 1, 's-' + i, 1000 + i)).ack);
  return { pool, acks };
}
test('merkle: inclusion proof verifies, tampered leaf/sibling/root fail', () => {
  const leaves = Array.from({ length: 9 }, (_, i) => sha256Hex('leaf-' + i));
  const root = merkleRoot(leaves);
  for (const i of [0, 4, 8])
    assert.equal(verifyMerkleProof(leaves[i], merkleProof(leaves, i), root), true);
  assert.equal(verifyMerkleProof(sha256Hex('forged'), merkleProof(leaves, 4), root), false);
  const bad = merkleProof(leaves, 4); bad[0] = { ...bad[0], sibling: sha256Hex('x') };
  assert.equal(verifyMerkleProof(leaves[4], bad, root), false);
  assert.notEqual(merkleRoot([]), merkleRoot(leaves));
  assert.throws(() => merkleProof(leaves, 9));
});
test('share-ack: signed, sequenced, hash-chained; replay nonce + unknown miner rejected', () => {
  const { pool, acks } = ackedPool(3);
  assert.deepEqual(acks.map(a => a.seq), [1, 2, 3]);
  assert.equal(acks[0].prevAckId, 'GENESIS');
  assert.equal(acks[1].prevAckId, acks[0].receiptId);
  for (const a of acks) assert.equal(verifyReceipt(a, ENGINE).ok, true);
  assertAttackRejected(pool,
    pool.submitShare(signedShare('miner-rahim', 1, 's-0', 2000)),
    'SHARE_REPLAY_NONCE_ALREADY_ACKED');
  assertAttackRejected(pool,
    pool.submitShare(signedShare('ghost', 1, 'x', 2000)), 'UNKNOWN_MINER');
  assertAttackRejected(pool,
    pool.submitShare(signedShare('miner-rahim', 0, 'y', 2000)), 'INVALID_SHARE');
  assert.equal(pool.shareAcks.length, 3);
});
test('payout receipt commits to acked share window (root, seq range, chain link)', () => {
  const { pool } = ackedPool(10);
  const rc = pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000 }).receipts[0];
  assert.equal(rc.completeness.ackedSharesInWindow, 10);
  assert.equal(rc.completeness.unackedSharesInWindow, 0);
  assert.equal(rc.completeness.ackSeqFrom, 1); assert.equal(rc.completeness.ackSeqTo, 10);
  assert.equal(rc.completeness.shareWindowRoot, merkleRoot(pool.windowShareHashes()));
  assert.equal(rc.completeness.receiptSeq, 1);
  assert.equal(rc.completeness.prevReceiptId, 'GENESIS');
  assert.equal(verifyReceipt(rc, ENGINE).ok, true);
});
test('GHOST SHARE: silently dropped acked share is proven omitted offline', () => {
  const { pool, acks } = ackedPool(10);
  const dropped = acks[3];
  // Operator cheat OUTSIDE the engine: drop the share, then pay the rest.
  pool.ledger.shares = pool.ledger.shares.filter(e => e.ackId !== dropped.receiptId);
  const rc = pool.distributeRound({ roundId: 'r1', rewardUnits: 90000, now: 2000 }).receipts[0];
  const v = verifyOmissionProof(
    { ack: dropped, payoutReceipt: rc, windowShareHashes: pool.windowShareHashes() }, ENGINE);
  assert.equal(v.ok, true);
  assert.equal(v.code, 'OMISSION_PROVEN_ACKED_SHARE_MISSING_FROM_PAID_WINDOW');
  assert.equal(v.ackSeq, 4); assert.equal(v.minerId, 'miner-rahim');
});
test('omission proof: honest window, lying list, forged ack, outside-window all fail', () => {
  const { pool, acks } = ackedPool(10);
  const rc = pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000 }).receipts[0];
  const hashes = pool.windowShareHashes();
  assert.equal(verifyOmissionProof({ ack: acks[3], payoutReceipt: rc, windowShareHashes: hashes }, ENGINE)
    .reason, 'SHARE_PRESENT_NOT_OMITTED');
  assert.equal(verifyOmissionProof({ ack: acks[3], payoutReceipt: rc, windowShareHashes: hashes.slice(1) }, ENGINE)
    .reason, 'WINDOW_LIST_DOES_NOT_MATCH_RECEIPT_ROOT');
  const forged = JSON.parse(JSON.stringify(acks[3])); forged.seq = 99;
  assert.match(verifyOmissionProof({ ack: forged, payoutReceipt: rc, windowShareHashes: hashes }, ENGINE)
    .reason, /^ACK_INVALID/);
  const later = pool.submitShare(signedShare('miner-rahim', 1, 'late', 3000)).ack;
  assert.equal(verifyOmissionProof({ ack: later, payoutReceipt: rc, windowShareHashes: hashes }, ENGINE)
    .reason, 'ACK_OUTSIDE_COMMITTED_WINDOW');
});
test('receipt chain: deletion and reorder are detected, intact chain verifies', () => {
  const { pool } = ackedPool(10);
  pool.distributeRound({ roundId: 'r1', rewardUnits: 10000, now: 2000 });
  pool.distributeRound({ roundId: 'r2', rewardUnits: 10000, now: 3000 });
  pool.distributeRound({ roundId: 'r3', rewardUnits: 10000, now: 4000 });
  assert.deepEqual(verifyReceiptChain(pool.receipts, ENGINE),
    { ok: true, count: 3, headReceiptId: pool.receipts[2].receiptId });
  assert.equal(verifyReceiptChain(pool.receipts.slice(1), ENGINE).reason,
    'CHAIN_DOES_NOT_START_AT_GENESIS');
  const holed = [pool.receipts[0], pool.receipts[2]];
  const gap = verifyReceiptChain(holed, ENGINE);
  assert.equal(gap.reason, 'CHAIN_GAP_DELETED_OR_REORDERED');
  assert.equal(gap.expectedSeq, 2); assert.equal(gap.foundSeq, 3);
  assert.equal(verifyReceiptChain([pool.receipts[1], pool.receipts[0], pool.receipts[2]], ENGINE).ok, false);
  assert.equal(verifyReceiptChain([], ENGINE).reason, 'EMPTY_CHAIN');
});

/* ---- top-gap fixes ---- */
test('empty/invalid round is rejected WITHOUT settling, same roundId then succeeds', () => {
  const pool = makePool();
  assertAttackRejected(pool, pool.distributeRound({ roundId: 'r1', rewardUnits: 1000, now: 1000 }),
    'NO_SHARES_IN_WINDOW_ROUND_NOT_SETTLED');
  assertAttackRejected(pool, pool.distributeRound({ roundId: 'r1', rewardUnits: -5, now: 1000 }),
    'INVALID_REWARD_UNITS');
  pool.submitShare(signedShare('miner-rahim', 1, 'a', 1001));
  assert.equal(pool.distributeRound({ roundId: 'r1', rewardUnits: 1000, now: 1002 }).ok, true);
});
test('malformed receipt / skim proposal rejected, never crashes verifier', () => {
  const { pool } = ackedPool(2);
  const rc = pool.distributeRound({ roundId: 'r1', rewardUnits: 1000, now: 2000 }).receipts[0];
  const broken = JSON.parse(JSON.stringify(rc)); delete broken.parts;
  assert.equal(verifyReceipt(broken, ENGINE).ok, false);
  assertAttackRejected(pool, pool.attemptSkim({ minerId: 'miner-rahim', grossUnits: 1000, now: 3000 }),
    'SKIM_REJECTED_MALFORMED_PROPOSAL');
  assert.throws(() => splitByWeights(10, { a: -1, b: 2 }), /non-negative/);
});
test('policy: fee payee cannot be family payee; nonce/createdAt required', () => {
  assert.throws(() => createPolicy({ minerId: 'm', minerPayee: 'a', familyPayee: 'fam', feePayee: 'fam',
    splitBps: { miner: 7000, family: 2000, fee: 1000 }, heartbeat: { graceMs: 1, rerouteTo: 'family' },
    createdAt: 0, nonce: 'n' }, 'k'), /feePayee and familyPayee must differ/);
  assert.ok(validatePolicy({ minerId: 'm', minerPayee: 'a', familyPayee: 'b', feePayee: 'c',
    splitBps: { miner: 7000, family: 2000, fee: 1000 }, heartbeat: { graceMs: 1, rerouteTo: 'family' } })
    .some(e => e.includes('nonce')));
});
test('heartbeat: rolled-back timestamp cannot clear reroute (monotonic clock)', () => {
  const pool = seededPool();
  pool.tick(1000 + 60001);
  assert.equal(pool.miners.get('miner-rahim').rerouted, true);
  assertAttackRejected(pool, pool.heartbeat('miner-rahim', 'sim-miner-key', 1000),
    'CLOCK_ROLLBACK_REJECTED');
  assert.equal(pool.miners.get('miner-rahim').rerouted, true);
});
test('adapter: submitShare + chain/omission verify; ABI3 stub throws for new methods', async () => {
  const a = new SimulatedAdapter({ engineSimKey: ENGINE, operatorSimKey: OPERATOR });
  await a.registerPolicy(makePolicy(), 'sim-miner-key', 0);
  const ack = await a.submitShare(signedShare('miner-rahim', 1, 'z', 1));
  assert.equal(ack.ok, true); assert.equal(ack.simulation, true);
  const pay = await a.submitPayout({ roundId: 'r', rewardUnits: 1000, now: 10 });
  assert.equal((await a.verifyChainOffline(pay.receipts, ENGINE)).ok, true);
  assert.equal((await a.verifyOmissionOffline(
    { ack: ack.ack, payoutReceipt: pay.receipts[0], windowShareHashes: a.pool.windowShareHashes() },
    ENGINE)).reason, 'SHARE_PRESENT_NOT_OMITTED');
  const stub = new Abi3Adapter();
  await assert.rejects(() => stub.submitShare({}), /NOT_IMPLEMENTED/);
  await assert.rejects(() => stub.verifyOmissionOffline({}, 'k'), /NOT_IMPLEMENTED/);
});
test('dashboard HTML has ghost-share proof controls', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  for (const id of ['btn-omit', 'btn-delete-receipt', 'ghost-log'])
    assert.ok(html.includes(id), 'missing UI control ' + id);
  assert.match(html, /Ghost-share proof/);
  assert.match(html, /OMISSION_PROVEN|verifyOmissionProof/);
});

/* ---- v2 adversarial iteration ---- */
const { splitWithCarry, verifyPayoutMath, verifyCheckpoint, verifyAckChain,
  createRewardAttestation, canonical, manifestRoot } = require('../src/index.js');

test('v2 verifier: negative parts / split-ignoring signed receipts fail; Ed25519 malformed no crash', () => {
  const neg = signReceipt({ kind: 'payout', grossUnits: 1000, splitBps: { miner: 7000, family: 2000, fee: 1000 },
    parts: { miner: { payee: 'a', units: -500 }, family: { payee: 'b', units: 1400 }, fee: { payee: 'c', units: 100 } } }, ENGINE);
  assert.equal(verifyReceipt(neg, ENGINE).ok, false);
  const skimmed = signReceipt({ kind: 'payout', grossUnits: 1000, splitBps: { miner: 7000, family: 2000, fee: 1000 },
    parts: { miner: { payee: 'a', units: 100 }, family: { payee: 'b', units: 0 }, fee: { payee: 'c', units: 900 } } }, ENGINE);
  assert.equal(verifyReceipt(skimmed, ENGINE).reason, 'PARTS_DO_NOT_MATCH_POLICY_SPLIT');
  const kp = generateEngineKeypair();
  const broken = signReceiptEd25519({ kind: 'payout', grossUnits: 1 }, kp.privateKeyPem);
  assert.equal(verifyReceiptEd25519(broken, kp.publicKeyPem).ok, false);
});

test('v2 dust-carry: 100 rounds of 1 unit pay exactly 70/20/10 (round-splitting starvation fixed)', () => {
  const pool = seededPool();
  for (let i = 0; i < 100; i++)
    assert.equal(pool.distributeRound({ roundId: 'd' + i, rewardUnits: 1, now: 2000 + i }).ok, true);
  assert.equal(pool.balanceOf('miner-rahim-wallet'), 70);
  assert.equal(pool.balanceOf('miner-rahim-family-wallet'), 20);
  assert.equal(pool.balanceOf('pool-fee-wallet'), 10);
  assert.equal(pool.balanceOf('dust-escrow:miner-rahim'), 0);
  assert.equal(pool.balanceOf('gross-dust-escrow'), 0);
});

test('v2 gross dust-carry: two equal miners, 100 rounds of 1 unit, gross 50/50', () => {
  const pool = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR, windowShares: 100 });
  pool.registerMiner(makePolicy('miner-a', { miner: 7000, family: 2000, fee: 1000 }, 'key-a'), 'key-a', 1000);
  pool.registerMiner(makePolicy('miner-b', { miner: 7000, family: 2000, fee: 1000 }, 'key-b'), 'key-b', 1000);
  pool.ledger.addShare('miner-a', 1, 1000); pool.ledger.addShare('miner-b', 1, 1000);
  const grossByMiner = { 'miner-a': 0, 'miner-b': 0 };
  for (let i = 0; i < 100; i++) {
    const r = pool.distributeRound({ roundId: 'g' + i, rewardUnits: 1, now: 2000 + i });
    assert.equal(r.ok, true);
    for (const rc of r.receipts) grossByMiner[rc.minerId] += rc.grossUnits;
  }
  assert.deepEqual(grossByMiner, { 'miner-a': 50, 'miner-b': 50 });
  assert.equal([...pool.balances.values()].reduce((a, b) => a + b, 0), 100);
});

test('v2 shares: operator cannot forge shares in victim name; huge difficulty cannot brick pool', () => {
  const pool = makePool();
  assertAttackRejected(pool, pool.submitShare({ minerId: 'miner-rahim', difficulty: 1000000, shareNonce: 'evil', now: 2000 }),
    'SHARE_NOT_MINER_SIGNED');
  assertAttackRejected(pool, pool.submitShare(signedShare('miner-rahim', 1, 'evil2', 2000, OPERATOR)),
    'SHARE_NOT_MINER_SIGNED');
  assertAttackRejected(pool, pool.submitShare(signedShare('miner-rahim', 1e308, 'huge', 2000)),
    'INVALID_SHARE');
  assert.equal(pool.submitShare(signedShare('miner-rahim', 1, 'good', 2001)).ok, true);
  assert.equal(pool.distributeRound({ roundId: 'r', rewardUnits: 10000, now: 2002 }).ok, true);
});

test('v2 accounting: miner named __proto__ is paid, not vanished/polluting', () => {
  const pool = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR, windowShares: 100 });
  pool.registerMiner(makePolicy('__proto__', { miner: 7000, family: 2000, fee: 1000 }, 'key-p'), 'key-p', 1000);
  pool.ledger.addShare('__proto__', 1, 1000);
  assert.equal(Object.prototype.hasOwnProperty.call(pool.ledger.weights(), '__proto__'), true);
  const r = pool.distributeRound({ roundId: 'r', rewardUnits: 10000, now: 2000 });
  assert.equal(r.ok, true);
  assert.equal(pool.balanceOf('__proto__-wallet'), 7000);
  assert.equal({}.polluted, undefined);
});

test('v2 clock: backdated payout cannot dodge reroute; heartbeat cannot jump clock', () => {
  const pool = seededPool();
  pool.tick(1000 + 61000);
  assertAttackRejected(pool, pool.distributeRound({ roundId: 'r', rewardUnits: 10000, now: 2000 }),
    'CLOCK_ROLLBACK_REJECTED');
  const pool2 = seededPool();
  assertAttackRejected(pool2, pool2.heartbeat('miner-rahim', 'sim-miner-key', 1000 + 10 * 60000),
    'HEARTBEAT_TIMESTAMP_TOO_FAR_AHEAD');
});

test('v2 payout math: honest multi-miner round recomputes from manifest offline', () => {
  const pool = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR, windowShares: 1000 });
  const pa = makePolicy('miner-a', { miner: 7000, family: 2000, fee: 1000 }, 'key-a');
  const pb = makePolicy('miner-b', { miner: 6000, family: 3500, fee: 500 }, 'key-b');
  pool.registerMiner(pa, 'key-a', 1000); pool.registerMiner(pb, 'key-b', 1000);
  for (let i = 0; i < 30; i++) pool.submitShare(signedShare('miner-a', 2, 'a' + i, 1000 + i, 'key-a'));
  for (let i = 0; i < 40; i++) pool.submitShare(signedShare('miner-b', 1, 'b' + i, 2000 + i, 'key-b'));
  const r = pool.distributeRound({ roundId: 'r', rewardUnits: 99999, now: 3000 });
  assert.equal(r.ok, true);
  for (const rc of r.receipts) {
    const v = verifyPayoutMath({ receipt: rc, manifest: r.manifest,
      policy: rc.minerId === 'miner-a' ? pa : pb,
      grossCarryIns: { 'miner-a': 0, 'miner-b': 0 } }, ENGINE);
    assert.equal(v.ok, true, JSON.stringify(v));
  }
});

test('v2 payout math: present-but-unpaid (gross shaved, split perfect) is caught', () => {
  const { pool } = ackedPool(10);
  const policy = pool.miners.get('miner-rahim').policy;
  const r = pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000 });
  const rc = r.receipts[0];
  assert.equal(verifyPayoutMath({ receipt: rc, manifest: r.manifest, policy }, ENGINE).ok, true);
  const { receiptId, signature, ...body } = rc;
  const shavedParts = splitWithCarry(90000, body.splitBps, { miner: 0, family: 0, fee: 0 });
  const forged = signReceipt({ ...body, grossUnits: 90000,
    dustCarryIn: { miner: 0, family: 0, fee: 0 }, dustCarryOut: shavedParts.carryOut,
    dustEscrowDelta: shavedParts.escrowDelta,
    parts: { miner: { payee: body.parts.miner.payee, units: shavedParts.parts.miner },
             family: { payee: body.parts.family.payee, units: shavedParts.parts.family },
             fee: { payee: body.parts.fee.payee, units: shavedParts.parts.fee } } }, ENGINE);
  assert.equal(verifyReceipt(forged, ENGINE).ok, true, 'split alone looks perfect');
  const v = verifyPayoutMath({ receipt: forged, manifest: r.manifest, policy }, ENGINE);
  assert.equal(v.reason, 'GROSS_SHAVED_VS_MANIFEST');
  assert.equal(v.recomputedGrossUnits, 100000);
});

test('v2 payout math: difficulty shaved in manifest vs ack is caught', () => {
  const { pool, acks } = ackedPool(10);
  const policy = pool.miners.get('miner-rahim').policy;
  const r = pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000 });
  const shavedManifest = r.manifest.map((e, i) => i === 3 ? { ...e, difficultyMilli: 1 } : e);
  assert.equal(verifyPayoutMath({ receipt: r.receipts[0], manifest: shavedManifest, policy }, ENGINE)
    .reason, 'MANIFEST_DOES_NOT_MATCH_RECEIPT_ROOT');
  const { receiptId, signature, ...body } = r.receipts[0];
  const forged = signReceipt({ ...body,
    completeness: { ...body.completeness, manifestRoot: manifestRoot(shavedManifest) } }, ENGINE);
  assert.equal(verifyPayoutMath({ receipt: forged, manifest: shavedManifest, policy, ack: acks[3] }, ENGINE)
    .reason, 'MANIFEST_ENTRY_SHAVED_VS_ACK');
});

test('v2 reward attestation: under-reporting, missing, wrong-key and block replay rejected', () => {
  const CHAIN = 'sim-chain-key';
  const pool = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR,
    chainSimKey: CHAIN, requireRewardAttestation: true, windowShares: 100 });
  pool.registerMiner(makePolicy(), 'sim-miner-key', 1000);
  pool.ledger.addShare('miner-rahim', 1, 1000);
  assertAttackRejected(pool, pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000 }),
    'REWARD_ATTESTATION_INVALID');
  const low = createRewardAttestation({ roundId: 'r1', rewardUnits: 10000, blockRef: 'block-1', now: 2000 }, CHAIN);
  assertAttackRejected(pool, pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000, rewardAttestation: low }),
    'REWARD_ATTESTATION_MISMATCH');
  const forged = createRewardAttestation({ roundId: 'r1', rewardUnits: 100000, blockRef: 'block-1', now: 2000 }, OPERATOR);
  assertAttackRejected(pool, pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000, rewardAttestation: forged }),
    'REWARD_ATTESTATION_INVALID');
  const good = createRewardAttestation({ roundId: 'r1', rewardUnits: 100000, blockRef: 'block-1', now: 2000 }, CHAIN);
  const r = pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000, rewardAttestation: good });
  assert.equal(r.ok, true); assert.equal(r.receipts[0].blockRef, 'block-1');
  const replay = createRewardAttestation({ roundId: 'r2', rewardUnits: 100000, blockRef: 'block-1', now: 3000 }, CHAIN);
  assertAttackRejected(pool, pool.distributeRound({ roundId: 'r2', rewardUnits: 100000, now: 3000, rewardAttestation: replay }),
    'BLOCK_REF_ALREADY_PAID');
});

test('v2 checkpoint: tail truncation and balance rewrite detected; ack chain gaps detected', () => {
  const { pool, acks } = ackedPool(10);
  pool.distributeRound({ roundId: 'r1', rewardUnits: 10000, now: 2000 });
  pool.distributeRound({ roundId: 'r2', rewardUnits: 10000, now: 3000 });
  const cp = pool.checkpoint(4000).checkpoint;
  assert.equal(verifyCheckpoint({ checkpoint: cp, receipts: pool.receipts, balances: pool.balances }, ENGINE).ok, true);
  assert.match(verifyCheckpoint({ checkpoint: cp, receipts: pool.receipts.slice(0, 1), balances: pool.balances }, ENGINE)
    .reason, /RECEIPTS_DO_NOT_MATCH_CHECKPOINT/);
  const tampered = new Map(pool.balances); tampered.set('pool-fee-wallet', 999999);
  assert.equal(verifyCheckpoint({ checkpoint: cp, receipts: pool.receipts, balances: tampered }, ENGINE)
    .reason, 'BALANCES_DO_NOT_MATCH_CHECKPOINT_ROOT');
  assert.equal(verifyAckChain(acks, ENGINE, { expectedHeadAckId: acks[9].receiptId }).ok, true);
  assert.equal(verifyAckChain(acks.filter((_, i) => i !== 4), ENGINE).reason,
    'ACK_CHAIN_GAP_DELETED_OR_REORDERED');
  assert.equal(verifyAckChain(acks.slice(0, 9), ENGINE, { expectedHeadAckId: acks[9].receiptId }).reason,
    'ACK_CHAIN_HEAD_MISMATCH');
  assert.equal(verifyReceiptChain(pool.receipts.slice(0, 1), ENGINE,
    { expectedHeadReceiptId: pool.receipts[1].receiptId }).reason,
    'CHAIN_HEAD_MISMATCH_TAIL_TRUNCATED_OR_FORKED');
});

test('v2 rotation: family cannot be cut without co-sign; timelock + veto + apply work', () => {
  const pool = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR, windowShares: 100 });
  const base = { minerId: 'miner-rahim', minerPayee: 'miner-rahim-wallet',
    familyPayee: 'miner-rahim-family-wallet', feePayee: 'pool-fee-wallet',
    heartbeat: { graceMs: 60000, rerouteTo: 'family' }, rotationDelayMs: 10000 };
  pool.registerMiner(createPolicy({ ...base, splitBps: { miner: 7000, family: 2000, fee: 1000 },
    createdAt: 1000, nonce: 'rot-0' }, 'sim-miner-key'), 'sim-miner-key', 1000,
    { familySimKey: 'sim-family-key' });
  pool.ledger.addShare('miner-rahim', 1, 1000);
  const cut = createPolicy({ ...base, familyPayee: 'attacker-wallet',
    splitBps: { miner: 9000, family: 0, fee: 1000 }, createdAt: 2000, nonce: 'rot-1' }, 'sim-miner-key');
  assertAttackRejected(pool, pool.rotatePolicy({ minerId: 'miner-rahim', newPolicy: cut, now: 2000 }),
    'ROTATION_WEAKENS_FAMILY_NEEDS_FAMILY_COSIGN');
  const operatorCut = createPolicy({ ...base, familyPayee: 'attacker-wallet',
    splitBps: { miner: 9000, family: 0, fee: 1000 }, createdAt: 2000, nonce: 'rot-x' }, OPERATOR);
  assertAttackRejected(pool, pool.rotatePolicy({ minerId: 'miner-rahim', newPolicy: operatorCut, now: 2000 }),
    'ROTATION_NOT_MINER_SIGNED');
  const cosign = hmacSha256Hex('sim-family-key', 'honestpool-rotation:' + cut.policyId);
  const scheduled = pool.rotatePolicy({ minerId: 'miner-rahim', newPolicy: cut, familyCoSignature: cosign, now: 2000 });
  assert.equal(scheduled.ok, true); assert.equal(scheduled.effectiveAt, 12000); assert.equal(scheduled.applied, false);
  const before = pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 3000 });
  assert.equal(before.receipts[0].parts.family.units, 20000, 'old policy governs during timelock');
  assertAttackRejected(pool, pool.vetoRotation({ minerId: 'miner-rahim', familyCoSignature: 'bogus', now: 4000 }),
    'VETO_NOT_FAMILY_SIGNED');
  const veto = pool.vetoRotation({ minerId: 'miner-rahim',
    familyCoSignature: hmacSha256Hex('sim-family-key', 'honestpool-veto:' + cut.policyId), now: 4000 });
  assert.equal(veto.ok, true);
  pool.tick(13000);
  const after = pool.distributeRound({ roundId: 'r2', rewardUnits: 100000, now: 14000 });
  assert.equal(after.receipts[0].parts.family.units, 20000, 'vetoed rotation never applies');
  // Non-weakening rotation (family 20 -> 25, fee 10 -> 5) needs no co-sign.
  const kinder = createPolicy({ ...base, splitBps: { miner: 7000, family: 2500, fee: 500 },
    createdAt: 15000, nonce: 'rot-2' }, 'sim-miner-key');
  assert.equal(pool.rotatePolicy({ minerId: 'miner-rahim', newPolicy: kinder, now: 15000 }).ok, true);
  const events = pool.tick(25000);
  assert.ok(events.some(e => e.type === 'POLICY_ROTATION_APPLIED'));
  const r3 = pool.distributeRound({ roundId: 'r3', rewardUnits: 100000, now: 26000 });
  assert.equal(r3.receipts[0].parts.family.units, 25000);
  assert.equal(r3.receipts[0].parts.fee.units, 5000);
});

test('v2 canonical: NaN/circular cannot collide or crash the rejection path', () => {
  assert.throws(() => canonical({ a: NaN }), /non-finite/);
  const circ = {}; circ.self = circ;
  assert.throws(() => canonical(circ), /circular/);
  const pool = seededPool();
  const r = pool.attemptRedirect({ minerId: 'miner-rahim', newFamilyPayee: circ, now: 2000 });
  assert.equal(r.ok, false);
  assert.equal(verifyReceipt(r.receipt, ENGINE).ok, true);
  assert.equal(verifyReceipt({ kind: 'payout', grossUnits: NaN, receiptId: 'x', signature: 'y' }, ENGINE).ok, false);
});

test('v2 registration: key collisions, cross-pool policy, fee==miner payee refused', () => {
  const pool = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR });
  assert.throws(() => pool.registerMiner(makePolicy('miner-rahim', { miner: 7000, family: 2000, fee: 1000 }, ENGINE), ENGINE, 1000), /differ from engine/);
  const foreign = createPolicy({ minerId: 'm', minerPayee: 'a', familyPayee: 'b', feePayee: 'c',
    splitBps: { miner: 7000, family: 2000, fee: 1000 }, heartbeat: { graceMs: 1, rerouteTo: 'family' },
    poolId: 'other-pool', createdAt: 0, nonce: 'n' }, 'k');
  assert.throws(() => pool.registerMiner(foreign, 'k', 1000), /cross-pool/);
  assert.throws(() => createPolicy({ minerId: 'm', minerPayee: 'same', familyPayee: 'b', feePayee: 'same',
    splitBps: { miner: 7000, family: 2000, fee: 1000 }, heartbeat: { graceMs: 1, rerouteTo: 'family' },
    createdAt: 0, nonce: 'n' }, 'k'), /feePayee and minerPayee must differ/);
});

test('v2 omission: padded window list (length != committed count) rejected', () => {
  const { pool, acks } = ackedPool(10);
  const rc = pool.distributeRound({ roundId: 'r1', rewardUnits: 100000, now: 2000 }).receipts[0];
  const hashes = pool.windowShareHashes();
  const padded = [...hashes, hashes[hashes.length - 1]];
  assert.equal(verifyOmissionProof({ ack: acks[3], payoutReceipt: rc, windowShareHashes: padded }, ENGINE)
    .reason, 'WINDOW_LIST_DOES_NOT_MATCH_RECEIPT_ROOT');
});

test('v2 adapter: rotation/checkpoint/math methods work; ABI3 stub throws for them', async () => {
  const a = new SimulatedAdapter({ engineSimKey: ENGINE, operatorSimKey: OPERATOR });
  const policy = makePolicy();
  await a.registerPolicy(policy, 'sim-miner-key', 1000);
  await a.submitShare(signedShare('miner-rahim', 1, 'z', 1001));
  const pay = await a.submitPayout({ roundId: 'r', rewardUnits: 10000, now: 2000 });
  assert.equal((await a.verifyPayoutMathOffline(
    { receipt: pay.receipts[0], manifest: pay.manifest, policy }, ENGINE)).ok, true);
  const cp = await a.checkpoint(3000);
  assert.equal(cp.ok, true);
  assert.equal((await a.verifyCheckpointOffline(
    { checkpoint: cp.checkpoint, receipts: a.pool.receipts, balances: a.pool.balances }, ENGINE)).ok, true);
  const stub = new Abi3Adapter();
  await assert.rejects(() => stub.rotatePolicy({}), /NOT_IMPLEMENTED/);
  await assert.rejects(() => stub.checkpoint(0), /NOT_IMPLEMENTED/);
  await assert.rejects(() => stub.verifyPayoutMathOffline({}, 'k'), /NOT_IMPLEMENTED/);
});
test('v2 dashboard HTML has rotation/under-report attacks and payout-math verifier', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  for (const id of ['btn-rotate', 'btn-underreport'])
    assert.ok(html.includes(id), 'missing UI control ' + id);
  assert.match(html, /verifyPayoutMath/);
  assert.match(html, /createRewardAttestation/);
  assert.match(html, /signShareClaim/);
});
