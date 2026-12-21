'use strict';
/* Terminal demo of the adversarial story. SIMULATION ONLY. */
const { createPolicy, HonestPool, verifyReceipt, hmacSha256Hex,
  verifyReceiptChain, verifyOmissionProof, signShareClaim, createRewardAttestation,
  verifyPayoutMath, verifyCheckpoint } = require('../src/index.js');
const ENGINE = 'sim-engine-key', OPERATOR = 'sim-operator-key', CHAIN = 'sim-chain-key';
const signed = (minerId, difficulty, shareNonce, now, key) => ({ minerId, difficulty, shareNonce, now,
  minerSignature: signShareClaim({ minerId, difficulty, shareNonce }, key) });
const pool = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR, windowShares: 1000,
  chainSimKey: CHAIN, requireRewardAttestation: true });
const demoPolicy = createPolicy({
  minerId: 'miner-rahim', minerPayee: 'rahim-wallet', familyPayee: 'rahim-family-wallet',
  feePayee: 'pool-fee-wallet', splitBps: { miner: 7000, family: 2000, fee: 1000 },
  heartbeat: { graceMs: 60000, rerouteTo: 'family' }, rotationDelayMs: 10000,
  createdAt: 1000, nonce: 'demo',
}, 'sim-miner-key');
pool.registerMiner(demoPolicy, 'sim-miner-key', 1000, { familySimKey: 'sim-family-key' });
let firstAck;
for (let i = 0; i < 60; i++) { const a = pool.submitShare(signed('miner-rahim', 1, 'demo-' + i, 1000 + i, 'sim-miner-key')); if (i === 0) firstAck = a.ack; }

console.log('=== HonestPool SIMULATION (no chain, no wallet, no funds) ===');
const under = pool.distributeRound({ roundId: 'round-1', rewardUnits: 10000, now: 2000,
  rewardAttestation: createRewardAttestation({ roundId: 'round-1', rewardUnits: 100000, blockRef: 'block-1', now: 2000 }, CHAIN) });
console.log('Operator under-reports block reward 100,000 as 10,000: REJECTED (' + under.code + ')');
const r = pool.distributeRound({ roundId: 'round-1', rewardUnits: 100000, now: 2000,
  rewardAttestation: createRewardAttestation({ roundId: 'round-1', rewardUnits: 100000, blockRef: 'block-1', now: 2000 }, CHAIN) });
console.log('Payout math recomputes from committed manifest offline:',
  verifyPayoutMath({ receipt: r.receipts[0], manifest: r.manifest, policy: demoPolicy }, ENGINE).code);
const rc = r.receipts[0];
console.log(`Payout 100,000 -> miner ${rc.parts.miner.units} / family ${rc.parts.family.units} / fee ${rc.parts.fee.units}` +
  `  receipt ${rc.receiptId.slice(0, 16)}… offline verify: ${verifyReceipt(rc, ENGINE).ok ? 'OK' : 'FAIL'}`);

const attacks = [
  ['redirect family share', () => pool.attemptRedirect({ minerId: 'miner-rahim', newFamilyPayee: 'operator-wallet', now: 3000 })],
  ['raise fee to 90%', () => pool.attemptFeeChange({ minerId: 'miner-rahim', newSplitBps: { miner: 1000, family: 0, fee: 9000 }, presentedSignature: hmacSha256Hex(OPERATOR, 'x'), now: 3000 })],
  ['skim 5,000', () => pool.attemptSkim({ minerId: 'miner-rahim', grossUnits: 100000, proposedParts: { miner: 65000, family: 20000, fee: 15000 }, now: 3000 })],
  ['replay round', () => pool.distributeRound({ roundId: 'round-1', rewardUnits: 100000, now: 3000 })],
  ['double-pay receipt', () => pool.attemptDoublePay({ receipt: rc, now: 3000 })],
];
for (const [label, fn] of attacks) {
  const a = fn();
  console.log(`Operator attack "${label}": REJECTED (${a.code}) receipt verify: ${verifyReceipt(a.receipt, ENGINE).ok ? 'OK' : 'FAIL'}`);
}
pool.tick(1000 + 61000);
const r2 = pool.distributeRound({ roundId: 'round-2', rewardUnits: 100000, now: 1000 + 62000,
  rewardAttestation: createRewardAttestation({ roundId: 'round-2', rewardUnits: 100000, blockRef: 'block-2', now: 1000 + 62000 }, CHAIN) });
console.log(`Heartbeat silent > grace -> miner portion rerouted: family gets ${r2.receipts[0].parts.family.units}, fee still ${r2.receipts[0].parts.fee.units}`);
console.log('Balances:', Object.fromEntries(pool.balances));
console.log('Receipt chain (2 payouts, hash-linked):', verifyReceiptChain(pool.receipts, ENGINE).ok ? 'OK' : 'FAIL');
console.log('Operator deletes receipt #1 -> chain check:',
  verifyReceiptChain(pool.receipts.slice(1), ENGINE).reason);
/* Ghost-share: a fresh sandbox pool where the OPERATOR (demo harness, outside
 * the engine) silently drops one acked share before paying. The miner's ack
 * + the receipt's Merkle commitment turn that silence into offline proof. */
const ghost = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR, windowShares: 1000 });
ghost.registerMiner(createPolicy({
  minerId: 'miner-rahim', minerPayee: 'rahim-wallet', familyPayee: 'rahim-family-wallet',
  feePayee: 'pool-fee-wallet', splitBps: { miner: 7000, family: 2000, fee: 1000 },
  heartbeat: { graceMs: 60000, rerouteTo: 'family' }, createdAt: 1000, nonce: 'ghost-demo',
}, 'sim-miner-key'), 'sim-miner-key', 1000);
let droppedAck;
for (let i = 0; i < 10; i++) {
  const a = ghost.submitShare(signed('miner-rahim', 1, 'g-' + i, 1000 + i, 'sim-miner-key'));
  if (i === 3) droppedAck = a.ack;
}
ghost.ledger.shares = ghost.ledger.shares.filter(e => e.ackId !== droppedAck.receiptId); // operator cheat, outside engine
const gr = ghost.distributeRound({ roundId: 'ghost-round', rewardUnits: 90000, now: 2000 });
const omission = verifyOmissionProof(
  { ack: droppedAck, payoutReceipt: gr.receipts[0], windowShareHashes: ghost.windowShareHashes() }, ENGINE);
console.log('👻 Operator silently dropped acked share seq ' + droppedAck.seq + ' -> offline verdict:', omission.code);

/* v2 extras: dust round-splitting, rotation attack, checkpoint truncation. */
const dust = new HonestPool({ engineSimKey: ENGINE, operatorSimKey: OPERATOR, windowShares: 100 });
dust.registerMiner(createPolicy({ minerId: 'miner-rahim', minerPayee: 'rahim-wallet',
  familyPayee: 'rahim-family-wallet', feePayee: 'pool-fee-wallet',
  splitBps: { miner: 7000, family: 2000, fee: 1000 },
  heartbeat: { graceMs: 600000, rerouteTo: 'family' }, createdAt: 1000, nonce: 'dust' },
  'sim-miner-key'), 'sim-miner-key', 1000);
dust.ledger.addShare('miner-rahim', 1, 1000);
for (let i = 0; i < 100; i++) dust.distributeRound({ roundId: 'd' + i, rewardUnits: 1, now: 2000 + i });
console.log('Operator splits payout into 100 rounds of 1 unit -> miner/family/fee =',
  dust.balanceOf('rahim-wallet') + '/' + dust.balanceOf('rahim-family-wallet') + '/' +
  dust.balanceOf('pool-fee-wallet'), '(exact 70/20/10, dust-carry escrow)');
const cutPolicy = createPolicy({ minerId: 'miner-rahim', minerPayee: 'rahim-wallet',
  familyPayee: 'operator-wallet', feePayee: 'pool-fee-wallet',
  splitBps: { miner: 9000, family: 0, fee: 1000 },
  heartbeat: { graceMs: 60000, rerouteTo: 'family' }, rotationDelayMs: 10000,
  createdAt: 70000, nonce: 'cut' }, 'sim-miner-key');
console.log('Rotation cutting the family without family co-sign: REJECTED (' +
  pool.rotatePolicy({ minerId: 'miner-rahim', newPolicy: cutPolicy, now: 70000 }).code + ')');
const cp = pool.checkpoint(71000).checkpoint;
console.log('Checkpoint vs tail-truncated receipt chain:',
  verifyCheckpoint({ checkpoint: cp, receipts: pool.receipts.slice(0, 1), balances: pool.balances }, ENGINE).reason);
