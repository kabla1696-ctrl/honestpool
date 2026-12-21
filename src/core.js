'use strict';
/*
 * HonestPool core — LOCAL SIMULATION ONLY.
 * No real chain, wallet, funds, or Parano1d ABI3 policy is touched here.
 * This file is the policy/accounting logic that a Jan ABI3 adapter would
 * enforce on-chain; locally it enforces the same rules in-process so the
 * adversarial demo (operator tries to steal -> rejected) can be tested.
 * Signing here is HMAC-SHA256 with simulation keys, clearly labelled.
 * Production must use asymmetric signatures / ABI3 proofs (see adapter.js
 * and receipts-ed25519.js for the asymmetric shape).
 * Runs unchanged in Node (require) and in the browser (inlined by
 * scripts/build-ui.js) — one engine, no drift between demo and tests.
 */

/* ---------------- SHA-256 (pure JS, FIPS 180-4) ---------------- */
const SHA_K = [
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
const rotr = (x, n) => (x >>> n) | (x << (32 - n));
function sha256Bytes(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array((((bytes.length + 9 + 63) >> 6) << 6));
  padded.set(bytes); padded[bytes.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 4294967296));
  let h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3);
      const s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + SHA_K[i] + w[i]) >>> 0;
      const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
    }
    h = h.map((v,i) => (v + [a,b,c,d,e,f,g,hh][i]) >>> 0);
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  h.forEach((v,i) => odv.setUint32(i*4, v));
  return out;
}
const toHex = (bytes) => [...bytes].map(b => b.toString(16).padStart(2,'0')).join('');
const sha256Hex = (input) => toHex(sha256Bytes(input));
function hmacSha256Hex(key, msg) {
  let k = new TextEncoder().encode(String(key));
  if (k.length > 64) k = sha256Bytes(k);
  const ipad = new Uint8Array(64), opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) { const b = i < k.length ? k[i] : 0; ipad[i]=b^0x36; opad[i]=b^0x5c; }
  const m = new TextEncoder().encode(String(msg));
  const inner = new Uint8Array(64 + m.length); inner.set(ipad); inner.set(m, 64);
  const outer = new Uint8Array(64 + 32); outer.set(opad); outer.set(sha256Bytes(inner), 64);
  return toHex(sha256Bytes(outer));
}
function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
/* Canonical JSON: sorted keys, no whitespace — the bytes that get signed.
 * STRICT (v2): NaN/Infinity/undefined/functions/circular structures throw
 * instead of silently colliding (canonical({a:NaN}) used to equal
 * canonical({a:null})) or crashing with a stack overflow. Verifiers catch
 * the throw and report MALFORMED; rejection details are scrubbed first. */
function canonical(value, _seen, _depth) {
  const seen = _seen || new Set(), depth = _depth || 0;
  if (depth > 32) throw new TypeError('canonical: nesting too deep');
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonical: non-finite number');
    return JSON.stringify(value);
  }
  if (t === 'string' || t === 'boolean') return JSON.stringify(value);
  if (t !== 'object') throw new TypeError('canonical: unsupported type ' + t);
  if (seen.has(value)) throw new TypeError('canonical: circular structure');
  seen.add(value);
  try {
    if (Array.isArray(value)) return '[' + value.map(v => canonical(v, seen, depth + 1)).join(',') + ']';
    return '{' + Object.keys(value).sort()
      .map(k => JSON.stringify(k) + ':' + canonical(value[k], seen, depth + 1)).join(',') + '}';
  } finally { seen.delete(value); }
}
/* Scrub untrusted detail for a rejection receipt: never let a circular /
 * non-finite / oversized attacker object crash the rejection path itself. */
function safeDetail(value, _seen, _depth) {
  const seen = _seen || new Set(), depth = _depth || 0;
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : String(value);
  if (typeof value === 'string') return value.slice(0, 256);
  if (typeof value !== 'object') return String(value).slice(0, 64);
  if (seen.has(value) || depth > 6) return '[circular-or-too-deep]';
  seen.add(value);
  try {
    if (Array.isArray(value)) return value.slice(0, 32).map(v => safeDetail(v, seen, depth + 1));
    const out = {};
    for (const k of Object.keys(value).slice(0, 32))
      setOwn(out, k.slice(0, 64), safeDetail(value[k], seen, depth + 1));
    return out;
  } finally { seen.delete(value); }
}
/* Own-property assignment that is safe for '__proto__'/'constructor' keys:
 * a miner literally named __proto__ must not vanish from (or pollute) the
 * accounting objects. */
function setOwn(obj, key, value) {
  Object.defineProperty(obj, key, { value, enumerable: true, writable: true, configurable: true });
  return obj;
}
const isIdString = (s) => typeof s === 'string' && s.length >= 1 && s.length <= 128 &&
  !/[\s\x00-\x1f\x7f]/.test(s);
const deepFreeze = (o) => { if (o && typeof o === 'object') { Object.values(o).forEach(deepFreeze); Object.freeze(o); } return o; };

/* ---------------- Split policy ----------------
 * Fixed at setup, signed by the MINER. The operator key is not part of
 * the policy and cannot amend it: any changed field changes policyId and
 * invalidates the miner signature. Percentages are basis points (bps),
 * 10000 = 100%. Amounts are integer smallest-units; no floats for money. */
const BPS_TOTAL = 10000;
function validatePolicy(p) {
  const errs = [];
  if (!p || typeof p !== 'object') return ['policy must be an object'];
  for (const f of ['minerId','minerPayee','familyPayee','feePayee'])
    if (!isIdString(p[f])) errs.push(f + ' required (1..128 chars, no whitespace/control)');
  if (p.poolId !== undefined && !isIdString(p.poolId)) errs.push('poolId must be an id string');
  if (p.rotationDelayMs !== undefined &&
      (!Number.isSafeInteger(p.rotationDelayMs) || p.rotationDelayMs < 0))
    errs.push('rotationDelayMs must be a non-negative integer');
  if (p.minerPayee && p.familyPayee && p.minerPayee === p.familyPayee)
    errs.push('minerPayee and familyPayee must differ (family share must be independently routable)');
  if (p.feePayee && p.familyPayee && p.feePayee === p.familyPayee)
    errs.push('feePayee and familyPayee must differ (operator must not quietly be the family payee)');
  if (p.feePayee && p.minerPayee && p.feePayee === p.minerPayee)
    errs.push('feePayee and minerPayee must differ (three independently routable payees)');
  if (!Number.isInteger(p.createdAt) || p.createdAt < 0) errs.push('createdAt must be a non-negative integer');
  if (!p.nonce || typeof p.nonce !== 'string') errs.push('nonce required (string)');
  const s = p.splitBps || {};
  for (const k of ['miner','family','fee']) {
    if (!Number.isInteger(s[k]) || s[k] < 0 || s[k] > BPS_TOTAL) errs.push('splitBps.' + k + ' must be integer 0..10000');
  }
  if ([s.miner, s.family, s.fee].every(Number.isInteger) && s.miner + s.family + s.fee !== BPS_TOTAL)
    errs.push('splitBps must sum to exactly 10000, got ' + (s.miner + s.family + s.fee));
  if (s.fee > 2000) errs.push('splitBps.fee above 2000 (20%) refused at setup — fee cap is part of the policy');
  const hb = p.heartbeat || {};
  if (!Number.isInteger(hb.graceMs) || hb.graceMs <= 0) errs.push('heartbeat.graceMs must be a positive integer');
  if (hb.rerouteTo !== 'family') errs.push("heartbeat.rerouteTo must be 'family' in this version");
  return errs;
}
function createPolicy(fields, minerSimKey) {
  const policy = {
    version: 2,
    // Domain binding: a policy signed for one pool cannot be replayed into
    // another pool instance that expects a different poolId.
    poolId: fields.poolId || 'honestpool-sim-v1',
    minerId: fields.minerId, minerPayee: fields.minerPayee,
    familyPayee: fields.familyPayee, feePayee: fields.feePayee,
    splitBps: { miner: fields.splitBps.miner, family: fields.splitBps.family, fee: fields.splitBps.fee },
    heartbeat: { graceMs: fields.heartbeat.graceMs, rerouteTo: fields.heartbeat.rerouteTo },
    // Timelock before a miner-signed rotation takes effect; during it the
    // family can veto a rotation that weakens them (see rotatePolicy).
    rotationDelayMs: fields.rotationDelayMs || 0,
    createdAt: fields.createdAt, nonce: fields.nonce,
  };
  const errs = validatePolicy(policy);
  if (errs.length) throw new Error('invalid policy: ' + errs.join('; '));
  const policyId = sha256Hex(canonical(policy));
  const minerSignature = hmacSha256Hex(minerSimKey, 'honestpool-policy:' + policyId);
  return deepFreeze({ ...policy, policyId, minerSignature, simulation: true });
}
function verifyPolicySignature(policy, minerSimKey) {
  if (!policy || typeof policy !== 'object') return { ok: false, reason: 'NOT_AN_OBJECT' };
  const { policyId, minerSignature, simulation, ...body } = policy;
  let hash;
  try { hash = sha256Hex(canonical(body)); } catch { return { ok: false, reason: 'POLICY_MALFORMED' }; }
  if (hash !== policyId) return { ok: false, reason: 'POLICY_HASH_MISMATCH' };
  const expect = hmacSha256Hex(minerSimKey, 'honestpool-policy:' + policyId);
  if (!timingSafeEqualStr(expect, minerSignature || '')) return { ok: false, reason: 'MINER_SIGNATURE_INVALID' };
  return { ok: true };
}

/* Largest-remainder split: exact conservation (parts sum to amount),
 * each part within 1 unit of the exact proportion, deterministic
 * tie-break by the order of `weights` keys as given. BigInt internally
 * so large rewards cannot lose precision. */
function splitByWeights(amountUnits, weights) {
  if (!Number.isSafeInteger(amountUnits) || amountUnits < 0)
    throw new Error('amountUnits must be a non-negative safe integer');
  const keys = Object.keys(weights);
  for (const k of keys)
    if (!Number.isSafeInteger(weights[k]) || weights[k] < 0)
      throw new Error('weights.' + k + ' must be a non-negative safe integer');
  const totalW = keys.reduce((a,k) => a + BigInt(weights[k]), 0n);
  if (totalW <= 0n) throw new Error('weights must sum to > 0');
  const amt = BigInt(amountUnits);
  const parts = {}; let assigned = 0n;
  const remainders = keys.map((k, idx) => {
    const num = amt * BigInt(weights[k]);
    const q = num / totalW, r = num % totalW;
    setOwn(parts, k, q); assigned += q;
    return { k, idx, r };
  });
  let leftover = amt - assigned; // < keys.length
  remainders.sort((x,y) => x.r === y.r ? x.idx - y.idx : (x.r > y.r ? -1 : 1));
  for (const { k } of remainders) { if (leftover <= 0n) break; setOwn(parts, k, parts[k] + 1n); leftover -= 1n; }
  const out = {};
  for (const k of keys) setOwn(out, k, Number(parts[k]));
  return out;
}
const splitPayout = (amountUnits, policy) =>
  splitByWeights(amountUnits, { miner: policy.splitBps.miner, family: policy.splitBps.family, fee: policy.splitBps.fee });

/* Dust-carry split (v2, anti round-splitting): a pure largest-remainder
 * split of a 1-unit round pays the miner 1 and family/fee 0 — so an
 * operator splitting payouts into 100 rounds of 1 unit starved family and
 * fee completely (100/0/0 instead of 70/20/10, proven in tests). Carry
 * accounting fixes it: each role's fractional entitlement accumulates in
 * `carry` (1/10000 units, 0..9999); whole units are paid when earned; the
 * unpaid remainder sits in a visible dust-escrow balance, released as
 * entitlements mature. Conservation per round: parts + escrowDelta = gross.
 * Over any horizon each role receives its exact bps share ± <1 unit. */
function splitWithCarry(amountUnits, splitBps, carryIn) {
  if (!Number.isSafeInteger(amountUnits) || amountUnits < 0)
    throw new Error('amountUnits must be a non-negative safe integer');
  const carry = carryIn || { miner: 0, family: 0, fee: 0 };
  const parts = {}, carryOut = {};
  let paid = 0;
  for (const k of ['miner', 'family', 'fee']) {
    if (!Number.isSafeInteger(splitBps[k]) || splitBps[k] < 0 || splitBps[k] > BPS_TOTAL)
      throw new Error('splitBps.' + k + ' invalid');
    if (!Number.isSafeInteger(carry[k]) || carry[k] < 0 || carry[k] >= BPS_TOTAL)
      throw new Error('carry.' + k + ' must be integer 0..9999');
    const score = BigInt(amountUnits) * BigInt(splitBps[k]) + BigInt(carry[k]);
    parts[k] = Number(score / 10000n);
    carryOut[k] = Number(score % 10000n);
    paid += parts[k];
  }
  return { parts, carryOut, escrowDelta: amountUnits - paid };
}
/* Same idea for the PPLNS gross across miners, where the denominator
 * (total window difficulty) changes every round: carry is kept in
 * micro-units of entitlement (0..999999) per miner. Deterministic BigInt
 * formula, recomputable offline from the window manifest + carry-ins. */
const GROSS_CARRY_SCALE = 1000000;
function grossWithCarry(rewardUnits, difficultyMilliByMiner, carryMicroByMiner) {
  const miners = Object.keys(difficultyMilliByMiner);
  const totalMilli = miners.reduce((a, m) => a + BigInt(difficultyMilliByMiner[m]), 0n);
  if (totalMilli <= 0n) throw new Error('total difficulty must be > 0');
  const gross = {}, carryOut = {};
  let paid = 0;
  for (const m of miners) {
    const carryIn = (carryMicroByMiner && carryMicroByMiner[m]) || 0;
    if (!Number.isSafeInteger(carryIn) || carryIn < 0 || carryIn >= GROSS_CARRY_SCALE)
      throw new Error('gross carry for ' + m + ' must be integer 0..999999');
    const w = BigInt(difficultyMilliByMiner[m]);
    const numerator = BigInt(rewardUnits) * w * BigInt(GROSS_CARRY_SCALE) +
                      BigInt(carryIn) * totalMilli;
    const denom = totalMilli * BigInt(GROSS_CARRY_SCALE);
    const part = numerator / denom;
    setOwn(gross, m, Number(part));
    setOwn(carryOut, m, Number((numerator % denom) / totalMilli));
    paid += Number(part);
  }
  return { gross, carryOut, escrowDelta: rewardUnits - paid };
}

/* ---------------- Share accounting (PPLNS-style window) ----------------
 * Shares are difficulty-weighted. Only the last `windowShares` shares
 * count (pay-per-last-N-shares), so a miner who leaves stops earning as
 * the window slides past them — standard, auditable, no operator discretion. */
class ShareLedger {
  constructor(windowShares = 1000) {
    if (!Number.isInteger(windowShares) || windowShares <= 0 || windowShares > 1000000)
      throw new Error('windowShares must be positive integer <= 1000000');
    this.windowShares = windowShares; this.shares = [];
  }
  addShare(minerId, difficulty, ts, ackId = null) {
    if (!isIdString(minerId)) throw new Error('minerId must be an id string');
    // Cap difficulty: an uncapped 1e308 share used to be acked, then brick
    // every later payout with a precision throw (pool-wide DoS).
    if (!(difficulty > 0) || !Number.isFinite(difficulty) || difficulty > 1e6)
      throw new Error('difficulty must be finite, > 0 and <= 1e6');
    this.shares.push({ minerId, difficulty, ts, ackId });
    if (this.shares.length > this.windowShares * 4) this.shares = this.shares.slice(-this.windowShares);
    return this.shares.length;
  }
  windowEntries() { return this.shares.slice(-this.windowShares); }
  weights() {
    const w = {};
    for (const s of this.windowEntries())
      setOwn(w, s.minerId, (Object.prototype.hasOwnProperty.call(w, s.minerId) ? w[s.minerId] : 0) + s.difficulty);
    return w;
  }
  /* Expected gross per miner for a reward, before the family/fee split. */
  expectedPayouts(rewardUnits) {
    const w = this.weights();
    const active = Object.fromEntries(Object.entries(w).filter(([,v]) => v > 0));
    if (Object.keys(active).length === 0) return {};
    // Scale float difficulties to integers deterministically (micro-units).
    const intW = Object.fromEntries(Object.entries(active)
      .map(([k,v]) => [k, Math.round(v * 1e6)]).filter(([,v]) => v > 0));
    if (Object.keys(intW).length === 0) return {};
    return splitByWeights(rewardUnits, intW);
  }
}

/* ---------------- Receipts (signed, offline-verifiable) ---------------- */
function signReceipt(body, engineSimKey) {
  const receipt = { ...body, simulation: true };
  receipt.receiptId = sha256Hex(canonical(receipt));
  receipt.signature = hmacSha256Hex(engineSimKey, 'honestpool-receipt:' + receipt.receiptId);
  return deepFreeze(receipt);
}
/* Offline verifier: needs only the receipt + verification material.
 * In production the material is a public key / ABI3 proof, never a secret;
 * here it is the simulation HMAC key, labelled as such everywhere. */
/* Structural payout validation shared by the HMAC and Ed25519 verifiers.
 * v2: a signed receipt with NEGATIVE parts (miner -500 / family 1400) used
 * to verify OK, as did parts that ignored the committed splitBps. Now the
 * parts must be non-negative, payees present, bps valid and fee-capped, and
 * the amounts must recompute exactly from gross + bps (+ dust carry when
 * committed, + heartbeat reroute adjustment). */
function validatePayoutBody(body) {
  if (!body.parts || !body.parts.miner || !body.parts.family || !body.parts.fee)
    return { ok: false, reason: 'MALFORMED_PAYOUT_PARTS' };
  for (const k of ['miner', 'family', 'fee']) {
    if (!isIdString(body.parts[k].payee)) return { ok: false, reason: 'MALFORMED_PAYEE_' + k.toUpperCase() };
    if (!Number.isSafeInteger(body.parts[k].units) || body.parts[k].units < 0)
      return { ok: false, reason: 'NEGATIVE_OR_NONINTEGER_PART_' + k.toUpperCase() };
  }
  if (!Number.isSafeInteger(body.grossUnits) || body.grossUnits < 0)
    return { ok: false, reason: 'MALFORMED_GROSS_UNITS' };
  const escrowDelta = body.dustEscrowDelta === undefined ? 0 : body.dustEscrowDelta;
  if (!Number.isSafeInteger(escrowDelta) || escrowDelta < -2 || escrowDelta > 2)
    return { ok: false, reason: 'MALFORMED_DUST_ESCROW_DELTA' };
  const sum = body.parts.miner.units + body.parts.family.units + body.parts.fee.units;
  if (sum + escrowDelta !== body.grossUnits)
    return { ok: false, reason: 'PARTS_DO_NOT_SUM_TO_GROSS' };
  if (body.splitBps !== undefined) {
    const s = body.splitBps;
    if (!s || ![s.miner, s.family, s.fee].every(v => Number.isSafeInteger(v) && v >= 0 && v <= BPS_TOTAL) ||
        s.miner + s.family + s.fee !== BPS_TOTAL)
      return { ok: false, reason: 'INVALID_SPLIT_BPS_IN_RECEIPT' };
    if (s.fee > 2000) return { ok: false, reason: 'FEE_ABOVE_CAP_IN_RECEIPT' };
    let lawful, lawfulEscrow = 0;
    try {
      if (body.dustCarryIn !== undefined) {
        const r = splitWithCarry(body.grossUnits, s, body.dustCarryIn);
        lawful = r.parts; lawfulEscrow = r.escrowDelta;
        if (canonical(r.carryOut) !== canonical(body.dustCarryOut || null))
          return { ok: false, reason: 'DUST_CARRY_OUT_MISMATCH' };
      } else lawful = splitPayout(body.grossUnits, { splitBps: s });
    } catch { return { ok: false, reason: 'MALFORMED_DUST_CARRY' }; }
    const expectMiner = body.rerouted ? 0 : lawful.miner;
    const expectFamily = lawful.family + (body.rerouted ? lawful.miner : 0);
    if (body.parts.miner.units !== expectMiner || body.parts.family.units !== expectFamily ||
        body.parts.fee.units !== lawful.fee || escrowDelta !== lawfulEscrow)
      return { ok: false, reason: 'PARTS_DO_NOT_MATCH_POLICY_SPLIT' };
  }
  return { ok: true };
}
function verifyReceipt(receipt, verificationMaterial, opts = {}) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt))
    return { ok: false, reason: 'NOT_AN_OBJECT' };
  const { receiptId, signature, ...body } = receipt;
  if (!receiptId || !signature || typeof signature !== 'string')
    return { ok: false, reason: 'MISSING_ID_OR_SIGNATURE' };
  let hash;
  try { hash = sha256Hex(canonical(body)); } catch { return { ok: false, reason: 'RECEIPT_MALFORMED' }; }
  if (hash !== receiptId) return { ok: false, reason: 'RECEIPT_TAMPERED_HASH_MISMATCH' };
  const expect = hmacSha256Hex(verificationMaterial, 'honestpool-receipt:' + receiptId);
  if (!timingSafeEqualStr(expect, signature)) return { ok: false, reason: 'SIGNATURE_INVALID' };
  if (opts.expectedPoolId !== undefined && body.poolId !== opts.expectedPoolId)
    return { ok: false, reason: 'POOL_ID_MISMATCH' };
  if (body.kind === 'payout') {
    const v = validatePayoutBody(body);
    if (!v.ok) return v;
  }
  if (body.kind === 'share-ack') {
    if (!Number.isSafeInteger(body.seq) || body.seq < 1 || !isIdString(body.minerId) ||
        !Number.isSafeInteger(body.difficultyMilli) || body.difficultyMilli <= 0 ||
        typeof body.shareHash !== 'string')
      return { ok: false, reason: 'MALFORMED_SHARE_ACK' };
  }
  return { ok: true, receiptId };
}


/* ---------------- Completeness: proof of omission (the wow) ----------------
 * Rivals watch payouts after the fact; a split receipt alone proves only
 * that the CLAIMED gross was split correctly. The classic pool theft is
 * upstream and silent: drop a miner's shares before accounting, or delete
 * a payout receipt, and nothing in a standalone receipt shows a gap.
 * Completeness closes that hole with three linked commitments:
 *  1. Every accepted share returns a SIGNED, sequence-numbered share-ack
 *     chained to the previous ack (operator cannot later deny accepting it,
 *     miner cannot replay it: nonce is single-use per miner).
 *  2. Every payout receipt is sequence-numbered, hash-chained to the
 *     previous payout receipt, and commits to a Merkle root of the acked
 *     share hashes in the PPLNS window it paid on, plus the ack-seq range.
 *  3. Offline, anyone can then prove OMISSION: a valid ack whose seq lies
 *     inside the committed range but whose share hash is absent from the
 *     window list whose root matches the receipt. Deleting/reordering a
 *     receipt breaks the chain sequence. Steal-by-silence leaves evidence.
 * Honest limits: an ack proves the operator ACCEPTED a share claim, not
 * that the share was valid proof-of-work or that the block reward was
 * truthfully reported — those need stratum/chain data in the Jan spike.
 * Omission proof needs the operator to disclose the window hash list;
 * refusing to disclose is itself a public red flag, not a proof. */
const GENESIS_ID = 'GENESIS';
function merkleRoot(leafHashes) {
  if (!Array.isArray(leafHashes)) throw new Error('leafHashes must be an array');
  if (leafHashes.length === 0) return sha256Hex('honestpool-empty-share-window');
  let level = leafHashes.map(h => sha256Hex('honestpool-leaf:' + h));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(sha256Hex('honestpool-node:' + level[i] + ':' + (level[i + 1] || level[i])));
    level = next;
  }
  return level[0];
}
function merkleProof(leafHashes, index) {
  if (!Number.isInteger(index) || index < 0 || index >= leafHashes.length)
    throw new Error('merkleProof index out of range');
  let level = leafHashes.map(h => sha256Hex('honestpool-leaf:' + h));
  const proof = []; let idx = index;
  while (level.length > 1) {
    const sib = idx % 2 === 0 ? (level[idx + 1] || level[idx]) : level[idx - 1];
    proof.push({ sibling: sib, side: idx % 2 === 0 ? 'right' : 'left' });
    const next = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(sha256Hex('honestpool-node:' + level[i] + ':' + (level[i + 1] || level[i])));
    level = next; idx = Math.floor(idx / 2);
  }
  return proof;
}
function verifyMerkleProof(leafHash, proof, root) {
  if (typeof leafHash !== 'string' || !Array.isArray(proof) || typeof root !== 'string') return false;
  let cur = sha256Hex('honestpool-leaf:' + leafHash);
  for (const step of proof) {
    if (!step || typeof step.sibling !== 'string') return false;
    cur = step.side === 'right'
      ? sha256Hex('honestpool-node:' + cur + ':' + step.sibling)
      : sha256Hex('honestpool-node:' + step.sibling + ':' + cur);
  }
  return timingSafeEqualStr(cur, root);
}
/* Chain check over payout receipts in presented order. A deleted middle
 * receipt shows as a sequence gap; a reorder breaks seq and/or linkage. */
function verifyReceiptChain(receipts, verificationMaterial, opts = {}) {
  if (!Array.isArray(receipts) || receipts.length === 0)
    return { ok: false, reason: 'EMPTY_CHAIN' };
  for (let i = 0; i < receipts.length; i++) {
    const rc = receipts[i];
    const v = verifyReceipt(rc, verificationMaterial);
    if (!v.ok) return { ok: false, reason: 'RECEIPT_INVALID_AT_' + i + ':' + v.reason };
    const c = rc.completeness;
    if (!c || !Number.isInteger(c.receiptSeq))
      return { ok: false, reason: 'MISSING_COMPLETENESS_AT_' + i };
    if (i === 0 && opts.expectGenesis !== false &&
        (c.receiptSeq !== 1 || c.prevReceiptId !== GENESIS_ID))
      return { ok: false, reason: 'CHAIN_DOES_NOT_START_AT_GENESIS' };
    if (i > 0) {
      const prev = receipts[i - 1].completeness;
      if (c.receiptSeq !== prev.receiptSeq + 1)
        return { ok: false, reason: 'CHAIN_GAP_DELETED_OR_REORDERED',
                 expectedSeq: prev.receiptSeq + 1, foundSeq: c.receiptSeq };
      if (c.prevReceiptId !== receipts[i - 1].receiptId)
        return { ok: false, reason: 'CHAIN_LINK_BROKEN', atSeq: c.receiptSeq };
    }
  }
  /* Tail truncation (deleting the NEWEST receipts) is invisible to the
   * chain alone — a shortened chain still verifies. It is caught only
   * against a previously published head/count (see checkpoint()). */
  const head = receipts[receipts.length - 1].receiptId;
  if (opts.expectedCount !== undefined && receipts.length !== opts.expectedCount)
    return { ok: false, reason: 'CHAIN_COUNT_MISMATCH_TAIL_TRUNCATED_OR_EXTENDED',
             expectedCount: opts.expectedCount, foundCount: receipts.length };
  if (opts.expectedHeadReceiptId !== undefined && head !== opts.expectedHeadReceiptId)
    return { ok: false, reason: 'CHAIN_HEAD_MISMATCH_TAIL_TRUNCATED_OR_FORKED',
             expectedHeadReceiptId: opts.expectedHeadReceiptId, foundHeadReceiptId: head };
  return { ok: true, count: receipts.length, headReceiptId: head };
}
/* Same linkage check for share-acks: presenting a subset with a hole, or
 * reordering acks, is detectable; tail truncation needs expectedHead. */
function verifyAckChain(acks, verificationMaterial, opts = {}) {
  if (!Array.isArray(acks) || acks.length === 0) return { ok: false, reason: 'EMPTY_ACK_CHAIN' };
  for (let i = 0; i < acks.length; i++) {
    const v = verifyReceipt(acks[i], verificationMaterial);
    if (!v.ok || acks[i].kind !== 'share-ack')
      return { ok: false, reason: 'ACK_INVALID_AT_' + i + ':' + (v.reason || 'NOT_A_SHARE_ACK') };
    if (i === 0 && opts.expectGenesis !== false &&
        (acks[i].seq !== 1 || acks[i].prevAckId !== GENESIS_ID))
      return { ok: false, reason: 'ACK_CHAIN_DOES_NOT_START_AT_GENESIS' };
    if (i > 0 && (acks[i].seq !== acks[i - 1].seq + 1 || acks[i].prevAckId !== acks[i - 1].receiptId))
      return { ok: false, reason: 'ACK_CHAIN_GAP_DELETED_OR_REORDERED',
               expectedSeq: acks[i - 1].seq + 1, foundSeq: acks[i].seq };
  }
  const head = acks[acks.length - 1].receiptId;
  if (opts.expectedHeadAckId !== undefined && head !== opts.expectedHeadAckId)
    return { ok: false, reason: 'ACK_CHAIN_HEAD_MISMATCH', foundHeadAckId: head };
  if (opts.expectedCount !== undefined && acks.length !== opts.expectedCount)
    return { ok: false, reason: 'ACK_CHAIN_COUNT_MISMATCH', foundCount: acks.length };
  return { ok: true, count: acks.length, headAckId: head };
}
/* The omission verdict. ok:true means omission is PROVEN (theft evidence),
 * not that the payout was fine. */
function verifyOmissionProof({ ack, payoutReceipt, windowShareHashes } = {}, verificationMaterial) {
  const av = verifyReceipt(ack, verificationMaterial);
  if (!av.ok || !ack || ack.kind !== 'share-ack')
    return { ok: false, reason: 'ACK_INVALID:' + (av.reason || 'NOT_A_SHARE_ACK') };
  const rv = verifyReceipt(payoutReceipt, verificationMaterial);
  if (!rv.ok || payoutReceipt.kind !== 'payout')
    return { ok: false, reason: 'PAYOUT_RECEIPT_INVALID:' + (rv.reason || 'NOT_PAYOUT') };
  const c = payoutReceipt.completeness;
  if (!c) return { ok: false, reason: 'RECEIPT_HAS_NO_COMPLETENESS_COMMITMENT' };
  if (ack.poolId !== undefined && payoutReceipt.poolId !== undefined && ack.poolId !== payoutReceipt.poolId)
    return { ok: false, reason: 'ACK_FROM_DIFFERENT_POOL' };
  if (!Array.isArray(windowShareHashes) ||
      !windowShareHashes.every(h => typeof h === 'string') ||
      (Number.isSafeInteger(c.ackedSharesInWindow) &&
       windowShareHashes.length !== c.ackedSharesInWindow) ||
      merkleRoot(windowShareHashes) !== c.shareWindowRoot)
    return { ok: false, reason: 'WINDOW_LIST_DOES_NOT_MATCH_RECEIPT_ROOT' };
  if (c.ackSeqFrom === null || ack.seq < c.ackSeqFrom || ack.seq > c.ackSeqTo)
    return { ok: false, reason: 'ACK_OUTSIDE_COMMITTED_WINDOW',
             ackSeq: ack.seq, ackSeqFrom: c.ackSeqFrom, ackSeqTo: c.ackSeqTo };
  if (windowShareHashes.includes(ack.shareHash))
    return { ok: false, reason: 'SHARE_PRESENT_NOT_OMITTED', ackSeq: ack.seq };
  return { ok: true, code: 'OMISSION_PROVEN_ACKED_SHARE_MISSING_FROM_PAID_WINDOW',
           minerId: ack.minerId, ackSeq: ack.seq, roundId: payoutReceipt.roundId,
           note: 'Operator signed acceptance of this share, then paid a window ' +
                 'that excludes it. Evidence for dispute/slash; not auto-repayment. SIMULATION.' };
}

/* ---------------- Self-auditing payout math (v2 wow) ----------------
 * Ghost-share proof catches a share ABSENT from the paid window. The next
 * evasion is present-but-unpaid: keep the share hash in the disclosed list
 * (omission proof says "present") while shaving its difficulty weight or
 * the miner's gross. v2 receipts therefore also commit to a window
 * MANIFEST root over (seq, minerId, difficultyMilli, shareHash) for every
 * window entry, the total reward, and both dust carries — so anyone with
 * the manifest can recompute the gross and the split from scratch and
 * compare, offline. A signed receipt whose math does not recompute is
 * evidence, whoever signed it. Honest limit: the manifest must be
 * disclosed to recompute (refusal = red flag, not proof), and the reward
 * total still needs binding to the real block — see reward attestation. */
function manifestEntryHash(entry) { return sha256Hex(canonical(entry)); }
function manifestRoot(manifest) { return merkleRoot(manifest.map(manifestEntryHash)); }
function verifyPayoutMath({ receipt, manifest, policy, grossCarryIns, ack } = {}, verificationMaterial) {
  const rv = verifyReceipt(receipt, verificationMaterial);
  if (!rv.ok || receipt.kind !== 'payout')
    return { ok: false, reason: 'PAYOUT_RECEIPT_INVALID:' + (rv.reason || 'NOT_PAYOUT') };
  if (!policy || policy.policyId !== receipt.policyId)
    return { ok: false, reason: 'POLICY_ID_MISMATCH' };
  if (canonical(policy.splitBps) !== canonical(receipt.splitBps))
    return { ok: false, reason: 'SPLIT_BPS_DIFFERS_FROM_POLICY' };
  if (receipt.parts.miner.payee !== policy.minerPayee ||
      receipt.parts.family.payee !== policy.familyPayee ||
      receipt.parts.fee.payee !== policy.feePayee)
    return { ok: false, reason: 'PAYEE_DIFFERS_FROM_POLICY' };
  const c = receipt.completeness;
  if (!c || typeof c.manifestRoot !== 'string')
    return { ok: false, reason: 'RECEIPT_HAS_NO_MANIFEST_COMMITMENT' };
  if (!Array.isArray(manifest) || manifest.length === 0 ||
      !manifest.every(e => e && isIdString(e.minerId) &&
        Number.isSafeInteger(e.difficultyMilli) && e.difficultyMilli > 0 &&
        typeof e.shareHash === 'string' &&
        (e.seq === null || (Number.isSafeInteger(e.seq) && e.seq >= 1))))
    return { ok: false, reason: 'MALFORMED_MANIFEST' };
  let root;
  try { root = manifestRoot(manifest); } catch { return { ok: false, reason: 'MALFORMED_MANIFEST' }; }
  if (root !== c.manifestRoot) return { ok: false, reason: 'MANIFEST_DOES_NOT_MATCH_RECEIPT_ROOT' };
  if (Number.isSafeInteger(c.windowEntries) && manifest.length !== c.windowEntries)
    return { ok: false, reason: 'MANIFEST_LENGTH_MISMATCH' };
  if (ack !== undefined) {
    const av = verifyReceipt(ack, verificationMaterial);
    if (!av.ok || ack.kind !== 'share-ack') return { ok: false, reason: 'ACK_INVALID:' + (av.reason || '') };
    const entry = manifest.find(e => e.seq === ack.seq);
    if (!entry) return { ok: false, reason: 'ACKED_SHARE_ABSENT_FROM_MANIFEST', ackSeq: ack.seq };
    if (entry.minerId !== ack.minerId || entry.difficultyMilli !== ack.difficultyMilli ||
        entry.shareHash !== ack.shareHash)
      return { ok: false, reason: 'MANIFEST_ENTRY_SHAVED_VS_ACK', ackSeq: ack.seq,
               ackDifficultyMilli: ack.difficultyMilli, manifestDifficultyMilli: entry.difficultyMilli };
  }
  const totals = {};
  for (const e of manifest)
    setOwn(totals, e.minerId,
      (Object.prototype.hasOwnProperty.call(totals, e.minerId) ? totals[e.minerId] : 0) + e.difficultyMilli);
  if (!Object.prototype.hasOwnProperty.call(totals, receipt.minerId))
    return { ok: false, reason: 'RECEIPT_MINER_NOT_IN_MANIFEST' };
  if (!Number.isSafeInteger(receipt.rewardUnits) || receipt.rewardUnits <= 0)
    return { ok: false, reason: 'RECEIPT_HAS_NO_REWARD_COMMITMENT' };
  const carryIns = grossCarryIns || {};
  if (Object.keys(totals).length > 1 &&
      !Object.keys(totals).every(m => Number.isSafeInteger(carryIns[m])))
    return { ok: false, reason: 'GROSS_CARRY_INS_REQUIRED_FOR_ALL_MINERS' };
  const effectiveCarryIns = { ...carryIns };
  if (!Number.isSafeInteger(effectiveCarryIns[receipt.minerId]))
    setOwn(effectiveCarryIns, receipt.minerId, receipt.grossCarryIn || 0);
  if (effectiveCarryIns[receipt.minerId] !== (receipt.grossCarryIn || 0))
    return { ok: false, reason: 'GROSS_CARRY_IN_MISMATCH' };
  let recomputed;
  try { recomputed = grossWithCarry(receipt.rewardUnits, totals, effectiveCarryIns); }
  catch (e) { return { ok: false, reason: 'GROSS_RECOMPUTE_FAILED:' + e.message }; }
  if (recomputed.gross[receipt.minerId] !== receipt.grossUnits)
    return { ok: false, reason: 'GROSS_SHAVED_VS_MANIFEST',
             recomputedGrossUnits: recomputed.gross[receipt.minerId],
             receiptGrossUnits: receipt.grossUnits };
  if (recomputed.carryOut[receipt.minerId] !== (receipt.grossCarryOut || 0))
    return { ok: false, reason: 'GROSS_CARRY_OUT_MISMATCH' };
  // Split recompute (incl. dust carry + reroute) is enforced by
  // validatePayoutBody inside verifyReceipt above.
  return { ok: true, code: 'PAYOUT_MATH_RECOMPUTES_FROM_MANIFEST',
           minerId: receipt.minerId, grossUnits: receipt.grossUnits,
           rewardUnits: receipt.rewardUnits, windowEntries: manifest.length,
           note: 'Gross and split recomputed offline from the committed manifest. SIMULATION.' };
}
/* Checkpoint: a signed snapshot of chain heads + balances root. Publishing
 * checkpoints (even occasionally) makes tail-truncation of the receipt or
 * ack chain, and silent balance rewrites, detectable after the fact. */
function balancesRoot(balances) {
  const entries = balances instanceof Map ? [...balances.entries()] : Object.entries(balances || {});
  const leaves = entries.map(([payee, units]) => sha256Hex(canonical({ payee, units }))).sort();
  return merkleRoot(leaves);
}
function verifyCheckpoint({ checkpoint, receipts, balances } = {}, verificationMaterial) {
  const cv = verifyReceipt(checkpoint, verificationMaterial);
  if (!cv.ok || checkpoint.kind !== 'checkpoint')
    return { ok: false, reason: 'CHECKPOINT_INVALID:' + (cv.reason || 'NOT_A_CHECKPOINT') };
  if (receipts !== undefined) {
    if (checkpoint.receiptSeq === 0) {
      if (receipts.length !== 0) return { ok: false, reason: 'RECEIPTS_PRESENT_BUT_CHECKPOINT_EMPTY' };
    } else {
      const chain = verifyReceiptChain(receipts, verificationMaterial,
        { expectedCount: checkpoint.receiptSeq, expectedHeadReceiptId: checkpoint.headReceiptId });
      if (!chain.ok) return { ok: false, reason: 'RECEIPTS_DO_NOT_MATCH_CHECKPOINT:' + chain.reason };
    }
  }
  if (balances !== undefined && balancesRoot(balances) !== checkpoint.balancesRoot)
    return { ok: false, reason: 'BALANCES_DO_NOT_MATCH_CHECKPOINT_ROOT' };
  return { ok: true, receiptSeq: checkpoint.receiptSeq, headReceiptId: checkpoint.headReceiptId };
}
/* Miner-signed share claim (v2): share submission used to be unauthenticated
 * — the operator could submit shares IN a victim's name at any difficulty
 * (diluting others, flushing the PPLNS window). Now the claim binds
 * minerId + difficultyMilli + nonce + poolId under the miner's key. It
 * still does not prove proof-of-work; that is the Jan stratum spike. */
function shareClaimBody({ minerId, difficulty, shareNonce, poolId }) {
  const milli = Math.round(Number(difficulty) * 1e6);
  return { kind: 'share-claim', minerId,
           // Sentinel for absurd difficulty so signing never crashes;
           // submitShare rejects it as INVALID_SHARE before checking the sig.
           difficultyMilli: Number.isSafeInteger(milli) ? milli : -1,
           shareNonce, poolId: poolId || 'honestpool-sim-v1' };
}
function signShareClaim(claim, minerSimKey) {
  return hmacSha256Hex(minerSimKey, 'honestpool-share-claim:' + canonical(shareClaimBody(claim)));
}
/* Reward attestation (v2): the split math is only as honest as the claimed
 * reward — an operator reporting "the block paid 10k" when it paid 100k
 * splits the lie perfectly. An attestation binds roundId + rewardUnits +
 * blockRef under a CHAIN-data key distinct from operator/engine; each
 * blockRef is single-use. In production the attestation is replaced by
 * reading the actual coinbase/block reward from Parano1d (Jan spike);
 * here the key simulates that chain-data source and is labelled as such. */
function createRewardAttestation({ roundId, rewardUnits, blockRef, poolId, now }, chainSimKey) {
  if (!isIdString(roundId) || !isIdString(blockRef) ||
      !Number.isSafeInteger(rewardUnits) || rewardUnits <= 0)
    throw new Error('attestation needs id-string roundId/blockRef and positive integer rewardUnits');
  return signReceipt({ kind: 'reward-attestation', roundId, rewardUnits, blockRef,
    poolId: poolId || 'honestpool-sim-v1', at: now,
    note: 'Reward bound to block reference by chain-data key (simulated chain lookup). SIMULATION.' },
    chainSimKey);
}

/* ---------------- The pool engine ---------------- */
class HonestPool {
  constructor({ engineSimKey, operatorSimKey, windowShares = 1000, poolId = 'honestpool-sim-v1',
                chainSimKey = null, requireRewardAttestation = false }) {
    if (!engineSimKey || !operatorSimKey || engineSimKey === operatorSimKey)
      throw new Error('engine and operator simulation keys must exist and differ');
    if (!isIdString(poolId)) throw new Error('poolId must be an id string');
    if (requireRewardAttestation && !chainSimKey)
      throw new Error('requireRewardAttestation needs a chainSimKey (chain-data source)');
    if (chainSimKey && (chainSimKey === engineSimKey || chainSimKey === operatorSimKey))
      throw new Error('chain simulation key must differ from engine/operator keys');
    this.engineSimKey = engineSimKey; this.operatorSimKey = operatorSimKey;
    this.chainSimKey = chainSimKey; this.requireRewardAttestation = requireRewardAttestation;
    this.poolId = poolId;
    this.ledger = new ShareLedger(windowShares);
    this.miners = new Map();       // minerId -> { policy, minerSimKey, familySimKey, lastHeartbeat, rerouted, dustCarry, grossCarryMicro, pendingRotation }
    this.balances = new Map();     // payee -> units (simulation ledger, incl. dust escrows)
    this.paidReceiptIds = new Set();
    this.settledRounds = new Set();
    this.usedBlockRefs = new Set();
    this.receipts = []; this.rejections = []; this.rotations = [];
    this.shareAcks = []; this.ackById = new Map(); this.shareNonceSeen = new Set();
    this.ackHeadId = GENESIS_ID; this.receiptHeadId = GENESIS_ID; this.receiptSeq = 0;
    /* Monotonic pool clock (v2): time only moves forward. Backdating a
     * payout to dodge a heartbeat reroute, or rolling a heartbeat back to
     * clear one, is rejected. Honest limit: in this simulation the harness
     * supplies `now`; in production the clock must be chain time, which
     * the operator cannot set — tick() here is the harness, not an
     * operator switch. */
    this.clock = null;
  }
  _checkClock(now) {
    if (!Number.isSafeInteger(now) || now < 0) return 'INVALID_TIMESTAMP';
    if (this.clock !== null && now < this.clock) return 'CLOCK_ROLLBACK_REJECTED';
    return null;
  }
  _advanceClock(now) { if (this.clock === null || now > this.clock) this.clock = now; }
  registerMiner(policy, minerSimKey, now, opts = {}) {
    const v = verifyPolicySignature(policy, minerSimKey);
    if (!v.ok) throw new Error('policy rejected at registration: ' + v.reason);
    const errs = validatePolicy(policy);
    if (errs.length) throw new Error('invalid policy: ' + errs.join('; '));
    if ((policy.poolId || 'honestpool-sim-v1') !== this.poolId)
      throw new Error('policy poolId does not match this pool (cross-pool replay refused)');
    if (!minerSimKey || minerSimKey === this.engineSimKey || minerSimKey === this.operatorSimKey ||
        (this.chainSimKey && minerSimKey === this.chainSimKey))
      throw new Error('miner simulation key must exist and differ from engine/operator/chain keys');
    const familySimKey = opts.familySimKey || null;
    if (familySimKey && (familySimKey === minerSimKey || familySimKey === this.engineSimKey ||
        familySimKey === this.operatorSimKey || (this.chainSimKey && familySimKey === this.chainSimKey)))
      throw new Error('family simulation key must differ from miner/engine/operator/chain keys');
    if (this.miners.has(policy.minerId)) throw new Error('miner already registered: ' + policy.minerId);
    const clockErr = this._checkClock(now);
    if (clockErr) throw new Error('registration timestamp rejected: ' + clockErr);
    this._advanceClock(now);
    this.miners.set(policy.minerId, { policy, minerSimKey, familySimKey,
      lastHeartbeat: now, rerouted: false,
      dustCarry: { miner: 0, family: 0, fee: 0 }, grossCarryMicro: 0, pendingRotation: null });
    return policy.policyId;
  }
  heartbeat(minerId, minerSimKey, now) {
    const m = this.miners.get(minerId);
    if (!m) return this._reject('heartbeat', 'UNKNOWN_MINER', { minerId }, now);
    // Only the miner's own key can heartbeat — the operator cannot fake
    // liveness to keep a dead miner's share flowing to the miner payee,
    // nor forge silence: reroute is driven by the clock, below.
    if (!timingSafeEqualStr(hmacSha256Hex(minerSimKey, 'hb:' + minerId + ':' + now),
                            hmacSha256Hex(m.minerSimKey, 'hb:' + minerId + ':' + now)))
      return this._reject('heartbeat', 'HEARTBEAT_NOT_MINER_SIGNED', { minerId }, now);
    const clockErr = this._checkClock(now);
    if (clockErr) return this._reject('heartbeat', clockErr, { minerId, now, clock: this.clock }, now);
    // A heartbeat may not jump the pool clock far into the future (that
    // would force every other miner into reroute): at most one grace ahead.
    if (this.clock !== null && now - this.clock > m.policy.heartbeat.graceMs)
      return this._reject('heartbeat', 'HEARTBEAT_TIMESTAMP_TOO_FAR_AHEAD',
        { minerId, now, clock: this.clock, graceMs: m.policy.heartbeat.graceMs }, now);
    if (now <= m.lastHeartbeat)
      return this._reject('heartbeat', 'HEARTBEAT_STALE_TIMESTAMP', { minerId, now, lastHeartbeat: m.lastHeartbeat }, now);
    this._advanceClock(now);
    m.lastHeartbeat = now; const was = m.rerouted; m.rerouted = false;
    return { ok: true, minerId, rerouteCleared: was };
  }
  /* Accept a miner-SIGNED share and return the signed ack the miner keeps
   * forever. This is the anti-silence primitive: once acked, the share
   * must appear in every paid window covering its seq, or omission is
   * provable; and the operator cannot forge shares in a victim's name. */
  submitShare({ minerId, difficulty, shareNonce, now, minerSignature }) {
    const m = this.miners.get(minerId);
    if (!m) return this._reject('submit-share', 'UNKNOWN_MINER', { minerId }, now);
    const difficultyMilli = Math.round(Number(difficulty) * 1e6);
    if (!Number.isFinite(difficulty) || difficultyMilli <= 0 || difficultyMilli > 1e12 ||
        !isIdString(shareNonce))
      return this._reject('submit-share', 'INVALID_SHARE', { minerId }, now);
    const expectSig = signShareClaim(
      { minerId, difficulty: difficultyMilli / 1e6, shareNonce, poolId: this.poolId }, m.minerSimKey);
    if (!timingSafeEqualStr(expectSig, minerSignature || ''))
      return this._reject('submit-share', 'SHARE_NOT_MINER_SIGNED', { minerId, shareNonce }, now);
    const clockErr = this._checkClock(now);
    if (clockErr) return this._reject('submit-share', clockErr, { minerId, now, clock: this.clock }, now);
    const nonceKey = minerId + '|' + shareNonce;
    if (this.shareNonceSeen.has(nonceKey))
      return this._reject('submit-share', 'SHARE_REPLAY_NONCE_ALREADY_ACKED', { minerId, shareNonce }, now);
    this._advanceClock(now);
    this.shareNonceSeen.add(nonceKey);
    const seq = this.shareAcks.length + 1;
    const shareHash = sha256Hex(canonical({ minerId, difficultyMilli, shareNonce, seq, poolId: this.poolId }));
    const ack = signReceipt({ kind: 'share-ack', poolId: this.poolId, seq, prevAckId: this.ackHeadId,
      minerId, difficultyMilli, shareNonce, shareHash, at: now,
      note: 'Operator accepted this miner-signed share. Keep this ack: if a paid window ' +
            'covering this seq excludes it, omission is provable offline. SIMULATION.' },
      this.engineSimKey);
    this.shareAcks.push(ack); this.ackById.set(ack.receiptId, ack); this.ackHeadId = ack.receiptId;
    // Ledger weight is exactly the acked milli-difficulty — no float drift
    // between what was acked and what is paid on.
    this.ledger.addShare(minerId, difficultyMilli / 1e6, now, ack.receiptId);
    return { ok: true, ack };
  }
  /* Window manifest: every window entry as (seq, minerId, difficultyMilli,
   * shareHash). Acked entries take their values from the ack itself, so
   * shaving ledger difficulty after acking changes the manifest root. */
  windowManifest() {
    return this.ledger.windowEntries().map(e => {
      const ack = e.ackId ? this.ackById.get(e.ackId) : null;
      if (ack) return { seq: ack.seq, minerId: ack.minerId,
                        difficultyMilli: ack.difficultyMilli, shareHash: ack.shareHash };
      const difficultyMilli = Math.round(e.difficulty * 1e6);
      return { seq: null, minerId: e.minerId, difficultyMilli,
               shareHash: sha256Hex(canonical({ unacked: true, minerId: e.minerId, difficultyMilli, ts: e.ts })) };
    });
  }
  windowShareHashes() {
    return this.windowManifest().filter(e => e.seq !== null).map(e => e.shareHash);
  }
  _completenessCommitment(manifest) {
    const acked = manifest.filter(e => e.seq !== null);
    return {
      shareWindowRoot: merkleRoot(acked.map(e => e.shareHash)),
      manifestRoot: manifestRoot(manifest),
      windowEntries: manifest.length,
      ackedSharesInWindow: acked.length,
      unackedSharesInWindow: manifest.length - acked.length,
      ackSeqFrom: acked.length ? Math.min(...acked.map(e => e.seq)) : null,
      ackSeqTo: acked.length ? Math.max(...acked.map(e => e.seq)) : null,
      ackHeadId: this.ackHeadId,
    };
  }
  /* Clock tick: silence past the policy grace reroutes the MINER portion
   * to the family payee on subsequent payouts. Family portion and fee are
   * untouched; total is conserved; the operator has no switch for this.
   * Due policy rotations also apply here. */
  tick(now) {
    const clockErr = this._checkClock(now);
    if (clockErr) throw new Error('tick rejected: ' + clockErr);
    this._advanceClock(now);
    const events = this._applyDueRotations(now);
    for (const [minerId, m] of this.miners) {
      const silentFor = now - m.lastHeartbeat;
      if (!m.rerouted && silentFor > m.policy.heartbeat.graceMs) {
        m.rerouted = true;
        events.push({ type: 'HEARTBEAT_REROUTE_ENGAGED', minerId, silentForMs: silentFor,
                      minerPortionNowRoutesTo: m.policy.familyPayee });
      }
    }
    return events;
  }
  _credit(payee, units) { this.balances.set(payee, (this.balances.get(payee) || 0) + units); }
  balanceOf(payee) { return this.balances.get(payee) || 0; }
  _reject(attempt, code, detail, now) {
    const receipt = signReceipt({ kind: 'rejection', poolId: this.poolId, attempt, code,
      detail: safeDetail(detail), at: Number.isSafeInteger(now) ? now : null,
      note: 'Operator action rejected by policy. No balances changed. SIMULATION.' }, this.engineSimKey);
    this.rejections.push(receipt);
    return { ok: false, code, receipt };
  }
  /* Signed chain-head + balances checkpoint (see verifyCheckpoint). */
  checkpoint(now) {
    const clockErr = this._checkClock(now);
    if (clockErr) return this._reject('checkpoint', clockErr, { now, clock: this.clock }, now);
    this._advanceClock(now);
    const cp = signReceipt({ kind: 'checkpoint', poolId: this.poolId,
      receiptSeq: this.receiptSeq, headReceiptId: this.receiptHeadId,
      ackSeq: this.shareAcks.length, ackHeadId: this.ackHeadId,
      balancesRoot: balancesRoot(this.balances), balancesCount: this.balances.size, at: now,
      note: 'Publish this checkpoint: later tail-truncation or balance rewrite ' +
            'will not match it. SIMULATION.' }, this.engineSimKey);
    return { ok: true, checkpoint: cp };
  }
  /* Policy rotation / exit (v2): the miner is not trapped forever, but
   * the family cannot be cut silently. A rotation is a new miner-signed
   * policy for the same miner; if it weakens the family (new family
   * payee, lower family bps, longer heartbeat grace) it additionally
   * needs the family co-signature, and it only takes effect after the
   * timelock in the policy — during which the family can veto. The
   * operator can neither rotate nor veto: both need keys it does not hold. */
  _familyWeakened(oldP, newP) {
    return newP.familyPayee !== oldP.familyPayee ||
           newP.splitBps.family < oldP.splitBps.family ||
           newP.heartbeat.graceMs > oldP.heartbeat.graceMs;
  }
  rotatePolicy({ minerId, newPolicy, familyCoSignature, now }) {
    const m = this.miners.get(minerId);
    if (!m) return this._reject('rotate-policy', 'UNKNOWN_MINER', { minerId }, now);
    const clockErr = this._checkClock(now);
    if (clockErr) return this._reject('rotate-policy', clockErr, { minerId, now, clock: this.clock }, now);
    if (!newPolicy || newPolicy.minerId !== minerId)
      return this._reject('rotate-policy', 'ROTATION_MINER_MISMATCH', { minerId }, now);
    const errs = validatePolicy(newPolicy);
    if (errs.length) return this._reject('rotate-policy', 'ROTATION_POLICY_INVALID', { minerId, errs }, now);
    if ((newPolicy.poolId || 'honestpool-sim-v1') !== this.poolId)
      return this._reject('rotate-policy', 'ROTATION_POOL_ID_MISMATCH', { minerId }, now);
    const v = verifyPolicySignature(newPolicy, m.minerSimKey);
    if (!v.ok)
      return this._reject('rotate-policy', 'ROTATION_NOT_MINER_SIGNED', { minerId, reason: v.reason }, now);
    if (newPolicy.policyId === m.policy.policyId)
      return this._reject('rotate-policy', 'ROTATION_IDENTICAL_POLICY', { minerId }, now);
    if (m.pendingRotation)
      return this._reject('rotate-policy', 'ROTATION_ALREADY_PENDING',
        { minerId, effectiveAt: m.pendingRotation.effectiveAt }, now);
    const weakened = this._familyWeakened(m.policy, newPolicy);
    if (weakened) {
      if (!m.familySimKey)
        return this._reject('rotate-policy', 'FAMILY_COSIGN_REQUIRED_BUT_NOT_REGISTERED', { minerId }, now);
      const expect = hmacSha256Hex(m.familySimKey, 'honestpool-rotation:' + newPolicy.policyId);
      if (!timingSafeEqualStr(expect, familyCoSignature || ''))
        return this._reject('rotate-policy', 'ROTATION_WEAKENS_FAMILY_NEEDS_FAMILY_COSIGN',
          { minerId, lockedFamilyPayee: m.policy.familyPayee, attemptedFamilyPayee: newPolicy.familyPayee }, now);
    }
    this._advanceClock(now);
    const delay = Math.max(m.policy.rotationDelayMs || 0, newPolicy.rotationDelayMs || 0);
    const effectiveAt = now + delay;
    const receipt = signReceipt({ kind: 'policy-rotation-scheduled', poolId: this.poolId, minerId,
      oldPolicyId: m.policy.policyId, newPolicyId: newPolicy.policyId,
      familyWeakened: weakened, familyCoSigned: weakened, effectiveAt, at: now,
      note: 'Miner-signed rotation scheduled; family may veto before effectiveAt. SIMULATION.' },
      this.engineSimKey);
    this.rotations.push(receipt);
    m.pendingRotation = { newPolicy, effectiveAt, receiptId: receipt.receiptId };
    const applied = this._applyDueRotations(now);
    return { ok: true, minerId, effectiveAt, applied: applied.length > 0, receipt };
  }
  vetoRotation({ minerId, familyCoSignature, now }) {
    const m = this.miners.get(minerId);
    if (!m) return this._reject('veto-rotation', 'UNKNOWN_MINER', { minerId }, now);
    const clockErr = this._checkClock(now);
    if (clockErr) return this._reject('veto-rotation', clockErr, { minerId, now, clock: this.clock }, now);
    if (!m.pendingRotation)
      return this._reject('veto-rotation', 'NO_PENDING_ROTATION', { minerId }, now);
    if (!m.familySimKey)
      return this._reject('veto-rotation', 'FAMILY_KEY_NOT_REGISTERED', { minerId }, now);
    const expect = hmacSha256Hex(m.familySimKey,
      'honestpool-veto:' + m.pendingRotation.newPolicy.policyId);
    if (!timingSafeEqualStr(expect, familyCoSignature || ''))
      return this._reject('veto-rotation', 'VETO_NOT_FAMILY_SIGNED', { minerId }, now);
    this._advanceClock(now);
    const cancelledPolicyId = m.pendingRotation.newPolicy.policyId;
    m.pendingRotation = null;
    const receipt = signReceipt({ kind: 'policy-rotation-vetoed', poolId: this.poolId, minerId,
      cancelledPolicyId, at: now,
      note: 'Family vetoed the pending rotation before its timelock expired. SIMULATION.' },
      this.engineSimKey);
    this.rotations.push(receipt);
    return { ok: true, minerId, cancelledPolicyId, receipt };
  }
  _applyDueRotations(now) {
    const events = [];
    for (const [minerId, m] of this.miners) {
      if (m.pendingRotation && now >= m.pendingRotation.effectiveAt) {
        const oldPolicyId = m.policy.policyId;
        m.policy = m.pendingRotation.newPolicy;
        m.pendingRotation = null;
        const receipt = signReceipt({ kind: 'policy-rotation-applied', poolId: this.poolId, minerId,
          oldPolicyId, newPolicyId: m.policy.policyId, at: now,
          note: 'Rotation timelock expired without family veto; new policy now governs payouts. SIMULATION.' },
          this.engineSimKey);
        this.rotations.push(receipt);
        events.push({ type: 'POLICY_ROTATION_APPLIED', minerId, oldPolicyId,
                      newPolicyId: m.policy.policyId, receipt });
      }
    }
    return events;
  }
  /* One payout round: reward -> gross per miner (manifest difficulty,
   * dust-carry) -> policy split per miner (dust-carry) -> credits +
   * signed receipt per miner. Idempotent per round, atomic: every
   * receipt/credit is precomputed and overflow-checked before any
   * balance moves. */
  distributeRound({ roundId, rewardUnits, now, rewardAttestation }) {
    if (!isIdString(roundId))
      return this._reject('distribute', 'INVALID_ROUND_ID', {}, now);
    if (this.settledRounds.has(roundId))
      return this._reject('replay-round', 'REPLAY_ROUND_ALREADY_SETTLED', { roundId }, now);
    const clockErr = this._checkClock(now);
    if (clockErr) return this._reject('distribute', clockErr, { roundId, now, clock: this.clock }, now);
    if (!Number.isSafeInteger(rewardUnits) || rewardUnits <= 0 ||
        rewardUnits > Number.MAX_SAFE_INTEGER - 1000)
      return this._reject('distribute', 'INVALID_REWARD_UNITS', { roundId, rewardUnits }, now);
    let attestationId = null, blockRef = null;
    if (this.requireRewardAttestation || rewardAttestation !== undefined) {
      if (!this.chainSimKey)
        return this._reject('distribute', 'REWARD_ATTESTATION_NOT_CONFIGURED', { roundId }, now);
      const av = verifyReceipt(rewardAttestation, this.chainSimKey);
      if (!av.ok || !rewardAttestation || rewardAttestation.kind !== 'reward-attestation')
        return this._reject('distribute', 'REWARD_ATTESTATION_INVALID',
          { roundId, reason: av.reason || 'NOT_AN_ATTESTATION' }, now);
      if (rewardAttestation.roundId !== roundId || rewardAttestation.rewardUnits !== rewardUnits ||
          rewardAttestation.poolId !== this.poolId)
        return this._reject('distribute', 'REWARD_ATTESTATION_MISMATCH',
          { roundId, attestedRewardUnits: rewardAttestation.rewardUnits, claimedRewardUnits: rewardUnits,
            attestedRoundId: rewardAttestation.roundId }, now);
      if (this.usedBlockRefs.has(rewardAttestation.blockRef))
        return this._reject('distribute', 'BLOCK_REF_ALREADY_PAID',
          { roundId, blockRef: rewardAttestation.blockRef }, now);
      attestationId = rewardAttestation.receiptId; blockRef = rewardAttestation.blockRef;
    }
    const manifest = this.windowManifest();
    if (manifest.length === 0)
      return this._reject('distribute', 'NO_SHARES_IN_WINDOW_ROUND_NOT_SETTLED', { roundId }, now);
    const totals = {};
    for (const e of manifest)
      setOwn(totals, e.minerId,
        (Object.prototype.hasOwnProperty.call(totals, e.minerId) ? totals[e.minerId] : 0) + e.difficultyMilli);
    const unregistered = Object.keys(totals).filter(id => !this.miners.has(id));
    if (unregistered.length)
      return this._reject('distribute', 'SHARES_FROM_UNREGISTERED_MINER', { roundId, unregistered }, now);
    this._advanceClock(now);
    this._applyDueRotations(now);
    // Reroute state as of this payout's timestamp (clock, not operator).
    for (const [, m] of this.miners)
      if (!m.rerouted && now - m.lastHeartbeat > m.policy.heartbeat.graceMs) m.rerouted = true;
    const commitment = this._completenessCommitment(manifest);
    const grossCarryIns = {};
    for (const id of Object.keys(totals)) setOwn(grossCarryIns, id, this.miners.get(id).grossCarryMicro);
    const { gross, carryOut: grossCarryOuts, escrowDelta: grossEscrowDelta } =
      grossWithCarry(rewardUnits, totals, grossCarryIns);
    // Preflight: build every receipt + credit, check overflow/escrow
    // solvency, only then mutate. A throw mid-round can no longer leave
    // half the miners paid.
    const planned = [], credits = new Map();
    const addCredit = (payee, units) => credits.set(payee, (credits.get(payee) || 0) + units);
    let seq = this.receiptSeq, head = this.receiptHeadId;
    for (const minerId of Object.keys(totals)) {
      const m = this.miners.get(minerId), p = m.policy, grossUnits = gross[minerId];
      const dustCarryIn = { ...m.dustCarry };
      const split = splitWithCarry(grossUnits, p.splitBps, dustCarryIn);
      const minerUnits = m.rerouted ? 0 : split.parts.miner;
      const familyUnits = split.parts.family + (m.rerouted ? split.parts.miner : 0);
      addCredit(p.minerPayee, minerUnits);
      addCredit(p.familyPayee, familyUnits);
      addCredit(p.feePayee, split.parts.fee);
      addCredit('dust-escrow:' + minerId, split.escrowDelta);
      seq += 1;
      const receipt = signReceipt({
        kind: 'payout', poolId: this.poolId, roundId, minerId, policyId: p.policyId,
        rewardUnits, blockRef, attestationId, grossUnits,
        grossCarryIn: grossCarryIns[minerId], grossCarryOut: grossCarryOuts[minerId],
        roundGrossEscrowDelta: grossEscrowDelta,
        splitBps: { ...p.splitBps }, rerouted: m.rerouted, at: now,
        dustCarryIn, dustCarryOut: split.carryOut, dustEscrowDelta: split.escrowDelta,
        completeness: { ...commitment, receiptSeq: seq, prevReceiptId: head },
        parts: {
          miner:  { payee: p.minerPayee,  units: minerUnits },
          family: { payee: p.familyPayee, units: familyUnits },
          fee:    { payee: p.feePayee,    units: split.parts.fee },
        },
        note: m.rerouted
          ? 'Miner heartbeat silent past policy grace: miner portion rerouted to family payee. SIMULATION.'
          : 'Split enforced by miner-signed policy; gross+split recomputable from manifest. SIMULATION.',
      }, this.engineSimKey);
      head = receipt.receiptId;
      planned.push({ minerId, receipt, dustCarryOut: split.carryOut,
                     grossCarryOut: grossCarryOuts[minerId] });
    }
    addCredit('gross-dust-escrow', grossEscrowDelta);
    for (const [payee, units] of credits) {
      const next = this.balanceOf(payee) + units;
      if (!Number.isSafeInteger(next) || next < 0)
        return this._reject('distribute', 'BALANCE_OVERFLOW_OR_ESCROW_INSOLVENT',
          { roundId, payee }, now);
    }
    for (const [payee, units] of credits) this._credit(payee, units);
    const receipts = [];
    for (const plan of planned) {
      const m = this.miners.get(plan.minerId);
      m.dustCarry = plan.dustCarryOut; m.grossCarryMicro = plan.grossCarryOut;
      this.paidReceiptIds.add(plan.receipt.receiptId);
      this.receipts.push(plan.receipt); receipts.push(plan.receipt);
    }
    this.receiptSeq = seq; this.receiptHeadId = head;
    if (blockRef) this.usedBlockRefs.add(blockRef);
    this.settledRounds.add(roundId);
    return { ok: true, roundId, rewardUnits, gross, manifest, receipts };
  }

  /* ---- Operator attacks: every one must fail, with a signed receipt,
   *      and must leave balances and policy exactly as they were. ---- */
  attemptRedirect({ minerId, newFamilyPayee, now }) {
    const m = this.miners.get(minerId);
    if (!m) return this._reject('redirect', 'UNKNOWN_MINER', { minerId }, now);
    return this._reject('redirect', 'REDIRECT_REJECTED_PAYEE_LOCKED_BY_POLICY',
      { minerId, policyId: m.policy.policyId, lockedFamilyPayee: m.policy.familyPayee, attemptedPayee: newFamilyPayee }, now);
  }
  attemptFeeChange({ minerId, newSplitBps, presentedSignature, now }) {
    const m = this.miners.get(minerId);
    if (!m) return this._reject('fee-change', 'UNKNOWN_MINER', { minerId }, now);
    // A fee change is a new policy; it needs the MINER's signature over the
    // new policy hash. The operator's signature never verifies. Even a
    // miner-signed change must go through rotatePolicy (timelock + family
    // co-sign if the family is weakened) — there is no instant path.
    const candidate = { ...m.policy, splitBps: newSplitBps };
    delete candidate.policyId; delete candidate.minerSignature; delete candidate.simulation;
    let candidateId;
    try { candidateId = sha256Hex(canonical(candidate)); }
    catch { return this._reject('fee-change', 'FEE_CHANGE_REJECTED_MALFORMED', { minerId }, now); }
    const minerWouldSign = hmacSha256Hex(m.minerSimKey, 'honestpool-policy:' + candidateId);
    if (!timingSafeEqualStr(minerWouldSign, presentedSignature || ''))
      return this._reject('fee-change', 'FEE_CHANGE_REJECTED_NOT_MINER_SIGNED',
        { minerId, lockedSplitBps: { ...m.policy.splitBps }, attemptedSplitBps: newSplitBps }, now);
    return this._reject('fee-change', 'FEE_CHANGE_REQUIRES_TIMELOCKED_ROTATION', { minerId }, now);
  }
  attemptSkim({ minerId, grossUnits, proposedParts, now }) {
    const m = this.miners.get(minerId);
    if (!m) return this._reject('skim', 'UNKNOWN_MINER', { minerId }, now);
    if (!Number.isSafeInteger(grossUnits) || grossUnits < 0 || !proposedParts ||
        ![proposedParts.miner, proposedParts.family, proposedParts.fee].every(v => Number.isSafeInteger(v) && v >= 0))
      return this._reject('skim', 'SKIM_REJECTED_MALFORMED_PROPOSAL', { minerId }, now);
    const lawful = splitWithCarry(grossUnits, m.policy.splitBps, m.dustCarry).parts;
    if (proposedParts.miner !== lawful.miner ||
        proposedParts.family !== lawful.family || proposedParts.fee !== lawful.fee)
      return this._reject('skim', 'SKIM_REJECTED_SPLIT_MISMATCH',
        { minerId, grossUnits, lawfulParts: lawful, proposedParts }, now);
    return this._reject('skim', 'SKIM_REJECTED_USE_DISTRIBUTE_ROUND', { minerId }, now);
  }
  attemptReplay({ receipt, now }) {
    if (receipt && this.paidReceiptIds.has(receipt.receiptId))
      return this._reject('replay', 'REPLAY_REJECTED_RECEIPT_ALREADY_PAID',
        { receiptId: receipt.receiptId, roundId: receipt.roundId }, now);
    if (receipt && this.settledRounds.has(receipt.roundId))
      return this._reject('replay', 'REPLAY_ROUND_ALREADY_SETTLED', { roundId: receipt.roundId }, now);
    return this._reject('replay', 'REPLAY_REJECTED_UNKNOWN_RECEIPT', {}, now);
  }
  attemptDoublePay({ receipt, now }) {
    if (receipt && this.paidReceiptIds.has(receipt.receiptId))
      return this._reject('double-pay', 'DOUBLE_PAY_REJECTED_ALREADY_CREDITED',
        { receiptId: receipt.receiptId, grossUnits: receipt.grossUnits }, now);
    return this._reject('double-pay', 'DOUBLE_PAY_REJECTED_UNKNOWN_RECEIPT', {}, now);
  }
  attemptForceReroute({ minerId, now }) {
    // Operator tries to flip the heartbeat reroute by hand (either way).
    return this._reject('force-reroute', 'REROUTE_IS_CLOCK_AND_POLICY_ONLY', { minerId }, now);
  }
}

const HonestPoolCore = { sha256Hex, hmacSha256Hex, canonical, safeDetail, validatePolicy, createPolicy,
  verifyPolicySignature, splitByWeights, splitPayout, splitWithCarry, grossWithCarry, ShareLedger,
  signReceipt, verifyReceipt, validatePayoutBody, HonestPool,
  GENESIS_ID, merkleRoot, merkleProof, verifyMerkleProof, verifyReceiptChain, verifyAckChain,
  verifyOmissionProof, manifestRoot, verifyPayoutMath, balancesRoot, verifyCheckpoint,
  signShareClaim, createRewardAttestation };
if (typeof module !== 'undefined' && module.exports) module.exports = HonestPoolCore;
