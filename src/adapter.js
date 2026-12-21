'use strict';
/*
 * Chain adapter interface — the seam between this local simulation and a
 * real Parano1d ABI3 policy. Nothing in this file talks to a network,
 * wallet, or chain. SimulatedAdapter is the only working implementation.
 * Abi3Adapter is a deliberate stub: every method throws NOT_IMPLEMENTED
 * until the Jan 1–3 spike proves (or kills) the mechanism on mainnet
 * with tiny amounts. It must never silently fall back to simulation.
 *
 * Interface a real adapter must implement:
 *   registerPolicy(policy, minerProof)        -> { policyId, txRef }
 *   submitPayout(policyId, grossUnits, round) -> { receipt, txRef }
 *        - chain/policy rejects any split != policy, any payee != policy
 *   verifyReceiptOffline(receipt, publicKey)  -> { ok, reason? }
 *   heartbeat(minerId, minerProof)            -> { ok }
 *   submitShare(share)                        -> { ok, ack }  (miner-signed claim -> signed ack)
 *   rotatePolicy / vetoRotation               -> timelocked rotation, family veto
 *   checkpoint(now)                           -> signed chain-head + balances root
 *   verifyPayoutMathOffline(proof, publicKey) -> recompute gross+split from manifest
 *   verifyChainOffline(receipts, publicKey)   -> { ok, reason? } (gap = deletion)
 *   verifyOmissionOffline(proof, publicKey)   -> { ok, code? }   (acked share dropped)
 *   getBalances(payees)                       -> { payee: units }
 */
const { HonestPool, verifyReceipt, verifyReceiptChain, verifyOmissionProof,
  verifyPayoutMath, verifyCheckpoint } = require('./core.js');

class SimulatedAdapter {
  constructor(opts) {
    this.simulation = true;
    this.pool = new HonestPool(opts);
  }
  async registerPolicy(policy, minerSimKey, now, opts) {
    return { policyId: this.pool.registerMiner(policy, minerSimKey, now, opts), txRef: null, simulation: true };
  }
  async rotatePolicy(rotation) { return { ...this.pool.rotatePolicy(rotation), simulation: true }; }
  async vetoRotation(veto) { return { ...this.pool.vetoRotation(veto), simulation: true }; }
  async checkpoint(now) { return { ...this.pool.checkpoint(now), simulation: true }; }
  async verifyPayoutMathOffline(proof, verificationMaterial) {
    return verifyPayoutMath(proof, verificationMaterial); }
  async verifyCheckpointOffline(proof, verificationMaterial) {
    return verifyCheckpoint(proof, verificationMaterial); }
  async submitPayout(round) { return { ...this.pool.distributeRound(round), txRef: null, simulation: true }; }
  async verifyReceiptOffline(receipt, verificationMaterial) { return verifyReceipt(receipt, verificationMaterial); }
  async heartbeat(minerId, minerSimKey, now) { return this.pool.heartbeat(minerId, minerSimKey, now); }
  async submitShare(share) { return { ...this.pool.submitShare(share), simulation: true }; }
  async verifyChainOffline(receipts, verificationMaterial) {
    return verifyReceiptChain(receipts, verificationMaterial); }
  async verifyOmissionOffline(proof, verificationMaterial) {
    return verifyOmissionProof(proof, verificationMaterial); }
  async getBalances(payees) {
    return Object.fromEntries(payees.map(p => [p, this.pool.balanceOf(p)]));
  }
}

class Abi3Adapter {
  constructor() { this.simulation = false; }
  _notImplemented(method) {
    throw new Error(
      'Abi3Adapter.' + method + ' NOT_IMPLEMENTED — Jan spike gate: first prove on mainnet ' +
      '(tiny amounts) that an ABI3 policy (1) splits miner/family/fee by fixed bps, ' +
      '(2) rejects operator redirect/skim/fee-change, (3) emits an offline-verifiable receipt. ' +
      'If the skim does not fail by Jan 4, HonestPool effort is cut (see README kill gate). ' +
      'No mock may be demoed as real.');
  }
  async registerPolicy() { this._notImplemented('registerPolicy'); }
  async submitPayout() { this._notImplemented('submitPayout'); }
  async verifyReceiptOffline() { this._notImplemented('verifyReceiptOffline'); }
  async heartbeat() { this._notImplemented('heartbeat'); }
  async submitShare() { this._notImplemented('submitShare'); }
  async verifyChainOffline() { this._notImplemented('verifyChainOffline'); }
  async verifyOmissionOffline() { this._notImplemented('verifyOmissionOffline'); }
  async rotatePolicy() { this._notImplemented('rotatePolicy'); }
  async vetoRotation() { this._notImplemented('vetoRotation'); }
  async checkpoint() { this._notImplemented('checkpoint'); }
  async verifyPayoutMathOffline() { this._notImplemented('verifyPayoutMathOffline'); }
  async verifyCheckpointOffline() { this._notImplemented('verifyCheckpointOffline'); }
  async getBalances() { this._notImplemented('getBalances'); }
}

module.exports = { SimulatedAdapter, Abi3Adapter };
