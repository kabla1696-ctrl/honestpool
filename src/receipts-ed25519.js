'use strict';
/*
 * Asymmetric receipt signing (Node only, node:crypto Ed25519) — the shape
 * production verification must take: the verifier needs ONLY the public
 * key, so a miner (or their family) can verify a receipt offline without
 * holding any secret. The browser/core simulation uses HMAC instead and
 * is labelled simulation everywhere; this module proves the real
 * public-key flow locally. Still no chain, wallet, or funds.
 */
const crypto = require('node:crypto');
const { canonical, sha256Hex, validatePayoutBody } = require('./core.js');

function generateEngineKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}
function signReceiptEd25519(body, privateKeyPem) {
  const receipt = { ...body, simulation: true, sigAlg: 'ed25519' };
  receipt.receiptId = sha256Hex(canonical(receipt));
  receipt.signature = crypto.sign(null, Buffer.from('honestpool-receipt:' + receipt.receiptId),
    crypto.createPrivateKey(privateKeyPem)).toString('base64');
  return Object.freeze(receipt);
}
/* Offline: public key only. Any tampered field breaks receiptId first. */
function verifyReceiptEd25519(receipt, publicKeyPem) {
  if (!receipt || typeof receipt !== 'object') return { ok: false, reason: 'NOT_AN_OBJECT' };
  const { receiptId, signature, ...body } = receipt;
  if (!receiptId || !signature || typeof signature !== 'string')
    return { ok: false, reason: 'MISSING_ID_OR_SIGNATURE' };
  let hash;
  try { hash = sha256Hex(canonical(body)); } catch { return { ok: false, reason: 'RECEIPT_MALFORMED' }; }
  if (hash !== receiptId) return { ok: false, reason: 'RECEIPT_TAMPERED_HASH_MISMATCH' };
  let valid = false;
  try {
    valid = crypto.verify(null, Buffer.from('honestpool-receipt:' + receiptId),
      crypto.createPublicKey(publicKeyPem), Buffer.from(signature, 'base64'));
  } catch { return { ok: false, reason: 'BAD_PUBLIC_KEY_OR_SIGNATURE_ENCODING' }; }
  if (!valid) return { ok: false, reason: 'SIGNATURE_INVALID' };
  if (body.kind === 'payout') {
    const v = validatePayoutBody(body); // malformed/negative parts: reject, never crash
    if (!v.ok) return v;
  }
  return { ok: true, receiptId };
}
module.exports = { generateEngineKeypair, signReceiptEd25519, verifyReceiptEd25519 };
