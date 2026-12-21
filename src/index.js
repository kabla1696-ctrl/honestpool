'use strict';
/* HonestPool local simulation — see README.md for simulated-vs-real. */
module.exports = {
  ...require('./core.js'),
  ...require('./adapter.js'),
  ...require('./receipts-ed25519.js'),
  miningVNext: require('./mining-vnext.js'),
  miningVNext2: require('./mining-vnext2.js'),
};
