'use strict';
/* Inline src/core.js into public/template.html -> public/index.html.
 * One engine for tests and dashboard; no dependencies, works from file://. */
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..');
const core = fs.readFileSync(path.join(root, 'src', 'core.js'), 'utf8');
const tpl = fs.readFileSync(path.join(root, 'public', 'template.html'), 'utf8');
if (!tpl.includes('/*__HONESTPOOL_CORE__*/')) throw new Error('core placeholder missing in template');
const html = tpl.replace('/*__HONESTPOOL_CORE__*/',
  '/* ===== src/core.js inlined by scripts/build-ui.js — do not edit here ===== */\n' + core);
fs.writeFileSync(path.join(root, 'public', 'index.html'), html);
console.log('built public/index.html (' + html.length + ' bytes, core inlined, zero deps)');
