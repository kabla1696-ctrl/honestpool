'use strict';
/* HonestPool vNext — Parano1d mining-bug hunt fixes. LOCAL SIMULATION ONLY.
 * No live pool/chain/wallet/funds touched. HMAC sim keys labelled; production
 * needs asymmetric signatures + ABI3/chain proofs (Jan spike).
 * Bugs addressed (public spec/FAQ evidence in MINING-BUG-HUNT-20261222.md):
 *  B1 address-as-identity/password ignored -> signed worker binding
 *  B2 plain-TCP MITM job swap -> pool-signed job commitment, miner verifies
 *  B3 coinbase 16 vs 14.4+fees ambiguity -> emission schedule recompute
 *  B4 PPLNS window shopping (2xD vs 2h vs avg5) -> frozen work-window rule
 *  B5 orphan claim after pruning -> candidate commitment at find time
 *  B6 stale/grace discretion -> signed accept/reject decision proof
 *  B7 VarDiff credit ambiguity -> difficulty from target, BigInt exact
 *  B8 fee-tier/dev-fee client spoof -> fee only from signed policy
 *  B9 min-payout/dust/tx-fee confiscation -> payout-run proof, FIFO, caps
 *  B10 block withholding -> statistical flag only (honest: not proof)
 *  B11 empty-template/prover capture -> template transparency commitment
 *  B12 duplicate across reconnect/job -> global share key
 */
const { sha256Hex, hmacSha256Hex, canonical } = require('./core.js');
const sign = (key, domain, body) => hmacSha256Hex(key, domain + ':' + canonical(body));
const eq = (a,b)=> typeof a==='string'&&typeof b==='string'&&a.length===b.length&&[...a].reduce((d,c,i)=>d|(c.charCodeAt(0)^b.charCodeAt(i)),0)===0;
const isHex=(s,n)=>typeof s==='string'&&s.length===n&&/^[0-9a-f]+$/.test(s);
const isAddr=s=>typeof s==='string'&&/^o1[0-9a-z]{20,80}$/.test(s);
const int=(v,min=0)=>Number.isSafeInteger(v)&&v>=min;

/* B3: emission schedule. Gross tiers from height 210537, step 1,051,200.
 * Miner share 90% until height 3,223,778 then 100%. Amounts microNOID.
 * Tier values are rounded in docs (11.30 etc) -> use documented decimals. */
const TIERS=[16,11.30,8,5.65,4,2.83,2,1.41,1];
function emissionAt(height){
  if(!int(height)) throw new TypeError('height');
  if(height<210537) return {grossMicro:null,minerMicro:null,tier:-1,note:'pre-v2 schedule not modelled'};
  const tier=Math.min(8,Math.floor((height-210537)/1051200));
  const grossMicro=Math.round(TIERS[tier]*1e6);
  const minerBps=height<=3223778?9000:10000;
  return {grossMicro,minerMicro:Math.floor(grossMicro*minerBps/10000),tier,minerBps};
}
function verifyCoinbase({height,coinbaseMicro,feesMicro=0}){
  const e=emissionAt(height);
  if(e.grossMicro===null) return {ok:false,code:'PRE_V2_UNMODELLED'};
  if(!int(coinbaseMicro)||!int(feesMicro)) return {ok:false,code:'MALFORMED'};
  const expected=e.minerMicro+feesMicro;
  if(coinbaseMicro<expected) return {ok:false,code:'COINBASE_UNDERSTATED',expected,got:coinbaseMicro,shortfall:expected-coinbaseMicro,...e};
  if(coinbaseMicro>expected) return {ok:false,code:'COINBASE_OVERSTATED',expected,got:coinbaseMicro,...e};
  return {ok:true,code:'COINBASE_EXACT',expected,...e};
}

/* B7: difficulty exact from target: floor((2^256-1)/target). BigInt only. */
function difficultyFromTarget(targetHex){
  if(!isHex(targetHex,64)) throw new TypeError('target hex64');
  const le=Buffer.from(targetHex,'hex').reverse().toString('hex');
  const t=BigInt('0x'+le); if(t===0n) throw new RangeError('zero target');
  return ((1n<<256n)-1n)/t;
}
function targetFromDifficulty(diff){ // diff BigInt/number -> LE hex approx inverse for tests/demo
  const d=BigInt(diff); if(d<=0n) throw new RangeError('diff');
  const t=((1n<<256n)-1n)/d;
  return Buffer.from(t.toString(16).padStart(64,'0'),'hex').reverse().toString('hex');
}

/* B2+B4+B8+B11: pool-signed job commitment BEFORE work starts. */
function createJobCommitment(f,poolSimKey){
  const body={kind:'job-commitment-vnext',simulation:true,poolId:f.poolId,height:f.height,
    jobId:f.jobId,workDomainId:f.workDomainId,shareTargetHex:f.shareTargetHex,
    blockTargetHex:f.blockTargetHex,coinbaseMicro:f.coinbaseMicro,feesMicro:f.feesMicro||0,
    feeBps:f.feeBps,windowRule:f.windowRule, // {type:'work',multipleOfDifficulty:2} frozen
    clean:f.clean!==false,graceSeconds:f.graceSeconds,expiresAt:f.expiresAt,issuedAt:f.issuedAt,
    template:{proofClass:f.proofClass,txCount:f.txCount,feeTotalMicro:f.feesMicro||0,templateHash:f.templateHash},
    payoutAddress:f.payoutAddress};
  body.commitmentId=sha256Hex(canonical(body));
  return {...body,poolSignature:sign(poolSimKey,'honestpool-job',body)};
}
function verifyJobCommitment(c,poolSimKey,{now}={}){
  if(!c||typeof c!=='object') return {ok:false,code:'MALFORMED'};
  const {poolSignature,...body}=c;
  const {commitmentId,...rest}=body;
  if(commitmentId!==sha256Hex(canonical(rest))) return {ok:false,code:'JOB_TAMPERED_ID'};
  if(!eq(poolSignature,sign(poolSimKey,'honestpool-job',body))) return {ok:false,code:'JOB_NOT_POOL_SIGNED_MITM_OR_SWAP'};
  if(!isAddr(c.payoutAddress)) return {ok:false,code:'BAD_PAYOUT_ADDRESS'};
  if(!c.windowRule||c.windowRule.type!=='work'||!(c.windowRule.multipleOfDifficulty>0))
    return {ok:false,code:'WINDOW_RULE_NOT_WORK_BASED_TIME_WINDOW_REJECTED'};
  if(!int(c.feeBps)||c.feeBps>2000) return {ok:false,code:'FEE_BPS_INVALID_OR_OVER_CAP'};
  if(!int(c.graceSeconds)||c.graceSeconds>300) return {ok:false,code:'GRACE_UNBOUNDED_DISCRETION'};
  if(now!==undefined&&now>c.expiresAt) return {ok:false,code:'JOB_EXPIRED'};
  const cb=verifyCoinbase(c); if(!cb.ok) return {ok:false,code:cb.code,coinbase:cb};
  if(c.template&&c.template.txCount===0) return {ok:true,code:'JOB_OK_EMPTY_TEMPLATE_FLAGGED',emptyTemplate:true,coinbase:cb};
  return {ok:true,code:'JOB_OK',coinbase:cb};
}

/* B1: worker binding. Address alone is not identity: miner signs
 * (address, worker, sessionNamespace, expiry). Password/client string ignored. */
function bindWorker(f,minerSimKey){
  const body={kind:'worker-binding-vnext',simulation:true,address:f.address,worker:f.worker,
    sessionNamespace:f.sessionNamespace,expiresAt:f.expiresAt,feeTier:f.feeTier||'standard'};
  body.bindingId=sha256Hex(canonical(body));
  return {...body,minerSignature:sign(minerSimKey,'honestpool-worker',body)};
}
function verifyWorkerBinding(b,minerSimKey,{now,address,worker,sessionNamespace}={}){
  if(!b) return {ok:false,code:'NO_WORKER_BINDING_ADDRESS_ALONE_NOT_IDENTITY'};
  const {minerSignature,...body}=b;
  const {bindingId,...rest}=body;
  if(bindingId!==sha256Hex(canonical(rest))) return {ok:false,code:'BINDING_TAMPERED'};
  if(!eq(minerSignature,sign(minerSimKey,'honestpool-worker',body))) return {ok:false,code:'BINDING_NOT_MINER_SIGNED_IMPERSONATION'};
  if(address&&b.address!==address) return {ok:false,code:'ADDRESS_MISMATCH'};
  if(worker&&b.worker!==worker) return {ok:false,code:'WORKER_MISMATCH'};
  if(sessionNamespace&&b.sessionNamespace!==sessionNamespace) return {ok:false,code:'NAMESPACE_MISMATCH_RECONNECT_REBIND_REQUIRED'};
  if(now!==undefined&&now>b.expiresAt) return {ok:false,code:'BINDING_EXPIRED'};
  return {ok:true,code:'WORKER_BOUND'};
}
/* B8: fee comes ONLY from signed binding/policy, never client string. */
function effectiveFeeBps({binding,clientString,policyFeeBps}){
  // clientString deliberately unused: spoofing "GB Miner" changes nothing.
  if(binding&&binding.feeTier==='zero-fee-attested') return 0;
  return policyFeeBps;
}

/* B6+B12: signed share decision. Every accept AND reject is evidence. */
function shareKey({jobId,workDomainId,nonceHex,sessionNamespace}){
  return sha256Hex(canonical({jobId,workDomainId,nonceHex,sessionNamespace}));
}
class ShareGate{
  constructor(poolSimKey){this.poolSimKey=poolSimKey;this.seen=new Set();this.seq=0;this.prev='GENESIS';}
  decide({job,share,now,tipHeight}){
    const key=shareKey(share);
    let decision='accepted',reason='OK';
    if(this.seen.has(key)){decision='rejected';reason='DUPLICATE_GLOBAL_ACROSS_RECONNECT';}
    else if(share.jobId!==job.jobId||share.workDomainId!==job.workDomainId){decision='rejected';reason='JOB_OR_DOMAIN_MISMATCH';}
    else if(!share.nonceHex.endsWith(share.sessionNamespace)){decision='rejected';reason='NAMESPACE_MISMATCH';}
    else if(now>job.expiresAt+job.graceSeconds){decision='rejected';reason='STALE_BEYOND_COMMITTED_GRACE';}
    else if(share.digestHex>=share.shareTargetHexLEcompare){decision='rejected';reason='BELOW_SHARE_TARGET';}
    if(decision==='accepted')this.seen.add(key);
    const diff=decision==='accepted'?difficultyFromTarget(job.shareTargetHex).toString():'0';
    const body={kind:'share-decision-vnext',simulation:true,seq:++this.seq,prev:this.prev,
      shareKey:key,jobCommitmentId:job.commitmentId,decision,reason,difficulty:diff,
      decidedAt:now,tipHeight};
    body.decisionId=sha256Hex(canonical(body)); this.prev=body.decisionId;
    return {...body,poolSignature:sign(this.poolSimKey,'honestpool-decision',body)};
  }
}
function verifyDecision(d,poolSimKey){
  if(!d) return {ok:false,code:'MALFORMED'};
  const {poolSignature,...body}=d; const {decisionId,...rest}=body;
  if(decisionId!==sha256Hex(canonical(rest))) return {ok:false,code:'DECISION_TAMPERED'};
  if(!eq(poolSignature,sign(poolSimKey,'honestpool-decision',body))) return {ok:false,code:'DECISION_NOT_POOL_SIGNED'};
  return {ok:true,code:'DECISION_PROVEN',decision:d.decision,reason:d.reason};
}

/* B4: frozen work-window. Shares seq-ordered with difficulty; window =
 * last shares whose cumulative difficulty <= multiple * networkDifficulty,
 * boundary share included pro-rata flagged. Recompute = window-shopping proof. */
function computeWindow(shares,{multipleOfDifficulty,networkDifficulty}){
  const cap=BigInt(multipleOfDifficulty)*BigInt(networkDifficulty);
  let acc=0n; const included=[];
  for(let i=shares.length-1;i>=0;i--){
    const d=BigInt(shares[i].difficulty);
    if(acc+d<=cap){included.unshift({...shares[i],weight:d.toString()});acc+=d;}
    else{const rem=cap-acc; if(rem>0n)included.unshift({...shares[i],weight:rem.toString(),boundary:true}); acc=cap; break;}
  }
  return {included,totalWeight:acc.toString(),cap:cap.toString(),
    windowRoot:sha256Hex(canonical(included.map(s=>[s.seq,s.minerId,s.weight])))};
}
function verifyWindowClaim(shares,claim,rule){
  const w=computeWindow(shares,rule);
  if(claim.windowRoot!==w.windowRoot) return {ok:false,code:'WINDOW_SHOPPING_OR_EXCLUSION',expected:w};
  return {ok:true,code:'WINDOW_EXACT',window:w};
}

/* B5: block candidate commitment at find time + maturity state machine. */
class BlockLedger{
  constructor(poolSimKey){this.poolSimKey=poolSimKey;this.blocks=new Map();}
  commitCandidate(f){
    const body={kind:'block-candidate-vnext',simulation:true,height:f.height,blockHash:f.blockHash,
      finderShareKey:f.finderShareKey,coinbaseMicro:f.coinbaseMicro,feesMicro:f.feesMicro||0,
      windowRoot:f.windowRoot,foundAt:f.foundAt,confirmationsRequired:18};
    body.candidateId=sha256Hex(canonical(body));
    const rec={...body,state:'immature',poolSignature:sign(this.poolSimKey,'honestpool-candidate',body)};
    if(this.blocks.has(f.blockHash)) return {ok:false,code:'DUPLICATE_CANDIDATE',existing:this.blocks.get(f.blockHash)};
    const cb=verifyCoinbase(f); if(!cb.ok) return {ok:false,code:cb.code,coinbase:cb};
    this.blocks.set(f.blockHash,rec); return {ok:true,code:'CANDIDATE_COMMITTED',candidate:rec};
  }
  settle({blockHash,tipHeight,canonical}){
    const b=this.blocks.get(blockHash);
    if(!b) return {ok:false,code:'ORPHAN_CLAIM_WITHOUT_CANDIDATE_COMMITMENT_REJECTED'};
    if(b.state==='credited') return {ok:false,code:'DOUBLE_CREDIT_REJECTED'};
    if(b.state==='orphaned') return {ok:false,code:'ALREADY_ORPHANED'};
    const confs=tipHeight-b.height;
    if(canonical&&confs>=18){b.state='credited';return {ok:true,code:'CREDITED_18_CONF',candidate:b};}
    if(!canonical&&confs>=18){b.state='orphaned';return {ok:true,code:'ORPHANED_AFTER_18_WITH_COMMITMENT',candidate:b};}
    return {ok:false,code:'STILL_IMMATURE',confirmations:confs,required:18};
  }
}

/* B9: payout run proof. FIFO by waitingSince, min payout, tx-fee cap,
 * dust carries, inactive balance never confiscated. */
function planPayoutRun(balances,{minPayoutMicro,txFeeCapMicro,now}){
  const due=balances.filter(b=>b.balanceMicro>=minPayoutMicro)
    .sort((a,b)=>a.waitingSince-b.waitingSince||String(a.address).localeCompare(String(b.address)));
  const payments=due.map(b=>{
    const fee=Math.min(b.txFeeMicro||0,txFeeCapMicro);
    return {address:b.address,grossMicro:b.balanceMicro,txFeeMicro:fee,netMicro:b.balanceMicro-fee,waitingSince:b.waitingSince};
  });
  const carried=balances.filter(b=>b.balanceMicro<minPayoutMicro)
    .map(b=>({address:b.address,carriedMicro:b.balanceMicro,confiscated:false}));
  const body={kind:'payout-run-vnext',simulation:true,at:now,minPayoutMicro,txFeeCapMicro,payments,carried};
  return {...body,runId:sha256Hex(canonical(body))};
}
function verifyPayoutRun(run,balances,opts){
  const expected=planPayoutRun(balances,opts);
  if(canonical(run.payments)!==canonical(expected.payments)) return {ok:false,code:'PAYOUT_ORDER_OR_AMOUNT_MANIPULATED',expected};
  if(run.payments.some(p=>p.txFeeMicro>opts.txFeeCapMicro)) return {ok:false,code:'TX_FEE_OVER_CAP'};
  return {ok:true,code:'PAYOUT_RUN_EXACT'};
}

/* B10: withholding statistical flag. Poisson: expected blocks lambda from
 * share difficulty / network difficulty. Flag != proof. */
function withholdingFlag({shareDifficultyTotal,networkDifficulty,blocksFound}){
  const lambda=Number(BigInt(shareDifficultyTotal))/Number(BigInt(networkDifficulty));
  // P(X<=k) Poisson CDF
  let term=Math.exp(-lambda),cdf=term;
  for(let i=1;i<=blocksFound;i++){term*=lambda/i;cdf+=term;}
  return {lambda,pValue:cdf,flag:cdf<0.01&&lambda>=5,
    code:cdf<0.01&&lambda>=5?'WITHHOLDING_STATISTICAL_FLAG_NOT_PROOF':'NO_FLAG',
    honest:'variance masks withholding; flag triggers audit, never auto-penalty'};
}

module.exports={emissionAt,verifyCoinbase,difficultyFromTarget,targetFromDifficulty,
  createJobCommitment,verifyJobCommitment,bindWorker,verifyWorkerBinding,effectiveFeeBps,
  shareKey,ShareGate,verifyDecision,computeWindow,verifyWindowClaim,BlockLedger,
  planPayoutRun,verifyPayoutRun,withholdingFlag};
