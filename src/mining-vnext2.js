'use strict';
/* HonestPool vNext2 — round-2 mining bug hunt fixes. LOCAL SIMULATION ONLY.
 * Fixes proven holes in vNext (attacker-supplied share target, unverified
 * job/binding in gate, namespace-suffix replay, unanchored window/candidate,
 * negative payout fee, self-attested fee tier) + protocol findings
 * (share target harder than block target eats valid blocks; 18-vs-19
 * finality conflict -> settle at 19; false-ACK stratum methods; strict
 * address/worker/d= grammar; template timestamp skew) + pool-policy
 * findings (discretionary payout pause, balance expiry silence, fee/min
 * change retroactivity, orphan sharing undefined, reserve/liability
 * absence, public worker-stats privacy, luck/hashrate misreporting).
 * HMAC sim keys labelled; production needs asymmetric sigs + ABI3 (Jan).
 */
const { sha256Hex, hmacSha256Hex, canonical } = require('./core.js');
const V = require('./mining-vnext.js');
const sign=(k,d,b)=>hmacSha256Hex(k,d+':'+canonical(b));
function eq(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let x=0;for(let i=0;i<a.length;i++)x|=a.charCodeAt(i)^b.charCodeAt(i);return x===0;}
const isHex=(s,n)=>typeof s==='string'&&s.length===n&&/^[0-9a-f]+$/.test(s);
const isAddr=s=>typeof s==='string'&&/^o1[0-9a-z]{20,80}$/.test(s);
const int=(v,min=0)=>Number.isSafeInteger(v)&&v>=min;
function needKey(k){if(typeof k!=='string'||k.length<16)throw new TypeError('sim key must be string >=16 chars');return k;}
/* numeric value of LE-hex target */
function targetValue(leHex){return BigInt('0x'+Buffer.from(leHex,'hex').reverse().toString('hex'));}

/* ---- Strict job schema (H1) + share<=network difficulty (protocol C4)
 * + proof-class/template-time disclosure (C3/C7) + policy pinning ---- */
const JOB_FIELDS=['kind','simulation','poolId','height','jobId','workDomainId','shareTargetHex','blockTargetHex','coinbaseMicro','feesMicro','feeBps','windowRule','clean','graceSeconds','expiresAt','issuedAt','template','payoutAddress','commitmentId'];
function verifyJob2(c,poolKey,{now,policy,maxClockSkewSeconds=30}={}){
  try{
    if(!c||typeof c!=='object'||Array.isArray(c))return{ok:false,code:'MALFORMED'};
    for(const k of Object.keys(c))if(k!=='poolSignature'&&!JOB_FIELDS.includes(k))return{ok:false,code:'UNKNOWN_FIELD_'+k};
    for(const k of JOB_FIELDS)if(!(k in c))return{ok:false,code:'MISSING_FIELD_'+k};
    if(c.kind!=='job-commitment-vnext'||c.simulation!==true)return{ok:false,code:'KIND_MISMATCH'};
    if(!isHex(c.shareTargetHex,64)||!isHex(c.blockTargetHex,64))return{ok:false,code:'TARGET_MALFORMED'};
    const shareT=targetValue(c.shareTargetHex),blockT=targetValue(c.blockTargetHex);
    if(shareT===0n||blockT===0n)return{ok:false,code:'TARGET_ZERO'};
    if(shareT<blockT)return{ok:false,code:'SHARE_TARGET_HARDER_THAN_BLOCK_VALID_BLOCKS_WOULD_BE_EATEN'};
    if(!int(c.issuedAt)||!int(c.expiresAt)||c.issuedAt>c.expiresAt)return{ok:false,code:'TIME_RANGE_INVALID'};
    if(now!==undefined&&(!int(now)||now<c.issuedAt))return{ok:false,code:'JOB_NOT_YET_ISSUED_OR_BAD_CLOCK'};
    if(now!==undefined&&now>c.expiresAt)return{ok:false,code:'JOB_EXPIRED'};
    if(!c.windowRule||c.windowRule.type!=='work'||!int(c.windowRule.multipleOfDifficulty,1)||c.windowRule.multipleOfDifficulty>10)
      return{ok:false,code:'WINDOW_MULTIPLE_NOT_INTEGER_1_TO_10'};
    const t=c.template;
    if(!t||typeof t!=='object'||!int(t.txCount)||typeof t.proofClass!=='string'||!t.proofClass||
       typeof t.templateHash!=='string'||!t.templateHash||t.feeTotalMicro!==c.feesMicro)
      return{ok:false,code:'TEMPLATE_MALFORMED_OR_FEE_MISMATCH'};
    if(t.txCount===0&&c.feesMicro!==0)return{ok:false,code:'EMPTY_TEMPLATE_WITH_FEES_IMPOSSIBLE'};
    if(t.templateTimestamp!==undefined&&now!==undefined&&Math.abs(t.templateTimestamp-now)>maxClockSkewSeconds)
      return{ok:false,code:'TEMPLATE_CLOCK_SKEW'};
    if(policy){
      if(c.feeBps!==policy.feeBps)return{ok:false,code:'JOB_FEE_DIFFERS_FROM_SIGNED_POLICY'};
      if(c.windowRule.multipleOfDifficulty!==policy.windowMultiple)return{ok:false,code:'JOB_WINDOW_DIFFERS_FROM_POLICY'};
    }
    const base=V.verifyJobCommitment(c,poolKey,{now});
    if(!base.ok)return base;
    return{...base,shareDifficulty:V.difficultyFromTarget(c.shareTargetHex).toString(),
      networkDifficulty:V.difficultyFromTarget(c.blockTargetHex).toString()};
  }catch(e){return{ok:false,code:'MALFORMED',detail:String(e.message||e).slice(0,120)};}
}

/* ---- ShareGate2: verifies job+binding, recomputes target compare as
 * BigInt, fixed namespace from binding, global share key, validate-before-
 * mutate, recomputable decision, block-share flag ---- */
class ShareGate2{
  constructor(poolKey,{policy=null}={}){this.poolKey=needKey(poolKey);this.policy=policy;
    this.seen=new Set();this.seq=0;this.prev='GENESIS';this.clock=null;this.decisions=[];}
  decide({job,share,binding,minerKey,now,tipHeight}){
    // validate everything BEFORE mutating seen/seq/clock
    if(!int(now)||!int(tipHeight))return{ok:false,code:'MALFORMED_TIME_OR_TIP'};
    if(this.clock!==null&&now<this.clock)return{ok:false,code:'CLOCK_ROLLBACK'};
    const jv=verifyJob2(job,this.poolKey,{now,policy:this.policy});
    if(!jv.ok)return{ok:false,code:'JOB_REJECTED_'+jv.code};
    if(!share||typeof share!=='object')return{ok:false,code:'MALFORMED_SHARE'};
    const bv=V.verifyWorkerBinding(binding,minerKey,{now,address:share.address,worker:share.worker,sessionNamespace:share.sessionNamespace});
    if(!bv.ok)return{ok:false,code:'BINDING_REJECTED_'+bv.code};
    if(!isHex(share.sessionNamespace,16))return{ok:false,code:'NAMESPACE_NOT_FIXED_16_HEX'};
    if(!isHex(share.nonceHex,32)||!share.nonceHex.endsWith(share.sessionNamespace))
      return{ok:false,code:'NONCE_NAMESPACE_MISMATCH'};
    if(!isHex(share.digestHex,64))return{ok:false,code:'DIGEST_MALFORMED'};
    if(share.jobId!==job.jobId||share.workDomainId!==job.workDomainId)return{ok:false,code:'JOB_OR_DOMAIN_MISMATCH'};
    const key=sha256Hex(canonical({workDomainId:share.workDomainId,nonceHex:share.nonceHex}));
    const digest=BigInt('0x'+share.digestHex);
    const shareT=targetValue(job.shareTargetHex),blockT=targetValue(job.blockTargetHex);
    let decision='accepted',reason='OK';
    if(this.seen.has(key)){decision='rejected';reason='DUPLICATE_GLOBAL';}
    else if(now>job.expiresAt+job.graceSeconds){decision='rejected';reason='STALE_BEYOND_COMMITTED_GRACE';}
    else if(digest>=shareT){decision='rejected';reason='BELOW_SHARE_TARGET';}
    const isBlock=decision==='accepted'&&digest<blockT;
    if(decision==='accepted')this.seen.add(key);
    this.clock=now;
    const body={kind:'share-decision-vnext2',simulation:true,seq:++this.seq,prev:this.prev,
      shareKey:key,jobCommitmentId:job.commitmentId,minerId:share.minerId||null,
      address:share.address,worker:share.worker,nonceHex:share.nonceHex,digestHex:share.digestHex,
      shareTargetHex:job.shareTargetHex,blockTargetHex:job.blockTargetHex,
      decision,reason,isBlock,difficulty:decision==='accepted'?jv.shareDifficulty:'0',
      decidedAt:now,tipHeight};
    body.decisionId=sha256Hex(canonical(body));this.prev=body.decisionId;
    const rec={...body,poolSignature:sign(this.poolKey,'honestpool-decision2',body)};
    this.decisions.push(rec);return rec;
  }
}
function verifyDecision2(d,poolKey){
  try{
    if(!d||d.kind!=='share-decision-vnext2')return{ok:false,code:'MALFORMED'};
    const{poolSignature,...body}=d;const{decisionId,...rest}=body;
    if(decisionId!==sha256Hex(canonical(rest)))return{ok:false,code:'DECISION_TAMPERED'};
    if(!eq(poolSignature,sign(poolKey,'honestpool-decision2',body)))return{ok:false,code:'DECISION_NOT_POOL_SIGNED'};
    // recompute verdict from evidence in the proof
    const digest=BigInt('0x'+d.digestHex);
    if(d.decision==='accepted'&&digest>=targetValue(d.shareTargetHex))
      return{ok:false,code:'FALSE_ACCEPT_DIGEST_BELOW_TARGET'};
    if(d.reason==='BELOW_SHARE_TARGET'&&digest<targetValue(d.shareTargetHex))
      return{ok:false,code:'FALSE_REJECTION_PROVEN'};
    if(d.isBlock&&digest>=targetValue(d.blockTargetHex))return{ok:false,code:'FALSE_BLOCK_FLAG'};
    return{ok:true,code:'DECISION_PROVEN_RECOMPUTABLE',decision:d.decision,isBlock:!!d.isBlock};
  }catch(e){return{ok:false,code:'MALFORMED'};}
}
function verifyDecisionChain2(decisions,poolKey,{expectedHead,expectedCount}={}){
  if(!Array.isArray(decisions)||!decisions.length)return{ok:false,code:'EMPTY_CHAIN'};
  for(let i=0;i<decisions.length;i++){
    const v=verifyDecision2(decisions[i],poolKey);if(!v.ok)return{ok:false,code:'INVALID_AT_'+i+':'+v.code};
    if(i===0&&(decisions[i].seq!==1||decisions[i].prev!=='GENESIS'))return{ok:false,code:'NOT_GENESIS'};
    if(i>0&&(decisions[i].seq!==decisions[i-1].seq+1||decisions[i].prev!==decisions[i-1].decisionId))
      return{ok:false,code:'CHAIN_GAP_FORK_OR_REORDER',atSeq:decisions[i].seq};
  }
  const head=decisions[decisions.length-1].decisionId;
  if(expectedCount!==undefined&&decisions.length!==expectedCount)return{ok:false,code:'TAIL_TRUNCATED_OR_EXTENDED'};
  if(expectedHead!==undefined&&head!==expectedHead)return{ok:false,code:'HEAD_MISMATCH_FORKED'};
  return{ok:true,count:decisions.length,head};
}

/* ---- Window2 anchored to signed decisions + signed job rule ---- */
function computeWindow2(decisions,job,poolKey){
  const jv=verifyJob2(job,poolKey,{});if(!jv.ok)throw new Error('job invalid: '+jv.code);
  const seenSeq=new Set();let lastSeq=0;
  for(const d of decisions){
    const v=verifyDecision2(d,poolKey);if(!v.ok)throw new Error('decision invalid seq '+d.seq);
    if(seenSeq.has(d.seq)||d.seq<=lastSeq)throw new Error('seq duplicate or out of order');
    seenSeq.add(d.seq);lastSeq=d.seq;
  }
  const accepted=decisions.filter(d=>d.decision==='accepted');
  for(const d of accepted)if(BigInt(d.difficulty)<=0n)throw new Error('non-positive difficulty');
  const cap=BigInt(job.windowRule.multipleOfDifficulty)*BigInt(jv.networkDifficulty);
  let acc=0n;const included=[];
  for(let i=accepted.length-1;i>=0;i--){
    const d=BigInt(accepted[i].difficulty);
    if(acc+d<=cap){included.unshift({seq:accepted[i].seq,decisionId:accepted[i].decisionId,minerId:accepted[i].minerId,weight:d.toString()});acc+=d;}
    else{const rem=cap-acc;if(rem>0n)included.unshift({seq:accepted[i].seq,decisionId:accepted[i].decisionId,minerId:accepted[i].minerId,weight:rem.toString(),boundary:true});acc=cap;break;}
  }
  return{included,totalWeight:acc.toString(),cap:cap.toString(),
    denominator:acc.toString(), // underfilled window divides by actual weight, stated explicitly
    windowRoot:sha256Hex(canonical(included.map(s=>[s.seq,s.decisionId,s.minerId,s.weight])))};
}

/* ---- BlockLedger2: bound to block decision, 19-conf finality,
 * one credit per height, strict canonical proof ---- */
class BlockLedger2{
  constructor(poolKey){this.poolKey=needKey(poolKey);this.blocks=new Map();this.creditedHeights=new Set();}
  commitCandidate({job,decision,blockHash,windowRoot,foundAt}){
    const jv=verifyJob2(job,this.poolKey,{});if(!jv.ok)return{ok:false,code:'JOB_INVALID_'+jv.code};
    const dv=verifyDecision2(decision,this.poolKey);
    if(!dv.ok||decision.decision!=='accepted'||!decision.isBlock)
      return{ok:false,code:'CANDIDATE_NOT_BOUND_TO_BLOCK_SHARE_DECISION'};
    if(decision.jobCommitmentId!==job.commitmentId)return{ok:false,code:'DECISION_JOB_MISMATCH'};
    if(typeof blockHash!=='string'||!blockHash||typeof windowRoot!=='string'||!windowRoot||!int(foundAt))
      return{ok:false,code:'MALFORMED_CANDIDATE'};
    if(this.blocks.has(blockHash))return{ok:false,code:'DUPLICATE_CANDIDATE'};
    const body={kind:'block-candidate-vnext2',simulation:true,height:job.height,blockHash,
      decisionId:decision.decisionId,jobCommitmentId:job.commitmentId,windowRoot,foundAt,
      coinbaseMicro:job.coinbaseMicro,feesMicro:job.feesMicro,confirmationsRequired:19,
      finalityNote:'docs 18 vs audit 19 conflict: settle at 19 until reconciled'};
    body.candidateId=sha256Hex(canonical(body));
    const rec={...body,state:'immature',poolSignature:sign(this.poolKey,'honestpool-candidate2',body)};
    this.blocks.set(blockHash,rec);return{ok:true,code:'CANDIDATE_COMMITTED_BOUND',candidate:rec};
  }
  settle({blockHash,tipHeight,canonicalHashAtHeight}){
    const b=this.blocks.get(blockHash);
    if(!b)return{ok:false,code:'ORPHAN_CLAIM_WITHOUT_CANDIDATE_COMMITMENT_REJECTED'};
    if(b.state==='credited')return{ok:false,code:'DOUBLE_CREDIT_REJECTED'};
    if(b.state==='orphaned')return{ok:false,code:'ALREADY_ORPHANED'};
    if(!int(tipHeight)||typeof canonicalHashAtHeight!=='string')
      return{ok:false,code:'MALFORMED_SETTLE_NEEDS_CANONICAL_HASH_PROOF'};
    const confs=tipHeight-b.height+1;
    if(confs<19)return{ok:false,code:'STILL_IMMATURE',confirmations:confs,required:19};
    if(canonicalHashAtHeight===blockHash){
      if(this.creditedHeights.has(b.height))return{ok:false,code:'SAME_HEIGHT_DOUBLE_CREDIT_REJECTED'};
      this.creditedHeights.add(b.height);b.state='credited';
      return{ok:true,code:'CREDITED_19_CONF',candidate:b};
    }
    b.state='orphaned';return{ok:true,code:'ORPHANED_AFTER_19_WITH_COMMITMENT',candidate:b};
  }
}

/* ---- Payout2: validated, signed, conserved, carried verified ---- */
function planPayoutRun2(balances,policy,poolKey,{now}){
  needKey(poolKey);
  if(!Array.isArray(balances))throw new TypeError('balances array');
  const seenAddr=new Set();
  for(const b of balances){
    if(!b||!isAddr(b.address))throw new TypeError('bad payout address');
    if(seenAddr.has(b.address))throw new TypeError('duplicate balance row '+b.address);
    seenAddr.add(b.address);
    if(!int(b.balanceMicro)||!int(b.waitingSince))throw new TypeError('balance/waitingSince must be non-negative int');
    if(b.txFeeMicro!==undefined&&!int(b.txFeeMicro))throw new TypeError('txFee negative or malformed');
  }
  const min=policy.minPayoutMicro,cap=policy.txFeeCapMicro;
  const due=balances.filter(b=>b.balanceMicro>=min)
    .sort((a,b)=>a.waitingSince-b.waitingSince||a.address.localeCompare(b.address));
  const payments=due.map(b=>{const fee=Math.min(b.txFeeMicro||0,cap);
    return{address:b.address,grossMicro:b.balanceMicro,txFeeMicro:fee,netMicro:b.balanceMicro-fee,waitingSince:b.waitingSince};});
  const carried=balances.filter(b=>b.balanceMicro<min)
    .map(b=>({address:b.address,carriedMicro:b.balanceMicro,confiscated:false,expires:'never'}));
  const totalIn=balances.reduce((a,b)=>a+b.balanceMicro,0);
  const totalOut=payments.reduce((a,p)=>a+p.netMicro+p.txFeeMicro,0)+carried.reduce((a,c)=>a+c.carriedMicro,0);
  const body={kind:'payout-run-vnext2',simulation:true,at:now,policyId:policy.policyId,
    minPayoutMicro:min,txFeeCapMicro:cap,payments,carried,conservation:{totalIn,totalOut}};
  body.runId=sha256Hex(canonical(body));
  return{...body,poolSignature:sign(poolKey,'honestpool-payout2',body)};
}
function verifyPayoutRun2(run,balances,policy,poolKey){
  try{
    if(!run||run.kind!=='payout-run-vnext2')return{ok:false,code:'MALFORMED'};
    const{poolSignature,...body}=run;const{runId,...rest}=body;
    if(runId!==sha256Hex(canonical(rest)))return{ok:false,code:'RUN_TAMPERED'};
    if(!eq(poolSignature,sign(poolKey,'honestpool-payout2',body)))return{ok:false,code:'RUN_NOT_POOL_SIGNED'};
    const expected=planPayoutRun2(balances,policy,poolKey,{now:run.at});
    if(canonical(run.payments)!==canonical(expected.payments))return{ok:false,code:'PAYMENTS_MANIPULATED'};
    if(canonical(run.carried)!==canonical(expected.carried))return{ok:false,code:'CARRIED_DUST_DELETED_OR_CONFISCATED'};
    if(run.conservation.totalIn!==run.conservation.totalOut)return{ok:false,code:'CONSERVATION_BROKEN'};
    return{ok:true,code:'PAYOUT_RUN_EXACT_SIGNED_CONSERVED'};
  }catch(e){return{ok:false,code:'MALFORMED',detail:String(e.message||e).slice(0,120)};}
}

/* ---- Policy Receipt: pins fee/min/scheme/orphan/pause/expiry/KYC ---- */
function createPolicyReceipt(f,poolKey){
  needKey(poolKey);
  const body={kind:'pool-policy-receipt',simulation:true,poolId:f.poolId,version:f.version,
    feeBps:f.feeBps,minPayoutMicro:f.minPayoutMicro,txFeeCapMicro:f.txFeeCapMicro,
    scheme:f.scheme||'PPLNS-work-window',windowMultiple:f.windowMultiple||2,
    orphanRule:f.orphanRule||'shares-roll-forward-no-fee-on-orphan',
    payoutPauseMaxSeconds:f.payoutPauseMaxSeconds||7200,
    balanceExpiry:'never',kycGateForEarnedBalances:'none',
    feeChangeNoticeDays:f.feeChangeNoticeDays||7,
    minChangeRule:'grandfather-earned-plus-free-sweep',
    banRule:'ban-never-confiscates-earned-balance',
    issuedAt:f.issuedAt};
  if(!int(body.feeBps)||body.feeBps>2000)throw new TypeError('feeBps cap 2000');
  if(!int(body.minPayoutMicro,1)||!int(body.txFeeCapMicro))throw new TypeError('min/cap');
  body.policyId=sha256Hex(canonical(body));
  return{...body,poolSignature:sign(poolKey,'honestpool-policy-receipt',body)};
}
function verifyPolicyReceipt(p,poolKey){
  try{
    if(!p||p.kind!=='pool-policy-receipt')return{ok:false,code:'MALFORMED'};
    const{poolSignature,...body}=p;const{policyId,...rest}=body;
    if(policyId!==sha256Hex(canonical(rest)))return{ok:false,code:'POLICY_TAMPERED'};
    if(!eq(poolSignature,sign(poolKey,'honestpool-policy-receipt',body)))return{ok:false,code:'POLICY_NOT_POOL_SIGNED'};
    if(p.balanceExpiry!=='never')return{ok:false,code:'BALANCE_EXPIRY_NOT_NEVER'};
    return{ok:true,code:'POLICY_PINNED'};
  }catch(e){return{ok:false,code:'MALFORMED'};}
}
/* fee/min change: old shares settle under old policy; notice enforced */
function checkPolicyChange(oldP,newP,{now}){
  if(newP.issuedAt<now)return{ok:false,code:'BACKDATED_POLICY'};
  const noticeSec=(oldP.feeChangeNoticeDays||7)*86400;
  if(newP.feeBps>oldP.feeBps&&newP.effectiveAt-oldP.issuedAt<noticeSec)
    return{ok:false,code:'FEE_RAISE_WITHOUT_NOTICE'};
  if(newP.minPayoutMicro>oldP.minPayoutMicro&&!newP.freeSweepOfExistingBalances)
    return{ok:false,code:'MIN_RAISE_WITHOUT_GRANDFATHER_SWEEP'};
  return{ok:true,code:'POLICY_CHANGE_LAWFUL_OLD_SHARES_UNDER_OLD_POLICY'};
}
/* payout pause: bounded, incident-bound, auto-resume */
function checkPayoutPause(policy,{pausedAt,now,incidentHeight}){
  if(!int(incidentHeight))return{ok:false,code:'PAUSE_WITHOUT_INCIDENT_PROOF'};
  if(now-pausedAt>policy.payoutPauseMaxSeconds)return{ok:false,code:'PAUSE_EXCEEDED_MAX_AUTO_RESUME_DUE'};
  return{ok:true,code:'PAUSE_WITHIN_POLICY',resumesBy:pausedAt+policy.payoutPauseMaxSeconds};
}
/* fee tier: only pool-attested tier counts, miner self-attest ignored */
function attestFeeTier({address,tier,expiresAt},poolKey){
  const body={kind:'fee-tier-attestation',simulation:true,address,tier,expiresAt};
  body.attestationId=sha256Hex(canonical(body));
  return{...body,poolSignature:sign(poolKey,'honestpool-fee-tier',body)};
}
function effectiveFeeBps2({policy,attestation,address,now},poolKey){
  if(!int(policy.feeBps)||policy.feeBps>2000)throw new TypeError('policy fee cap');
  if(attestation&&attestation.address===address&&now<=attestation.expiresAt){
    const{poolSignature,...body}=attestation;const{attestationId,...rest}=body;
    if(attestationId===sha256Hex(canonical(rest))&&
       eq(poolSignature,sign(poolKey,'honestpool-fee-tier',body))&&attestation.tier==='zero-fee')
      return 0;
  }
  return policy.feeBps;
}

/* ---- Reserve / liability snapshot ---- */
function liabilitySnapshot(balances,reserveMicro,poolKey,{now}){
  const leaves=balances.map(b=>sha256Hex(canonical({address:b.address,balanceMicro:b.balanceMicro}))).sort();
  let level=leaves.length?leaves:[sha256Hex('empty')];
  while(level.length>1){const n=[];for(let i=0;i<level.length;i+=2)n.push(sha256Hex(level[i]+':'+(level[i+1]||level[i])));level=n;}
  const liabilityMicro=balances.reduce((a,b)=>a+b.balanceMicro,0);
  const body={kind:'liability-snapshot',simulation:true,at:now,balancesRoot:level[0],
    liabilityMicro,reserveMicro,reserveRatioBps:liabilityMicro?Math.floor(reserveMicro*10000/liabilityMicro):10000};
  body.snapshotId=sha256Hex(canonical(body));
  return{...body,poolSignature:sign(poolKey,'honestpool-liability',body)};
}
function verifyLiabilitySnapshot(s,balances,poolKey){
  const expected=liabilitySnapshot(balances,s.reserveMicro,poolKey,{now:s.at});
  if(s.balancesRoot!==expected.balancesRoot||s.liabilityMicro!==expected.liabilityMicro)
    return{ok:false,code:'LIABILITY_UNDERSTATED'};
  if(s.reserveRatioBps<10000)return{ok:false,code:'RESERVE_BELOW_LIABILITY_ALARM',ratioBps:s.reserveRatioBps};
  return{ok:true,code:'RESERVE_COVERS_LIABILITY'};
}

/* ---- Honest reporting: luck interval + share-derived hashrate ---- */
function luckReport({blocksFound,expectedBlocks}){
  if(!int(blocksFound)||!(expectedBlocks>0))throw new TypeError('luck inputs');
  const sd=Math.sqrt(expectedBlocks);
  return{blocksFound,expectedBlocks,effortPct:expectedBlocks?Math.round(blocksFound/expectedBlocks*1000)/10:null,
    ci95:[Math.max(0,blocksFound-1.96*sd),blocksFound+1.96*sd],
    note:'report N + interval, never 24h point efficiency alone'};
}
function shareDerivedHashrate({acceptedDifficultyTotal,seconds}){
  if(!(seconds>0))throw new TypeError('seconds');
  return{hashrateApprox:Number(BigInt(acceptedDifficultyTotal))/seconds,
    source:'accepted-share-work-over-time',notOperatorSelfReport:true};
}

/* ---- Strict stratum grammar + false-ACK methods ---- */
function parseMinerUsername(u){
  if(typeof u!=='string'||u.length>128)return{ok:false,code:'USERNAME_TOO_LONG'};
  const parts=u.split('.');
  if(parts.length>2)return{ok:false,code:'MULTIPLE_DOTS'};
  if(!isAddr(parts[0]))return{ok:false,code:'ADDRESS_FORMAT'};
  if(parts.length===2&&!/^[A-Za-z0-9_-]{1,32}$/.test(parts[1]))return{ok:false,code:'WORKER_FORMAT'};
  return{ok:true,address:parts[0],worker:parts[1]||null};
}
function parseDifficultyParam(p,{min,max}){
  if(typeof p!=='string')return{ok:false,code:'MALFORMED'};
  const m=p.match(/^d=([0-9]+)$/);if(!m)return{ok:false,code:'D_GRAMMAR_INTEGER_ONLY'};
  const v=Number(m[1]);if(!Number.isSafeInteger(v)||v<=0)return{ok:false,code:'D_RANGE'};
  return{ok:true,requested:v,applied:Math.min(Math.max(v,min),max),clamped:v<min||v>max};
}
const STRATUM_METHOD_SUPPORT={'mining.subscribe':true,'mining.authorize':true,'mining.submit':true,
  'mining.extranonce.subscribe':false,'mining.suggest_difficulty':false,'mining.resume':false};
function stratumMethodResponse(method){
  if(!(method in STRATUM_METHOD_SUPPORT))return{ok:false,error:'UNKNOWN_METHOD'};
  if(!STRATUM_METHOD_SUPPORT[method])return{ok:false,error:'METHOD_NOT_SUPPORTED_NO_FALSE_ACK'};
  return{ok:true};
}
/* private stats view token (miner-signed, scoped read-own) */
function createViewToken({address,expiresAt},minerKey){
  const body={kind:'stats-view-token',simulation:true,address,scope:'read-own-stats',expiresAt};
  body.tokenId=sha256Hex(canonical(body));
  return{...body,minerSignature:sign(minerKey,'honestpool-view-token',body)};
}
function verifyViewToken(t,minerKey,{address,now}){
  try{
    if(!t||t.scope!=='read-own-stats'||t.address!==address||now>t.expiresAt)return{ok:false,code:'TOKEN_SCOPE_OR_EXPIRY'};
    const{minerSignature,...body}=t;const{tokenId,...rest}=body;
    if(tokenId!==sha256Hex(canonical(rest)))return{ok:false,code:'TOKEN_TAMPERED'};
    if(!eq(minerSignature,sign(minerKey,'honestpool-view-token',body)))return{ok:false,code:'TOKEN_NOT_MINER_SIGNED'};
    return{ok:true,code:'PRIVATE_STATS_AUTHORIZED'};
  }catch(e){return{ok:false,code:'MALFORMED'};}
}
/* withholding safe inputs */
function withholdingFlag2({shareDifficultyTotal,networkDifficulty,blocksFound}){
  if(!int(blocksFound)||blocksFound>1000000)throw new TypeError('blocksFound range');
  const sd=BigInt(shareDifficultyTotal),nd=BigInt(networkDifficulty);
  if(sd<0n||nd<=0n)throw new TypeError('difficulty range');
  const lambda=Number(sd*1000000n/nd)/1000000;
  let term=Math.exp(-lambda),cdf=term;
  for(let i=1;i<=blocksFound;i++){term*=lambda/i;cdf+=term;}
  return{lambda,pValue:cdf,flag:cdf<0.01&&lambda>=5,
    code:cdf<0.01&&lambda>=5?'WITHHOLDING_STATISTICAL_FLAG_NOT_PROOF':'NO_FLAG'};
}

module.exports={targetValue,verifyJob2,ShareGate2,verifyDecision2,verifyDecisionChain2,
  computeWindow2,BlockLedger2,planPayoutRun2,verifyPayoutRun2,
  createPolicyReceipt,verifyPolicyReceipt,checkPolicyChange,checkPayoutPause,
  attestFeeTier,effectiveFeeBps2,liabilitySnapshot,verifyLiabilitySnapshot,
  luckReport,shareDerivedHashrate,parseMinerUsername,parseDifficultyParam,
  stratumMethodResponse,createViewToken,verifyViewToken,withholdingFlag2};
