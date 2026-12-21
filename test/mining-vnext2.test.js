'use strict';
const test=require('node:test');const assert=require('node:assert');
const V=require('../src/mining-vnext.js');const W=require('../src/mining-vnext2.js');
const POOL='pool-sim-key-123456',MINER='miner-sim-key-12345';
const ADDR='o1'+'a'.repeat(40),ADDR2='o1'+'b'.repeat(40);
const NS='0100003f53555052';
function policy(over={}){return W.createPolicyReceipt({poolId:'p1',version:1,feeBps:100,minPayoutMicro:1000000,txFeeCapMicro:10000,windowMultiple:2,issuedAt:100,...over},POOL);}
function job(over={}){
  return V.createJobCommitment({poolId:'p1',height:415970,jobId:'job1',workDomainId:'dom1',
    shareTargetHex:V.targetFromDifficulty(1000n),blockTargetHex:V.targetFromDifficulty(100000n),
    coinbaseMicro:14400000,feesMicro:0,feeBps:100,windowRule:{type:'work',multipleOfDifficulty:2},
    graceSeconds:30,expiresAt:1000,issuedAt:900,proofClass:'Small',txCount:12,templateHash:'th1',
    payoutAddress:ADDR,...over},POOL);
}
function binding(over={}){return V.bindWorker({address:ADDR,worker:'rig1',sessionNamespace:NS,expiresAt:2000,...over},MINER);}
function share(over={}){
  // digest small enough for share diff 1000 and block diff 100000
  return{jobId:'job1',workDomainId:'dom1',minerId:'m1',address:ADDR,worker:'rig1',
    sessionNamespace:NS,nonceHex:'aa'.repeat(8)+NS,digestHex:'00'.repeat(32),...over};
}
test('weak/garbage share rejected: attacker compare field gone, digest recomputed',()=>{
  const g=new W.ShareGate2(POOL,{policy:policy()});
  const bad=g.decide({job:job(),share:share({digestHex:'ff'.repeat(32)}),binding:binding(),minerKey:MINER,now:950,tipHeight:415970});
  assert.equal(bad.decision,'rejected');assert.equal(bad.reason,'BELOW_SHARE_TARGET');
  assert.equal(W.verifyDecision2(bad,POOL).ok,true);
  const malformed=g.decide({job:job(),share:share({digestHex:'FF'}),binding:binding(),minerKey:MINER,now:951,tipHeight:415970});
  assert.equal(malformed.code,'DIGEST_MALFORMED');
  // state not burned by malformed: valid share still accepted
  const good=g.decide({job:job(),share:share(),binding:binding(),minerKey:MINER,now:952,tipHeight:415970});
  assert.equal(good.decision,'accepted');assert.equal(good.isBlock,true);
});
test('unsigned/fake job rejected, no astronomical credit',()=>{
  const g=new W.ShareGate2(POOL);
  const fake={...job(),expiresAt:999999999};
  const r=g.decide({job:fake,share:share(),binding:binding(),minerKey:MINER,now:950,tipHeight:1});
  assert.equal(r.ok,false);assert.match(r.code,/JOB_REJECTED/);
});
test('namespace suffix replay + empty namespace rejected; global duplicate',()=>{
  const g=new W.ShareGate2(POOL);
  const ok=g.decide({job:job(),share:share(),binding:binding(),minerKey:MINER,now:950,tipHeight:1});
  assert.equal(ok.decision,'accepted');
  const dup=g.decide({job:job(),share:share(),binding:binding(),minerKey:MINER,now:951,tipHeight:1});
  assert.equal(dup.reason,'DUPLICATE_GLOBAL');
  const suffix=g.decide({job:job(),share:share({sessionNamespace:'53555052'}),binding:binding(),minerKey:MINER,now:952,tipHeight:1});
  assert.equal(suffix.ok,false);
});
test('decision chain fork/gap/truncation detected; false rejection proven',()=>{
  const g=new W.ShareGate2(POOL);
  const d1=g.decide({job:job(),share:share(),binding:binding(),minerKey:MINER,now:950,tipHeight:1});
  const d2=g.decide({job:job(),share:share({nonceHex:'bb'.repeat(8)+NS}),binding:binding(),minerKey:MINER,now:951,tipHeight:1});
  assert.equal(W.verifyDecisionChain2([d1,d2],POOL).ok,true);
  assert.equal(W.verifyDecisionChain2([d2],POOL).ok,false);
  assert.equal(W.verifyDecisionChain2([d1],POOL,{expectedCount:2}).code,'TAIL_TRUNCATED_OR_EXTENDED');
  const g2=new W.ShareGate2(POOL);
  const fork=g2.decide({job:job(),share:share({digestHex:'ff'.repeat(32)}),binding:binding(),minerKey:MINER,now:950,tipHeight:1});
  assert.equal(W.verifyDecisionChain2([d1,fork],POOL).ok,false);
});
test('share target harder than block target rejected (valid blocks eaten)',()=>{
  const j=job({shareTargetHex:V.targetFromDifficulty(1000000n),blockTargetHex:V.targetFromDifficulty(1000n)});
  assert.equal(W.verifyJob2(j,POOL,{now:950}).code,'SHARE_TARGET_HARDER_THAN_BLOCK_VALID_BLOCKS_WOULD_BE_EATEN');
});
test('strict job schema: deleted/unknown/inverted/fractional rejected, never throws',()=>{
  const j=job();const{expiresAt,...noExp}=j;
  assert.equal(W.verifyJob2(noExp,POOL).ok,false);
  assert.equal(W.verifyJob2({...j,evil:1},POOL).code,'UNKNOWN_FIELD_evil');
  assert.equal(W.verifyJob2(job({windowRule:{type:'work',multipleOfDifficulty:0.5}}),POOL).ok,false);
  assert.equal(W.verifyJob2(null,POOL).code,'MALFORMED');
  assert.equal(W.verifyJob2({a:NaN},POOL).ok,false);
});
test('job fee/window must match signed policy',()=>{
  assert.equal(W.verifyJob2(job({feeBps:200}),POOL,{now:950,policy:policy()}).code,'JOB_FEE_DIFFERS_FROM_SIGNED_POLICY');
  assert.equal(W.verifyPolicyReceipt(policy(),POOL).ok,true);
});
test('window anchored to decisions: duplicate seq/reorder/rule shopping impossible',()=>{
  const g=new W.ShareGate2(POOL);
  const ds=[1,2,3].map(i=>g.decide({job:job(),share:share({nonceHex:('0'+i).repeat(8)+NS,minerId:'m'+i}),binding:binding(),minerKey:MINER,now:950+i,tipHeight:1}));
  const w=W.computeWindow2(ds,job(),POOL);
  assert.ok(BigInt(w.totalWeight)>0n);assert.ok(w.windowRoot);
  assert.throws(()=>W.computeWindow2([ds[0],ds[0]],job(),POOL),/duplicate|out of order/);
  assert.throws(()=>W.computeWindow2([ds[1],ds[0]],job(),POOL),/out of order/);
});
test('block ledger bound + 19 conf + same-height double credit rejected',()=>{
  const g=new W.ShareGate2(POOL);
  const d=g.decide({job:job(),share:share(),binding:binding(),minerKey:MINER,now:950,tipHeight:415970});
  const L=new W.BlockLedger2(POOL);
  assert.equal(L.commitCandidate({job:job(),decision:{...d,isBlock:false},blockHash:'h1',windowRoot:'w',foundAt:950}).ok,false);
  const c=L.commitCandidate({job:job(),decision:d,blockHash:'h1',windowRoot:'w',foundAt:950});
  assert.equal(c.ok,true);
  // 18 confirmations (tip=h+17) still immature under 19 rule
  assert.equal(L.settle({blockHash:'h1',tipHeight:415970+17,canonicalHashAtHeight:'h1'}).code,'STILL_IMMATURE');
  assert.equal(L.settle({blockHash:'h1',tipHeight:415970+18,canonicalHashAtHeight:'h1'}).code,'CREDITED_19_CONF');
  const d2=g.decide({job:job(),share:share({nonceHex:'bb'.repeat(8)+NS}),binding:binding(),minerKey:MINER,now:951,tipHeight:415970});
  L.commitCandidate({job:job(),decision:d2,blockHash:'h2',windowRoot:'w',foundAt:951});
  assert.equal(L.settle({blockHash:'h2',tipHeight:415970+18,canonicalHashAtHeight:'h2'}).code,'SAME_HEIGHT_DOUBLE_CREDIT_REJECTED');
  assert.equal(L.settle({blockHash:'nope',tipHeight:999999,canonicalHashAtHeight:'x'}).ok,false);
});
test('payout2 negative fee/dup row rejected; carried deletion caught; conserved',()=>{
  const p=policy();
  assert.throws(()=>W.planPayoutRun2([{address:ADDR,balanceMicro:5000000,waitingSince:1,txFeeMicro:-5}],p,POOL,{now:1}),/txFee/);
  assert.throws(()=>W.planPayoutRun2([{address:ADDR,balanceMicro:1,waitingSince:1},{address:ADDR,balanceMicro:1,waitingSince:1}],p,POOL,{now:1}),/duplicate/);
  const balances=[{address:ADDR,balanceMicro:5000000,waitingSince:1,txFeeMicro:1000},
    {address:ADDR2,balanceMicro:500000,waitingSince:1}];
  const run=W.planPayoutRun2(balances,p,POOL,{now:100});
  assert.equal(W.verifyPayoutRun2(run,balances,p,POOL).ok,true);
  assert.equal(run.carried[0].expires,'never');
  const bad={...run,carried:[]};
  assert.equal(W.verifyPayoutRun2(bad,balances,p,POOL).ok,false);
});
test('fee tier self-attest ignored; pool attestation counts; cap enforced',()=>{
  const p=policy();
  assert.equal(W.effectiveFeeBps2({policy:p,attestation:{tier:'zero-fee',address:ADDR,expiresAt:9999},address:ADDR,now:1},POOL),100);
  const att=W.attestFeeTier({address:ADDR,tier:'zero-fee',expiresAt:9999},POOL);
  assert.equal(W.effectiveFeeBps2({policy:p,attestation:att,address:ADDR,now:1},POOL),0);
  assert.throws(()=>W.createPolicyReceipt({poolId:'p',version:1,feeBps:9999,minPayoutMicro:1,txFeeCapMicro:0,issuedAt:1},POOL),/cap/);
});
test('policy change notice + min grandfather + pause bound',()=>{
  const old=policy();
  const raised={...policy({feeBps:200,version:2,issuedAt:200}),effectiveAt:300};
  assert.equal(W.checkPolicyChange(old,raised,{now:200}).code,'FEE_RAISE_WITHOUT_NOTICE');
  const minRaised={...policy({minPayoutMicro:50000000,version:2,issuedAt:200}),effectiveAt:99999999};
  assert.equal(W.checkPolicyChange(old,minRaised,{now:200}).code,'MIN_RAISE_WITHOUT_GRANDFATHER_SWEEP');
  assert.equal(W.checkPayoutPause(old,{pausedAt:0,now:999999,incidentHeight:1}).code,'PAUSE_EXCEEDED_MAX_AUTO_RESUME_DUE');
  assert.equal(W.checkPayoutPause(old,{pausedAt:0,now:10}).code,'PAUSE_WITHOUT_INCIDENT_PROOF');
});
test('reserve/liability snapshot catches understatement and fractional reserve',()=>{
  const balances=[{address:ADDR,balanceMicro:5000000},{address:ADDR2,balanceMicro:5000000}];
  const s=W.liabilitySnapshot(balances,10000000,POOL,{now:1});
  assert.equal(W.verifyLiabilitySnapshot(s,balances,POOL).ok,true);
  const frac=W.liabilitySnapshot(balances,5000000,POOL,{now:1});
  assert.equal(W.verifyLiabilitySnapshot(frac,balances,POOL).code,'RESERVE_BELOW_LIABILITY_ALARM');
  assert.equal(W.verifyLiabilitySnapshot(s,[balances[0]],POOL).code,'LIABILITY_UNDERSTATED');
});
test('strict grammar + false-ACK methods + view token',()=>{
  assert.equal(W.parseMinerUsername(ADDR+'.rig1').ok,true);
  assert.equal(W.parseMinerUsername(ADDR+'.rig.extra').ok,false);
  assert.equal(W.parseMinerUsername(ADDR+'.').ok,false);
  assert.equal(W.parseDifficultyParam('d=1e9',{min:1,max:100}).ok,false);
  assert.equal(W.parseDifficultyParam('d=50',{min:1,max:100}).applied,50);
  assert.equal(W.stratumMethodResponse('mining.resume').ok,false);
  assert.equal(W.stratumMethodResponse('mining.submit').ok,true);
  const tok=W.createViewToken({address:ADDR,expiresAt:9999},MINER);
  assert.equal(W.verifyViewToken(tok,MINER,{address:ADDR,now:1}).ok,true);
  assert.equal(W.verifyViewToken(tok,MINER,{address:ADDR2,now:1}).ok,false);
});
test('honest reporting + withholding safe inputs + key validation',()=>{
  const luck=W.luckReport({blocksFound:10,expectedBlocks:10});
  assert.equal(luck.effortPct,100);assert.ok(luck.ci95[0]<10&&luck.ci95[1]>10);
  assert.equal(W.shareDerivedHashrate({acceptedDifficultyTotal:'1000',seconds:10}).notOperatorSelfReport,true);
  assert.throws(()=>W.withholdingFlag2({shareDifficultyTotal:'1',networkDifficulty:'0',blocksFound:0}));
  assert.equal(W.withholdingFlag2({shareDifficultyTotal:(10n**40n).toString(),networkDifficulty:(10n**39n).toString(),blocksFound:0}).lambda,10);
  assert.throws(()=>new W.ShareGate2('short'),/key/);
  assert.throws(()=>new W.ShareGate2(),/key/);
});
