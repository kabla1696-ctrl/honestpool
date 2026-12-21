'use strict';
const test=require('node:test'); const assert=require('node:assert');
const V=require('../src/mining-vnext.js');
const POOL='pool-sim', MINER='miner-sim';
const ADDR='o1'+'a'.repeat(40);
function job(over={}){
  return V.createJobCommitment({poolId:'p1',height:415970,jobId:'job1',workDomainId:'dom1',
    shareTargetHex:V.targetFromDifficulty(50000000n),blockTargetHex:V.targetFromDifficulty(19830000000000n),
    coinbaseMicro:14400000,feesMicro:0,feeBps:100,windowRule:{type:'work',multipleOfDifficulty:2},
    graceSeconds:30,expiresAt:1000,issuedAt:900,proofClass:'Small',txCount:12,templateHash:'th1',
    payoutAddress:ADDR,...over},POOL);
}
test('B3 coinbase: 14.4 exact, 16 gross claim and understate caught',()=>{
  assert.equal(V.verifyCoinbase({height:415970,coinbaseMicro:14400000}).ok,true);
  assert.equal(V.verifyCoinbase({height:415970,coinbaseMicro:14000000}).code,'COINBASE_UNDERSTATED');
  assert.equal(V.verifyCoinbase({height:415970,coinbaseMicro:16000000}).code,'COINBASE_OVERSTATED');
  assert.equal(V.verifyCoinbase({height:415970,coinbaseMicro:14450000,feesMicro:50000}).ok,true);
  assert.equal(V.emissionAt(1261737).minerMicro,10170000);
  assert.equal(V.emissionAt(3400000).minerBps,10000);
});
test('B7 difficulty exact BigInt from target',()=>{
  const d=V.difficultyFromTarget(V.targetFromDifficulty(50000000n));
  assert.ok(d>=49999999n&&d<=50000001n);
});
test('B2 job commitment verifies; MITM swap/tamper fails',()=>{
  const j=job(); assert.equal(V.verifyJobCommitment(j,POOL,{now:950}).ok,true);
  assert.equal(V.verifyJobCommitment({...j,payoutAddress:'o1'+'b'.repeat(40)},POOL).ok,false);
  assert.equal(V.verifyJobCommitment(j,'attacker').code,'JOB_NOT_POOL_SIGNED_MITM_OR_SWAP');
});
test('B4 time-window rule rejected, work-window frozen',()=>{
  const j=job({windowRule:{type:'time',seconds:7200}});
  assert.equal(V.verifyJobCommitment(j,POOL).code,'WINDOW_RULE_NOT_WORK_BASED_TIME_WINDOW_REJECTED');
});
test('B11 empty template flagged not hidden',()=>{
  const j=job({txCount:0}); const r=V.verifyJobCommitment(j,POOL);
  assert.equal(r.ok,true); assert.equal(r.emptyTemplate,true);
});
test('B1 worker binding: impersonation/reconnect namespace fails',()=>{
  const b=V.bindWorker({address:ADDR,worker:'rig1',sessionNamespace:'0100003f53555052',expiresAt:2000},MINER);
  assert.equal(V.verifyWorkerBinding(b,MINER,{now:1000,address:ADDR,worker:'rig1',sessionNamespace:'0100003f53555052'}).ok,true);
  assert.equal(V.verifyWorkerBinding(b,'attacker',{}).ok,false);
  assert.equal(V.verifyWorkerBinding(b,MINER,{sessionNamespace:'ffffffffffffffff'}).code,'NAMESPACE_MISMATCH_RECONNECT_REBIND_REQUIRED');
  assert.equal(V.verifyWorkerBinding(null,MINER).ok,false);
});
test('B8 client-string fee spoof changes nothing',()=>{
  assert.equal(V.effectiveFeeBps({binding:{feeTier:'standard'},clientString:'GB Miner',policyFeeBps:50}),50);
  assert.equal(V.effectiveFeeBps({binding:{feeTier:'zero-fee-attested'},clientString:'x',policyFeeBps:50}),0);
});
test('B6/B12 share gate: accept, global duplicate, stale beyond grace, signed decisions',()=>{
  const j=job(); const g=new V.ShareGate(POOL);
  const share={jobId:'job1',workDomainId:'dom1',nonceHex:'aa'.repeat(8)+'0100003f53555052',
    sessionNamespace:'0100003f53555052',digestHex:'00',shareTargetHexLEcompare:'ff'};
  const d1=g.decide({job:j,share,now:950,tipHeight:415970});
  assert.equal(d1.decision,'accepted'); assert.ok(BigInt(d1.difficulty)>0n);
  assert.equal(V.verifyDecision(d1,POOL).ok,true);
  const d2=g.decide({job:j,share,now:951,tipHeight:415970});
  assert.equal(d2.reason,'DUPLICATE_GLOBAL_ACROSS_RECONNECT');
  const d3=g.decide({job:j,share:{...share,nonceHex:'bb'.repeat(8)+'0100003f53555052'},now:2000,tipHeight:415999});
  assert.equal(d3.reason,'STALE_BEYOND_COMMITTED_GRACE');
  assert.equal(V.verifyDecision({...d1,decision:'rejected'},POOL).ok,false);
});
test('B4 window compute exact + shopping caught',()=>{
  const shares=[1,2,3,4].map(i=>({seq:i,minerId:'m'+i,difficulty:'100'}));
  const rule={multipleOfDifficulty:2,networkDifficulty:'100'};
  const w=V.computeWindow(shares,rule);
  assert.equal(w.totalWeight,'200'); assert.deepEqual(w.included.map(s=>s.seq),[3,4]);
  assert.equal(V.verifyWindowClaim(shares,{windowRoot:w.windowRoot},rule).ok,true);
  const shopped=V.computeWindow(shares.slice(0,3),rule);
  assert.equal(V.verifyWindowClaim(shares,{windowRoot:shopped.windowRoot},rule).code,'WINDOW_SHOPPING_OR_EXCLUSION');
});
test('B4 boundary share pro-rata',()=>{
  const shares=[{seq:1,minerId:'a',difficulty:'150'},{seq:2,minerId:'b',difficulty:'150'}];
  const w=V.computeWindow(shares,{multipleOfDifficulty:2,networkDifficulty:'100'});
  assert.equal(w.totalWeight,'200'); assert.equal(w.included[0].weight,'50'); assert.equal(w.included[0].boundary,true);
});
test('B5 candidate commitment: orphan without commitment rejected, 18conf credit, double credit rejected',()=>{
  const L=new V.BlockLedger(POOL);
  assert.equal(L.settle({blockHash:'nope',tipHeight:999999,canonical:false}).code,'ORPHAN_CLAIM_WITHOUT_CANDIDATE_COMMITMENT_REJECTED');
  const c=L.commitCandidate({height:415970,blockHash:'bh1',finderShareKey:'sk1',coinbaseMicro:14400000,windowRoot:'wr',foundAt:950});
  assert.equal(c.ok,true);
  assert.equal(L.settle({blockHash:'bh1',tipHeight:415980,canonical:true}).code,'STILL_IMMATURE');
  assert.equal(L.settle({blockHash:'bh1',tipHeight:415988,canonical:true}).code,'CREDITED_18_CONF');
  assert.equal(L.settle({blockHash:'bh1',tipHeight:416000,canonical:true}).code,'DOUBLE_CREDIT_REJECTED');
});
test('B5 orphan after commitment + duplicate candidate',()=>{
  const L=new V.BlockLedger(POOL);
  L.commitCandidate({height:415970,blockHash:'bh2',finderShareKey:'sk',coinbaseMicro:14400000,windowRoot:'wr',foundAt:1});
  assert.equal(L.commitCandidate({height:415970,blockHash:'bh2',finderShareKey:'sk',coinbaseMicro:14400000,windowRoot:'wr',foundAt:2}).code,'DUPLICATE_CANDIDATE');
  assert.equal(L.settle({blockHash:'bh2',tipHeight:415990,canonical:false}).code,'ORPHANED_AFTER_18_WITH_COMMITMENT');
});
test('B9 payout run FIFO, fee cap, dust carried not confiscated, manipulation caught',()=>{
  const balances=[{address:'o1b',balanceMicro:6000000,waitingSince:200,txFeeMicro:999999},
    {address:'o1a',balanceMicro:5000000,waitingSince:100,txFeeMicro:1000},
    {address:'o1c',balanceMicro:500000,waitingSince:50}];
  const opts={minPayoutMicro:1000000,txFeeCapMicro:10000,now:1000};
  const run=V.planPayoutRun(balances,opts);
  assert.deepEqual(run.payments.map(p=>p.address),['o1a','o1b']);
  assert.equal(run.payments[1].txFeeMicro,10000);
  assert.equal(run.carried[0].confiscated,false);
  assert.equal(V.verifyPayoutRun(run,balances,opts).ok,true);
  const bad={...run,payments:[...run.payments].reverse()};
  assert.equal(V.verifyPayoutRun(bad,balances,opts).ok,false);
});
test('B10 withholding flag statistical only',()=>{
  const r=V.withholdingFlag({shareDifficultyTotal:'1000',networkDifficulty:'100',blocksFound:0});
  assert.equal(r.lambda,10); assert.equal(r.flag,true); assert.match(r.code,/NOT_PROOF/);
  const honest=V.withholdingFlag({shareDifficultyTotal:'1000',networkDifficulty:'100',blocksFound:10});
  assert.equal(honest.flag,false);
});
