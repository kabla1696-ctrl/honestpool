'use strict';
/* Round-2 adversarial demo: every attack below succeeded on vNext/real pools. */
const V=require('../src/mining-vnext.js'),W=require('../src/mining-vnext2.js');
const POOL='pool-sim-key-123456',MINER='miner-sim-key-12345';
const ADDR='o1'+'a'.repeat(40),NS='0100003f53555052';
const policy=W.createPolicyReceipt({poolId:'p1',version:1,feeBps:100,minPayoutMicro:1000000,txFeeCapMicro:10000,windowMultiple:2,issuedAt:100},POOL);
const job=V.createJobCommitment({poolId:'p1',height:415970,jobId:'job1',workDomainId:'dom1',
  shareTargetHex:V.targetFromDifficulty(1000n),blockTargetHex:V.targetFromDifficulty(100000n),
  coinbaseMicro:14400000,feesMicro:0,feeBps:100,windowRule:{type:'work',multipleOfDifficulty:2},
  graceSeconds:30,expiresAt:1000,issuedAt:900,proofClass:'Small',txCount:12,templateHash:'th1',payoutAddress:ADDR},POOL);
const binding=V.bindWorker({address:ADDR,worker:'rig1',sessionNamespace:NS,expiresAt:2000},MINER);
const share={jobId:'job1',workDomainId:'dom1',minerId:'m1',address:ADDR,worker:'rig1',sessionNamespace:NS,nonceHex:'aa'.repeat(8)+NS,digestHex:'ff'.repeat(32)};
const g=new W.ShareGate2(POOL,{policy});
console.log('garbage share:',g.decide({job,share,binding,minerKey:MINER,now:950,tipHeight:415970}).reason);
console.log('fake job:',g.decide({job:{...job,feeBps:0},share:{...share,digestHex:'00'.repeat(32)},binding,minerKey:MINER,now:951,tipHeight:415970}).code);
console.log('self zero-fee:',W.effectiveFeeBps2({policy,attestation:{tier:'zero-fee',address:ADDR,expiresAt:9999},address:ADDR,now:1},POOL),'bps (policy fee stands)');
try{W.planPayoutRun2([{address:ADDR,balanceMicro:5000000,waitingSince:1,txFeeMicro:-999999}],policy,POOL,{now:1});}
catch(e){console.log('negative payout fee:',e.message);}
console.log('pause forever:',W.checkPayoutPause(policy,{pausedAt:0,now:999999,incidentHeight:1}).code);
console.log('reserve half:',W.verifyLiabilitySnapshot(W.liabilitySnapshot([{address:ADDR,balanceMicro:10000000}],5000000,POOL,{now:1}),[{address:ADDR,balanceMicro:10000000}],POOL).code);
console.log('false-ACK resume:',W.stratumMethodResponse('mining.resume').error);
console.log('SIMULATION ONLY — no live pool/chain touched.');
