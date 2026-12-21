'use strict';
/* Adversarial demo: operator/MITM tries mining bugs, vNext rejects. Local only. */
const V=require('../src/mining-vnext.js');
const POOL='pool-sim',ADDR='o1'+'a'.repeat(40);
const job=V.createJobCommitment({poolId:'p1',height:415970,jobId:'j1',workDomainId:'d1',
  shareTargetHex:V.targetFromDifficulty(50000000n),blockTargetHex:V.targetFromDifficulty(19830000000000n),
  coinbaseMicro:14400000,feeBps:100,windowRule:{type:'work',multipleOfDifficulty:2},
  graceSeconds:30,expiresAt:1000,issuedAt:900,proofClass:'Small',txCount:0,templateHash:'th',payoutAddress:ADDR},POOL);
console.log('job verify:',V.verifyJobCommitment(job,POOL,{now:950}).code,'(empty template flagged)');
console.log('MITM payout swap:',V.verifyJobCommitment({...job,payoutAddress:'o1'+'b'.repeat(40)},POOL).code);
console.log('coinbase understate 14.0 vs 14.4:',V.verifyCoinbase({height:415970,coinbaseMicro:14000000}).code);
console.log('fee spoof GB Miner:',V.effectiveFeeBps({binding:{feeTier:'standard'},clientString:'GB Miner',policyFeeBps:50}),'bps (unchanged)');
const L=new V.BlockLedger(POOL);
console.log('orphan claim no commitment:',L.settle({blockHash:'x',tipHeight:999999,canonical:false}).code);
console.log('withholding:',V.withholdingFlag({shareDifficultyTotal:'1000',networkDifficulty:'100',blocksFound:0}).code);
