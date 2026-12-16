import {verifyAndClusterFindingsV3 as verify} from '../../../dist/assurance/review/verification-engine.js'
const sample={path:'math.ts',line:1,message:'boundary result',rule_id:'example',remediation:'check boundary',severity:'medium',engine_id:'alpha',source_kind:'ai_advisory',validation_hint:'ADVISORY'}
const inputs=[[sample],[sample,{...sample,engine_id:'beta'}],[{...sample,source_kind:'deterministic',validation_hint:'VERIFIED',contradicted_by_evidence:true}],[{...sample,line:9}]]
for(const row of inputs){
 const r=verify(row,{fileContents:new Map([['math.ts','export const n = 1;']])})
 console.log(JSON.stringify([r.state_counts,r.findings.map(f=>f.confidence)]))
}
