import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,existsSync,mkdtempSync} from 'node:fs';
import {rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {repositoryId,requestedQualityRun} from '../scripts/release-integrity.mjs';
import {syncFiles,authenticatePublication,completedPublication,documentationChanges,releaseNotes,releaseAction,synchronize,validatePublicationArtifact,transitionPending,validateSourceWorkflow} from '../scripts/release-synchronization.mjs';
const commit='a'.repeat(40),tree='b'.repeat(40),digest='sha256:'+'c'.repeat(64),image='ghcr.io/thestateofwhere/zevyrn';
function fixture(){
 const target={image,version:'1.2.8',sourceCommit:commit,indexDigest:digest,platform:'linux/amd64',platformDigest:'sha256:'+'d'.repeat(64),configDigest:'sha256:'+'e'.repeat(64)};
 const run={id:90,run_attempt:2,workflow_id:72,path:'.github/workflows/release.yml',head_sha:commit,head_branch:'v1.2.8',event:'push',status:'completed',conclusion:'success',repository:{id:repositoryId},head_repository:{id:repositoryId}};
 const entry={repositoryId,workflow:run.path,workflowId:72,workflowRevision:commit,sourceCommit:commit,sourceTree:tree,runId:90,runAttempt:2,publish:true,event:'push',operation:'release',ref:'refs/tags/v1.2.8'};
 const receipt={schemaVersion:1,version:'1.2.8',purpose:'release',promotionEligible:true,entry,indexDigest:digest,archiveSHA256:'f'.repeat(64),files:Object.fromEntries(['runtime/archive.oci.tar','runtime/identity.json','runtime-scan.json','builder-scan.json','scanner-version.json'].map(p=>[p,'a'.repeat(64)]))};
 const outcome={result:'success',version:'1.2.8',indexDigest:digest,versionPublication:'verified',latestPublication:'verified',consumerLatest:{...target,authenticated:true}};
 const i={Id:target.configDigest,Os:'linux',Architecture:'amd64',RepoDigests:[image+'@'+digest],Config:{Labels:{'org.opencontainers.image.version':target.version,'org.opencontainers.image.revision':commit,'org.opencontainers.image.source':'https://github.com/TheStateOfWhere/zevyrn-password-generator'}}};
 return {target,run,workflow:{id:72,path:run.path},jobs:['resolve','qualify','publish','consumer'].map(name=>({name,run_id:90,run_attempt:2,status:'completed',conclusion:'success'})),source:{sha:commit,tree:{sha:tree}},receipt,outcome,publishedDigest:digest+'\n',consumer:{'exit-codes.json':{tagExitCode:0,digestExitCode:0},'latest-exit-code.json':{latestExitCode:0},'tag-image.json':[structuredClone(i)],'digest-image.json':[structuredClone(i)],'latest-image.json':[structuredClone(i)]}};
}
test('successful tagged publication authenticates exact source/tree/attempt and consumer identities',()=>{const f=fixture();assert.equal(authenticatePublication(f).target.indexDigest,digest);f.run.status='in_progress';assert.equal(authenticatePublication(f).runAttempt,2);});
test('failed v1.2.6-style publication and failed or incomplete consumers cannot authorize synchronization',()=>{
 for(const [name,result]of [['publish','failure'],['consumer','failure'],['consumer','cancelled'],['qualify','skipped']]){const f=fixture();f.jobs.find(j=>j.name===name).conclusion=result;assert.throws(()=>authenticatePublication(f),/RELEASE_OR_CONSUMER_NOT_SUCCESSFUL/);}
 const f=fixture();f.outcome.result='failure';assert.throws(()=>authenticatePublication(f),/PARTIAL_OR_FAILED_PUBLICATION/);
});
test('substituted source, artifact identity, OCI identity, purpose and consumer data fail at the actual boundary',()=>{
 const cases=[f=>f.run.head_repository.id=1,f=>f.run.path='other.yml',f=>f.run.event='pull_request',f=>f.run.head_branch='main',f=>f.jobs[0].run_attempt=1,f=>f.source.tree.sha=commit,f=>f.receipt.entry.runId=91,f=>f.receipt.entry.workflowRevision=tree,f=>f.receipt.purpose='quality',f=>f.receipt.promotionEligible=false,f=>f.receipt.archiveSHA256='bad',f=>delete f.receipt.files['builder-scan.json'],f=>f.publishedDigest='sha256:'+'0'.repeat(64),f=>f.target.sourceCommit=tree,f=>f.outcome.consumerLatest.authenticated=false,f=>f.consumer['exit-codes.json'].tagExitCode=1,f=>f.consumer['latest-exit-code.json'].latestExitCode=1,f=>f.consumer['digest-image.json'][0].Id=digest,f=>f.consumer['latest-image.json'][0].Architecture='arm64'];
 for(const change of cases){const f=fixture();change(f);assert.throws(()=>authenticatePublication(f));}
});
test('publication artifacts reject wrong run, attempt, source, repository, digest, expiry and size before extraction',()=>{
 const {run}=fixture(),a={id:11,name:'release-publication-90-2',digest,size_in_bytes:100,expired:false,workflow_run:{id:90,head_sha:commit,repository_id:repositoryId,head_repository_id:repositoryId}};validatePublicationArtifact(a,run,'release-publication');
 for(const change of [a=>a.name='release-publication-90-1',a=>a.expired=true,a=>a.digest='bad',a=>a.size_in_bytes=4*1024*1024,a=>a.workflow_run.id=91,a=>a.workflow_run.head_sha=tree,a=>a.workflow_run.repository_id=1]){const bad=structuredClone(a);change(bad);assert.throws(()=>validatePublicationArtifact(bad,run,'release-publication'),/INVALID_PUBLICATION_ARTIFACT/);}
});
function docs(){const old={...fixture().target,version:'1.2.7',sourceCommit:'1'.repeat(40),indexDigest:'sha256:'+'2'.repeat(64)};return {'README.md':'Current published stable version: **1.2.7**, available as\n`ghcr.io/thestateofwhere/zevyrn:latest` or `:1.2.7` for **Linux/amd64**.\nPrivate/internal guidance; screenshot v1.2.4.','INSTALLATION.md':'Current stable version: **1.2.7**, also available as the immutable version tag\n`ghcr.io/thestateofwhere/zevyrn:1.2.7`.\nSource commit: `'+old.sourceCommit+'`.\nImmutable OCI index: `'+old.indexDigest+'`.\ndocker compose pull\ndocker compose up -d\ndocker compose ps\nBuild v1.2.7: zevyrn:1.2.7-local\nHistorical v1.2.6 remains unpublished.','RELEASE-NOTES.md':'# Zevyrn 1.2.7 - published\nHistorical details.\n# Zevyrn 1.2.6 - qualified but not published\nPreserve failure.','docs/RELEASING.md':'Historical record '+old.sourceCommit+'\nOwner gates and private/internal deployment.','.github/published-image.json':JSON.stringify(old,null,2)+'\n'};}
test('documentation sync changes only reviewed files, preserves historical notes, deployment and Docker usage',()=>{
 const files=docs(),record=authenticatePublication(fixture()),changes=documentationChanges(files,record);assert.deepEqual(Object.keys(changes).sort(),[...syncFiles].sort());
 assert(changes['README.md'].includes(':latest'));assert(changes['README.md'].includes('screenshot v1.2.4'));assert(changes['INSTALLATION.md'].includes('v1.2.8'));assert(changes['INSTALLATION.md'].includes('docker compose up -d'));assert(changes['INSTALLATION.md'].includes('v1.2.6 remains unpublished'));
 assert(changes['RELEASE-NOTES.md'].endsWith(files['RELEASE-NOTES.md']));assert.equal(JSON.parse(changes['.github/published-image.json']).platformDigest,record.target.platformDigest);
 assert.deepEqual(documentationChanges({...files,...changes},record),{});
});
test('partially updated monitoring pin still repairs remaining documentation; older retry cannot downgrade',()=>{const f=docs(),r=authenticatePublication(fixture());f['.github/published-image.json']=JSON.stringify(r.target);assert(Object.keys(documentationChanges(f,r)).length>0);f['README.md']=f['README.md'].replaceAll('1.2.7','1.2.9');assert.throws(()=>documentationChanges(f,r),/STALE_SYNCHRONIZATION/);const bad={...f,'.github/published-image.json':JSON.stringify({...r.target,version:'1.2.9'})};assert.throws(()=>documentationChanges(bad,r),/STALE_SYNCHRONIZATION/);});
test('GitHub Release matching is idempotent and conflicting drafts, versions, source or image fail safely',()=>{const r=authenticatePublication(fixture()),existing={tag_name:'v1.2.8',name:'Zevyrn v1.2.8',body:releaseNotes(r),draft:false,prerelease:false};assert.equal(releaseAction(null,r),'create');assert.equal(releaseAction(existing,r),'keep');for(const change of [e=>e.tag_name='v1.2.6',e=>e.draft=true,e=>e.prerelease=true,e=>e.body='unrelated',e=>e.name='Other project']){const e=structuredClone(existing);change(e);assert.throws(()=>releaseAction(e,r),/CONFLICTING_GITHUB_RELEASE/);}assert(existing.body.includes('blob/v1.2.8/RELEASE-NOTES.md'));assert(!existing.body.includes('vulnerability-free'));});
function transport({existing=null,changes={'README.md':'new'},superseded=false,failPR=false,pulls=[],newer=false}={}){const record=authenticatePublication(fixture()),plan={action:superseded?'superseded':'synchronize',record,changes},events=[];let release=existing,failed=false;
 const io={revalidate:async()=>structuredClone(plan),release:async()=>release,createRelease:async()=>{events.push('create-release');release={id:1,tag_name:'v1.2.8',name:'Zevyrn v1.2.8',body:releaseNotes(record),draft:false,prerelease:false};},latestRelease:async()=>({tag_name:newer?'v1.2.9':'v1.2.8'}),markLatest:async()=>events.push('latest'),pulls:async()=>pulls,commit:async()=>{events.push('commit');return commit;},updateBranch:async()=>events.push('branch'),pull:async()=>{events.push('pull');if(failPR&&!failed){failed=true;throw Error('API_FAILURE');}return 42;}};return {plan,io,events,existing:()=>release};}
test('partial GitHub Release success plus PR failure recovers without duplicate release or publication',async()=>{const t=transport({failPR:true});await assert.rejects(synchronize(t.plan,t.io),/API_FAILURE/);assert.equal(t.events.filter(e=>e==='create-release').length,1);assert.equal((await synchronize(t.plan,t.io)).status,'proposed');assert.equal(t.events.filter(e=>e==='create-release').length,1);assert(!t.events.some(e=>/publish|registry|tag/.test(e)));});
test('duplicate PR, no-op, superseded retries and changed plans are handled without unauthorized writes',async()=>{
 const noop=transport({changes:{}});assert.equal((await synchronize(noop.plan,noop.io)).status,'no-op');assert.deepEqual(noop.events,['create-release']);
 const old=transport({superseded:true});assert.equal((await synchronize(old.plan,old.io)).status,'superseded');assert.deepEqual(old.events,[]);
 const dup=transport({pulls:[{},{}]});await assert.rejects(synchronize(dup.plan,dup.io),/DUPLICATE_SYNCHRONIZATION_PR/);assert(!dup.events.includes('commit'));
 const repeated=transport({pulls:[{number:42,state:'open',user:{login:'github-actions[bot]'}}]});assert.equal((await synchronize(repeated.plan,repeated.io)).pr,42);
 const closed=transport({pulls:[{number:42,state:'closed',user:{login:'github-actions[bot]'}}]});await assert.rejects(synchronize(closed.plan,closed.io),/CLOSED_SYNCHRONIZATION_PR_REQUIRES_OWNER_REVIEW/);assert(!closed.events.includes('commit'));
 const changed=transport();changed.io.revalidate=async()=>({...changed.plan,extra:'tamper'});await assert.rejects(synchronize(changed.plan,changed.io),/SYNCHRONIZATION_PLAN_CHANGED/);assert.deepEqual(changed.events,[]);
 const newer=transport({newer:true});await assert.rejects(synchronize(newer.plan,newer.io),/NEWER_GITHUB_RELEASE/);assert(!newer.events.includes('commit'));
 const extra=transport({changes:{'Dockerfile':'unreviewed'}});await assert.rejects(synchronize(extra.plan,extra.io),/UNEXPECTED_CHANGED_FILE/);assert.deepEqual(extra.events,[]);
});
test('published target transition suppresses obsolete fixes without changing monitoring or treating failed publication as success',()=>{const t=fixture().target;assert.equal(transitionPending(t,'1.2.9'),true);assert.equal(transitionPending(t,'1.2.8'),false);assert.equal(transitionPending(t,null),false);const f=fixture();f.jobs.find(j=>j.name==='consumer').conclusion='failure';assert.equal(completedPublication(f.run,f.workflow,f.jobs,false),'1.2.8');assert.throws(()=>completedPublication(f.run,f.workflow,f.jobs));});
const fullSource={skip:!existsSync('.github/workflows/release.yml')&&'Source workflow contracts'};
test('sync jobs use reviewed main, separate read/write scopes, disabled writer and metadata-only recovery',fullSource,()=>{
 const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(readFileSync('.github/workflows/release.yml','utf8')),plan=w.jobs['synchronization-plan'],writer=w.jobs['synchronization-write'];
 assert.equal(plan.needs,'consumer');assert(plan.if.includes("needs.consumer.result == 'success'"));assert(plan.if.includes("inputs.operation == 'synchronize'"));assert(w.jobs.resolve.if.includes("!= 'synchronize'"));assert(writer.if.includes('false &&'));assert.equal(writer.needs,'synchronization-plan');
 assert.deepEqual(w.permissions,{});assert.deepEqual(plan.permissions,{contents:'read',actions:'read'});assert.deepEqual(writer.permissions,{contents:'write',actions:'read','pull-requests':'write'});assert(!writer.environment&&!writer.secrets);assert.equal(w.concurrency['cancel-in-progress'],false);
 for(const job of [plan,writer]){assert.equal(job.steps[0].with.ref,'main');assert.equal(job.steps[0].with['persist-credentials'],false);assert(job.steps.some(s=>s.run==='npm ci --ignore-scripts --no-audit --no-fund'));assert(!/packages:|docker |skopeo |release-integrity.mjs publish|npm test/.test(JSON.stringify(job)));}
 const code=readFileSync('scripts/release-synchronization.mjs','utf8');assert(!/force:true|\/reviews|enablePullRequestAutoMerge|command\('(docker|skopeo)'/.test(code));assert(code.includes("'--verify-tag'"));assert(code.includes('force:false'));assert(!code.includes("command('git',['push'"));
 const maintenance=readFileSync('scripts/security-maintenance.mjs','utf8');assert(maintenance.includes('monitoringTransition(publishedImage())'));assert(maintenance.includes('PUBLISHED_TARGET_SYNCHRONIZATION_PENDING'));
});
test('writer CLI is blocked before GitHub calls without explicit enablement and sanitizes errors',async()=>{const dir=mkdtempSync(join(tmpdir(),'zevyrn-disabled-sync-'));try{const r=spawnSync(process.execPath,['scripts/release-synchronization.mjs','write','plan'],{encoding:'utf8',env:{...process.env,GITHUB_REPOSITORY:'TheStateOfWhere/zevyrn-password-generator',SYNCHRONIZATION_WRITES_ENABLED:'false',GH_TOKEN:'fixture-secret-never-print',PATH:dir}});assert.equal(r.status,1);assert(r.stderr.includes('SYNCHRONIZATION_WRITER_DISABLED'));assert(!r.stderr.includes('fixture-secret-never-print'));}finally{await rm(dir,{recursive:true,force:true});}});

test('metadata synchronization requires the protected environment in the tagged workflow',()=>{
 const valid='jobs:\n  publish:\n    environment: zevyrn-ghcr-publication\n    needs: [resolve, qualify]\n  consumer:\n    needs: [qualify, publish]\n';validateSourceWorkflow(valid);
 assert.throws(()=>validateSourceWorkflow(valid.replace('zevyrn-ghcr-publication','unprotected')),/MISSING_PROTECTED_PUBLICATION/);
});
test('changed source after partial Release creation blocks PR writes and is recoverable without publishing',async()=>{
 const t=transport();let reads=0;t.io.revalidate=async()=>++reads===1?t.plan:{...t.plan,source:'moved'};await assert.rejects(synchronize(t.plan,t.io),/SYNCHRONIZATION_PLAN_CHANGED/);assert.deepEqual(t.events,['create-release']);
});

test('optional UI input does not weaken exact main quality run requirements for manual verify/release',()=>{
 assert.equal(requestedQualityRun({GITHUB_EVENT_NAME:'push'}),undefined);assert.equal(requestedQualityRun({GITHUB_EVENT_NAME:'workflow_dispatch',QUALITY_RUN_ID:'42'}),42);
 for(const value of ['',undefined,'0','x','-1','1.5'])assert.throws(()=>requestedQualityRun({GITHUB_EVENT_NAME:'workflow_dispatch',QUALITY_RUN_ID:value}),/EXACT_MAIN_QUALITY_RUN_REQUIRED/);
});
