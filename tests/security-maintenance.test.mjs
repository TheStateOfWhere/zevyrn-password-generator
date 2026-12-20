import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,existsSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {approvedTrivy} from '../scripts/ci-security.mjs';
import {repository,repositoryId} from '../scripts/release-integrity.mjs';
import {metadataFiles} from '../scripts/sync-dependencies.mjs';
import {authenticateMonitor,policyVersions,validateUpstream,resolveUpstream,maintenancePlan,candidateFiles,validatePlanFreshness,decodeState,writeProposal,branch,compare} from '../scripts/security-maintenance.mjs';
const root=new URL('../',import.meta.url),read=p=>readFileSync(new URL(p,root),'utf8');
const fullSource={skip:!existsSync(new URL('../.github/',import.meta.url))&&'Source-only workflow/metadata contracts'};
const digest='sha256:'+'c'.repeat(64),source='a'.repeat(40),tree='b'.repeat(40),now=Date.UTC(2026,11,18,12);
const clone=structuredClone,current=()=>JSON.parse(read('scripts/dependency-metadata.json'));
const baseline=()=>Object.fromEntries(metadataFiles.map(p=>[p,read(p)]));
function fixture(){
  const target={image:'ghcr.io/thestateofwhere/zevyrn',version:'1.2.7',sourceCommit:source,indexDigest:digest,platform:'linux/amd64',platformDigest:digest,configDigest:digest};
  const context={repository,repositoryId,workflow:'.github/workflows/quality-security.yml',sourceCommit:source,sourceTree:tree,runId:42,runAttempt:1,event:'schedule',schedule:'41 6 * * *',startedAt:new Date(now-600000).toISOString()};
  const record={schemaVersion:1,purpose:'published-monitoring',promotionEligible:false,context,target,identity:{version:target.version,sourceCommit:source,indexDigest:digest,platformDigest:digest,configDigest:digest,diffIDs:[digest],scanArchiveSHA256:'d'.repeat(64)},scannerPolicy:approvedTrivy,scanner:{Version:approvedTrivy.version,VulnerabilityDB:{Version:2,UpdatedAt:context.startedAt,DownloadedAt:new Date(now-1000).toISOString(),NextUpdate:new Date(now+86400000).toISOString()},archiveSHA256:approvedTrivy.sha256,databaseSHA256:'d'.repeat(64)},scan:{imageID:digest,blocked:true,blockingVulnerabilities:1,secrets:0,results:[{type:'alpine',vulnerabilities:[{id:'CVE-2099-12345',severity:'HIGH',package:'busybox',installed:'1.37.0-r35',fixed:'1.37.0-r36'}]}]},policy:{blockingSeverities:['HIGH','CRITICAL'],secretLimit:0,runtimeDispositions:false},stages:{init:'success',retrieval:'success',scanner:'success',scan:'failure'},result:'failure',classification:'VULNERABILITY_POLICY',completedAt:new Date(now).toISOString()};
  const run={id:42,run_attempt:1,repository:{id:repositoryId},head_repository:{id:repositoryId},head_branch:'main',head_sha:source,event:'schedule',status:'completed',conclusion:'failure',workflow_id:5};
  const artifact={id:9,name:'published-monitoring-42-1',digest,expired:false,size_in_bytes:1024,workflow_run:{id:42,head_sha:source,repository_id:repositoryId,head_repository_id:repositoryId}};
  const jobs=[{name:'published-image',conclusion:'failure',steps:[['Initialize isolated anonymous monitoring','success'],['Authenticate and retrieve reviewed published digest','success'],['Verified monitoring scanner and fresh database','success'],['Scan authenticated published runtime only','failure']].map(([name,conclusion])=>({name,conclusion}))}];
  return {record,provenance:{run,artifact,jobs,workflow:{id:5,path:'.github/workflows/quality-security.yml'},source:{sha:source,tree:{sha:tree}}}};
}
function upstream(m=current()){
  const installed={...m.upgradeFloors,...m.baseFloors},available={...installed,busybox:'1.37.0-r36'};
  return {indexDigest:m.image.split('@')[1],platformDigest:m.platformDigest,environment:m.environment,alpine:'3.24',approvedAlpine:'3.24',repositories:['main','community'].map(r=>'https://dl-cdn.alpinelinux.org/alpine/v3.24/'+r),installed,available};
}
const planFor=(f=fixture(),m=current(),u=upstream(m),prs=[],state=null)=>maintenancePlan(f.record,m,u,'e'.repeat(64),prs,state);

test('maintenance authenticates complete monitor provenance, scan failure and fresh database',()=>{
  const f=fixture();authenticateMonitor(f.record,f.provenance,f.record.target,now);
  for(const change of [
    f=>f.provenance.run.event='pull_request',f=>f.provenance.run.head_repository.id++,f=>f.provenance.run.head_sha=tree,
    f=>f.provenance.run.run_attempt++,f=>f.provenance.workflow.id++,f=>f.provenance.source.tree.sha=source,
    f=>f.provenance.artifact.workflow_run.head_sha=tree,f=>f.provenance.artifact.expired=true,
    f=>f.record.context.sourceCommit=tree,f=>f.record.target.indexDigest='sha256:'+'0'.repeat(64),
    f=>f.record.scanner.VulnerabilityDB.NextUpdate=new Date(now-1).toISOString(),f=>f.provenance.jobs[0].steps[2].conclusion='failure'
  ]){const copy=clone(f);change(copy);assert.throws(()=>authenticateMonitor(copy.record,copy.provenance,f.record.target,now));}
  assert.throws(()=>authenticateMonitor(f.record,f.provenance,f.record.target,now+86400001));
});
test('standard APK policy parsing requires signed official repository availability',()=>{
  const repos=upstream().repositories;
  const text='busybox policy:\n  1.37.0-r36:\n    '+repos[0]+'\n  1.37.0-r35:\n    lib/apk/db/installed\n';
  assert.deepEqual(policyVersions(text,['busybox'],repos),{busybox:'1.37.0-r36'});
  assert.throws(()=>policyVersions(text.replace(repos[0],'https://untrusted.invalid/main'),['busybox'],repos));
  assert.throws(()=>policyVersions('busybox policy:\n  1.37.0-r35:\n    lib/apk/db/installed\n',['busybox'],repos));
  assert.throws(()=>policyVersions(text.replace('1.37.0-r36','run-command'),['busybox'],repos));
});
test('complete upstream resolver uses installed listing, exact digests and credential-free subprocesses',()=>{
  const m=current(),u=upstream(m),directory=mkdtempSync(join(tmpdir(),'zevyrn-upstream-')),previous=process.env.DOCKER_CONFIG;
  const digest=text=>'sha256:'+createHash('sha256').update(text).digest('hex');
  const manifest=JSON.stringify({schemaVersion:2,config:{digest:'sha256:'+'d'.repeat(64)}}),platform=digest(manifest);
  const index=JSON.stringify({schemaVersion:2,manifests:[{digest:platform,platform:{os:'linux',architecture:'amd64'}}]});
  m.image=m.image.split('@')[0]+'@'+digest(index);m.platformDigest=platform;
  writeFileSync(join(directory,'config.json'),'{}');writeFileSync(join(directory,'auth.json'),'{"auths":{}}');process.env.DOCKER_CONFIG=directory;
  let listings=0;
  try{
    const exec=(bin,args,options)=>{
      assert(!Object.keys(options.env).some(k=>/TOKEN|SECRET|PASSWORD|AUTH/i.test(k)));
      if(bin==='skopeo')return args.at(-1).endsWith(platform)?manifest:index;
      if(args[0]==='pull')return '';
      if(args[0]==='image')return JSON.stringify([{Id:'sha256:'+'d'.repeat(64),Os:'linux',Architecture:'amd64',Config:{Env:m.environment}}]);
      assert.equal(args[0],'run');assert(args.includes('--read-only')&&args.includes('no-new-privileges'));
      if(args.at(-1)==='/etc/alpine-release')return '3.24.1\n';
      if(args.at(-1)==='/etc/apk/repositories')return u.repositories.join('\n')+'\n';
      if(args.includes('info')){assert.deepEqual(args.slice(-2),['info','-v']);listings++;return Object.entries({...m.upgradeFloors,...m.baseFloors}).filter(([n])=>n!=='openssl').map(([n,v])=>n+'-'+v).join('\n')+'\nalpine-baselayout-3.7.2-r1\n';}
      assert(args.includes('policy')&&!args.includes('--allow-untrusted'));
      return Object.entries({...m.upgradeFloors,...m.baseFloors}).map(([n,v])=>n+' policy:\n  '+v+':\n    '+u.repositories[0]).join('\n')+'\n';
    };
    const result=resolveUpstream(m,exec,true);assert.equal(listings,1);assert.equal(result.installed.busybox,m.upgradeFloors.busybox);assert.equal(result.installed.openssl,null);assert.equal(result.available.openssl,m.upgradeFloors.openssl);assert.equal(result.indexDigest,digest(index));
  }finally{if(previous===undefined)delete process.env.DOCKER_CONFIG;else process.env.DOCKER_CONFIG=previous;rmSync(directory,{recursive:true,force:true});}
});
test('compatible available fix creates metadata candidate; absent, resolved and no-op cases do not create PRs',()=>{
  const f=fixture(),m=current(),u=upstream(m);assert.equal(planFor(f,m,u).action,'candidate');
  assert.equal(planFor(f,m,{...u,available:{...u.available,busybox:'1.37.0-r35'}}).reason,'NO_SUPPORTED_AVAILABLE_FIX');
  const resolved=clone(f);resolved.record.scan.results[0].vulnerabilities[0].fixed='1.37.0-r35';assert.equal(planFor(resolved).reason,'SOURCE_ALREADY_FIXED_RELEASE_PENDING');
  const accepted=clone(f);accepted.record.classification='ACCEPTED';assert.equal(planFor(accepted).reason,'NO_BLOCKING_FINDINGS');
});
test('historical v1.2.5 BusyBox/Nginx scenario resolves six HIGH plus supporting synthetic findings',()=>{
  const f=fixture(),m={"image":"nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce","platformDigest":"sha256:e34b30a4e3653605a212b827a52133b54fb40b187547e5899ecd5f0cbe5f9e90","environment":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","NGINX_VERSION=1.30.9","PKG_RELEASE=1","DYNPKG_RELEASE=1","NJS_VERSION=1.0.2","NJS_RELEASE=1","ACME_VERSION=0.4.2"],"upgradeFloors":{"libexpat":"2.10.0-r0","zlib":"1.4-r0","libx11":"1.8.14-r0","brotli-libs":"1.2.1-r0","curl":"8.23.0-r0","libcurl":"8.23.0-r0","libxslt":"1.1.43-r4","musl-utils":"1.2.6-r3","libxml2":"2.13.9-r3","libcrypto3":"3.5.10-r0","libssl3":"3.5.10-r0","openssl":"3.5.10-r0","busybox":"1.37.0-r35","busybox-binsh":"1.37.0-r35","ssl_client":"1.37.0-r35"},"baseFloors":{"nginx":"1.30.9-r1","libxpm":"3.5.20-r0"}};m.image=m.image.replace('1.30.9','1.30.8');m.environment=m.environment.map(e=>e.replace('NGINX_VERSION=1.30.9','NGINX_VERSION=1.30.8'));m.baseFloors.nginx='1.30.8-r1';
  for(const name of ['busybox','busybox-binsh','ssl_client'])m.upgradeFloors[name]='1.37.0-r32';
  f.record.target.version='1.2.5';const findings=[];
  for(const name of ['busybox','busybox-binsh','ssl_client'])for(const [id,fixed] of [['CVE-2026-124747','1.37.0-r35'],['CVE-2026-38754','1.37.0-r33']])findings.push({id,severity:'HIGH',package:name,installed:'1.37.0-r32',fixed});
  for(let i=0;i<6;i++)findings.push({id:'CVE-2099-'+(12000+i),severity:'MEDIUM',package:'nginx',installed:'1.30.8-r1',fixed:'1.30.9-r0'});
  for(let i=0;i<9;i++)findings.push({id:'CVE-2099-'+(13000+i),severity:'LOW',package:'busybox',installed:'1.37.0-r32',fixed:'1.37.0-r35'});
  f.record.scan.results[0].vulnerabilities=findings;f.record.scan.blockingVulnerabilities=6;
  const u=upstream(m);u.environment=u.environment.map(e=>e.replace('NGINX_VERSION=1.30.8','NGINX_VERSION=1.30.9'));u.installed.nginx='1.30.9-r1';u.available.nginx='1.30.9-r1';for(const n of ['busybox','busybox-binsh','ssl_client'])u.available[n]='1.37.0-r35';
  const p=planFor(f,m,u);assert.equal(findings.length,21);assert.equal(p.action,'candidate');assert(p.metadata.image.includes('nginx:1.30.9-alpine@'));
  for(const n of ['busybox','busybox-binsh','ssl_client'])assert.equal(p.metadata.upgradeFloors[n],'1.37.0-r35');
});
test('unsupported dependency, malformed advisory and infrastructure outcomes never produce a candidate',()=>{
  for(const change of [f=>f.record.classification='SCANNER_OR_DATABASE_FAILURE',f=>f.record.classification='SECRET_FINDING',f=>f.record.scan.results[0].vulnerabilities[0].package='new-package',f=>f.record.scan.results[0].vulnerabilities[0].fixed='1.2.3-r0; arbitrary command']){
    const f=fixture();change(f);assert.equal(planFor(f).action,'issue');
  }
  for(const change of [u=>u.alpine='3.25',u=>u.environment=u.environment.map(e=>e.replace('1.30.9','1.31.0')),u=>u.repositories[0]='https://untrusted.invalid/main']){const u=upstream();change(u);assert.throws(()=>validateUpstream(u,current()));}
});
test('fingerprint ignores run/clock churn but reconsiders changed upstream, advisory or relevant source',()=>{
  const f=fixture(),p=planFor(f),state={fingerprint:p.fingerprint};assert.equal(planFor(f,current(),upstream(),[],state).reason,'UNCHANGED_ATTEMPT');
  f.record.context.runId++;f.record.completedAt=new Date(now+5000).toISOString();assert.equal(planFor(f).fingerprint,p.fingerprint);
  const changed=upstream();changed.available.busybox='1.37.0-r37';assert.notEqual(planFor(f,current(),changed).fingerprint,p.fingerprint);
  f.record.scan.results[0].vulnerabilities[0].fixed='1.37.0-r37';assert.notEqual(planFor(f).fingerprint,p.fingerprint);
  assert.notEqual(maintenancePlan(f.record,current(),upstream(),'f'.repeat(64)).fingerprint,p.fingerprint);
});
test('writer rechecks original monitor age and database freshness after queueing',()=>{
  const f=fixture(),packet={plan:planFor(f),context:{monitorStartedAt:f.record.context.startedAt,monitorCompletedAt:f.record.completedAt},scanner:f.record.scanner};
  validatePlanFreshness(packet,now);assert.throws(()=>validatePlanFreshness(packet,now+86400001),/STALE_MAINTENANCE_PLAN/);
  const expired=clone(packet);expired.scanner.VulnerabilityDB.NextUpdate=new Date(now-1).toISOString();assert.throws(()=>validatePlanFreshness(expired,now));
  const future=clone(packet);future.context.monitorCompletedAt=new Date(now+1).toISOString();assert.throws(()=>validatePlanFreshness(future,now),/STALE_MAINTENANCE_PLAN/);
});
test('existing Dependabot runtime proposals block competing PRs; Node proposals remain independent',()=>{
  const held=planFor(fixture(),current(),upstream(),[{number:12,user:{login:'dependabot[bot]'},head:{ref:'dependabot/docker/nginx-1.31.0-alpine'}}]);
  assert.equal(held.reason,'EXISTING_DEPENDABOT_NGINX_PROPOSAL');assert.equal(planFor(fixture(),current(),upstream(),[],{fingerprint:held.fingerprint}).action,'candidate');
  assert.equal(planFor(fixture(),current(),upstream(),[{user:{login:'dependabot[bot]'},head:{ref:'dependabot/docker/node-26-alpine'}}]).action,'candidate');
});
function fakeIO(){
  const calls=[];let state=null,head=null,pulls=[];
  return {calls,state:()=>state,pulls:()=>pulls,branch:()=>head,
    reserve:(id,body)=>{calls.push('reserve');const text=body.slice(body.indexOf('{'),body.indexOf(' -->'));state={...JSON.parse(text),commentId:10};return 10;},
    commit:()=>{calls.push('commit');return 'f'.repeat(40);},updateBranch:value=>{calls.push('branch');head=value;},
    pull:()=>{calls.push('pull');pulls=[{number:15,user:{login:'github-actions[bot]'},head:{ref:branch,sha:head}}];return 15;}
  };
}
test('actual candidate preparation reuses SM-02 and protects compiler and unrelated metadata',fullSource,()=>{
  const m=baseline(),p=planFor(),changes=candidateFiles(p,m);assert(changes.Dockerfile.includes('busybox>=1.37.0-r36'));assert(!Object.hasOwn(changes,'scripts/compiler-integrity.json'));
  assert(!Object.hasOwn(changes,'.github/workflows/release.yml'));
  const bad=clone(p);bad.metadata.upgradeFloors.busybox='1.37.0-r34';assert.throws(()=>candidateFiles(bad,m));
  const changed={...m};const c=JSON.parse(changed['scripts/compiler-integrity.json']);c.artifacts[0].version='99.0.0';changed['scripts/compiler-integrity.json']=JSON.stringify(c,null,2)+'\n';
  const io=fakeIO();assert.throws(()=>writeProposal(p,{source,tree,monitorRun:42},changed,io));assert.equal(io.calls.length,0);
});
test('writer reserves once, uses one branch, rejects human changes and never repeats a failed tuple',fullSource,()=>{
  const p=planFor(),io=fakeIO(),ctx={source,tree,monitorRun:42};assert.equal(writeProposal(p,ctx,baseline(),io).status,'proposed');
  assert.deepEqual(io.calls,['reserve','commit','branch','reserve','pull','reserve']);assert.equal(writeProposal(p,ctx,baseline(),io).status,'no-op');assert.equal(io.calls.length,6);
  const failure=fakeIO();failure.commit=()=>{throw Error('Simulated infrastructure failure');};assert.throws(()=>writeProposal(p,ctx,baseline(),failure));assert.equal(writeProposal(p,ctx,baseline(),failure).status,'no-op');
  const human=fakeIO();human.pulls=()=>[{number:5,user:{login:'owner'},head:{ref:branch,sha:source}}];assert.throws(()=>writeProposal(p,ctx,baseline(),human));assert.equal(human.calls.length,0);
  const raced=fakeIO();raced.branch=()=>source;assert.throws(()=>writeProposal(p,ctx,baseline(),raced));assert.deepEqual(raced.calls,['reserve']);
  const overlap=fakeIO();overlap.pulls=()=>[{user:{login:'dependabot[bot]'},head:{ref:'dependabot/docker/nginx-1.31-alpine'}}];assert.throws(()=>writeProposal(p,ctx,baseline(),overlap));assert.equal(overlap.calls.length,0);
  const unchanged={...p,fingerprint:'0'.repeat(64)};io.commit=()=>null;assert.equal(writeProposal(unchanged,ctx,baseline(),io).status,'no-op-candidate');assert.equal(io.calls.filter(c=>c==='branch').length,1);
});
test('state parsing trusts only one bot marker and rejects malformed state',()=>{
  assert.equal(decodeState([{user:{login:'owner'},body:'<!-- zevyrn-runtime-maintenance untrusted -->'}]),null);
  assert.throws(()=>decodeState([{id:1,user:{login:'github-actions[bot]'},body:'<!-- zevyrn-runtime-maintenance invalid -->'}]));
  assert.throws(()=>compare('1.2.3-r0; command','1.2.3-r0'));
});
test('activated writer stays scheduled-main only with exact permissions and no approval or merge paths',fullSource,()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(read('.github/workflows/security-maintenance.yml'));
  assert.deepEqual(w.on,{workflow_run:{workflows:['Quality and security'],types:['completed']}});assert.deepEqual(w.permissions,{});
  const writerEnabled=true; // Change only this expected state when reviewing a deliberate disable PR.
  assert.equal(w.concurrency['cancel-in-progress'],false);assert.equal(w.jobs.propose.needs,'plan');assert.equal(w.jobs.propose.if.includes('false &&'),!writerEnabled);
  assert.deepEqual(w.jobs.plan.permissions,{contents:'read',actions:'read',issues:'read','pull-requests':'read'});
  assert.deepEqual(w.jobs.propose.permissions,{contents:'write',actions:'read',issues:'write','pull-requests':'write'});
  const github={repository,event:{repository:{id:repositoryId},workflow_run:{event:'schedule',head_branch:'main',head_repository:{id:repositoryId}}}},needs={plan:{result:'success'}};
  const eligible=(job,g=github,n=needs)=>Function('github','needs','return ('+job.if.replace(/^\$\{\{|\}\}$/g,'')+')')(g,n);
  for(const [name,job] of Object.entries(w.jobs)){
    assert.equal(eligible(job),name==='plan'||writerEnabled);
    for(const change of [g=>g.event.workflow_run.event='pull_request',g=>g.event.workflow_run.event='push',g=>g.event.workflow_run.event='workflow_dispatch',g=>g.event.workflow_run.head_branch='feature',g=>g.event.workflow_run.head_repository.id++,g=>g.repository='other/repository']){const bad=clone(github);change(bad);assert.equal(eligible(job,bad),false);}
  }
  for(const result of ['failure','cancelled','skipped'])assert.equal(eligible(w.jobs.propose,github,{plan:{result}}),false);
  assert(w.jobs.plan.if.includes("event == 'schedule'"));assert(w.jobs.plan.if.includes("head_branch == 'main'"));
  for(const [name,job] of Object.entries(w.jobs)){
    assert(!job.environment&&!job.secrets&&!job.permissions.packages);assert(!JSON.stringify(job).includes('pull_request_target'));
    assert.equal(job.steps[0].with.ref,'main');assert.equal(job.steps[0].with['persist-credentials'],false);
    assert(job.steps.some(s=>s.run?.includes('npm ci --ignore-scripts')));
    if(name==='plan')assert(Object.values(job.permissions).every(v=>v==='read'));
  }
  const source=read('scripts/security-maintenance.mjs');assert(!source.includes('shell:true'));assert(source.includes('force:false'));assert(!source.includes('apiKey'));
  assert(!/gh\s+pr\s+(?:review|merge)|enablePullRequestAutoMerge|\/reviews|\/merge[\x27\x22`/]/.test(source));
  for(const file of ['.github/workflows/quality-security.yml','.github/workflows/release.yml','.github/workflows/security-maintenance.yml'])assert(!/gh\s+pr\s+(?:review|merge)|enablePullRequestAutoMerge|\/reviews|\/merge[\x27\x22`/]/.test(read(file)));
});

test('runtime maintenance proposals retain the reviewed slim variant',()=>{
  const p=planFor();assert.equal(p.action,'candidate');assert.match(p.metadata.image,/-alpine-slim@sha256:/);
  const m=current();m.image=m.image.replace('-alpine-slim@','-alpine@');const f=fixture();assert.equal(planFor(f,m,upstream(m)).metadata.image.includes('-alpine@'),true);
});
