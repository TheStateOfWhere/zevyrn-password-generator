// Trusted main only. Advisory fields are data; all subprocesses use argv, never a shell.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import {isDeepStrictEqual as equal} from 'node:util';
import {repository,repositoryId,qualityZip,validateMonitoringEvidence,releaseFreshness} from './release-integrity.mjs';
import {publishedImage} from './ci-security.mjs';
import {metadataFiles,planSynchronization} from './sync-dependencies.mjs';
import {monitoringTransition} from './release-synchronization.mjs';

export const branch='automation/runtime-security-maintenance',issue=37;
const statePrefix='<!-- zevyrn-runtime-maintenance ',stateSuffix=' -->';
const hash=value=>createHash('sha256').update(typeof value==='string'||Buffer.isBuffer(value)?value:JSON.stringify(value)).digest('hex');
const sha=/^sha256:[a-f0-9]{64}$/,commit=/^[a-f0-9]{40}$/;
const version=/^(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?-r(0|[1-9]\d*)$/;
export function compare(a,b){
  const x=a.match(version),y=b.match(version);assert(x&&y,'UNSUPPORTED_PACKAGE_VERSION');
  for(let i=1;i<5;i++){const left=+(x[i]??0),right=+(y[i]??0);assert(Number.isSafeInteger(left)&&Number.isSafeInteger(right),'UNSUPPORTED_PACKAGE_VERSION');if(left!==right)return left>right?1:-1;}return 0;
}
function command(bin,args,options={}){
  const result=spawnSync(bin,args,{encoding:'utf8',timeout:120000,maxBuffer:16*1024*1024,...options});
  if(result.status!==0){const error=Error('TOOL_OR_UPSTREAM_FAILURE');error.operation=bin==='docker'?(args.includes('policy')?'apk-policy':args.includes('info')?'apk-inventory':args[0]==='pull'?'docker-pull':'docker-inspect'):bin==='skopeo'?'skopeo-inspect':bin==='gh'?'github-api':'git-read';throw error;}return result.stdout;
}
function api(path,method='GET',data){
  const args=['api',`repos/${repository}/${path}`,'--method',method];if(data!==undefined)args.push('--input','-');
  const out=command('gh',args,{input:data===undefined?undefined:JSON.stringify(data)});return out?JSON.parse(out):null;
}
function pages(path){const result=JSON.parse(command('gh',['api',`repos/${repository}/${path}${path.includes('?')?'&':'?'}per_page=100`,'--paginate','--slurp']));assert(result.every(Array.isArray),'INCOMPLETE_GITHUB_STATE');return result.flat();}
function download(id){const flags=command('gh',['api','--help']).includes('--allow-escape-sequences')?['--allow-escape-sequences']:[];return command('gh',['api',`repos/${repository}/actions/artifacts/${id}/zip`,...flags],{encoding:null});}
function git(...args){return command('git',args).trim();}
function files(){return Object.fromEntries(metadataFiles.map(p=>[p,readFileSync(p,'utf8')]));}
function relevantSource(){return hash(git('ls-tree','-r','HEAD','--','Dockerfile','package.json','package-lock.json','scripts','src','public','tests','.github/workflows'));}
const knownFloors=m=>({...m.upgradeFloors,...m.baseFloors});
const runtimeDependabot=p=>p.user?.login==='dependabot[bot]'&&p.head?.ref?.startsWith('dependabot/docker/nginx-');
const installedMeets=(upstream,name,minimum)=>typeof upstream.installed[name]==='string'&&compare(upstream.installed[name],minimum)>=0;
export function authenticateMonitor(record,provenance,target,now=Date.now()){
  const {run,workflow,artifact,source,jobs}=provenance;
  assert(run.repository?.id===repositoryId&&run.head_repository?.id===repositoryId&&run.head_branch==='main'&&run.event==='schedule','UNTRUSTED_MONITOR_RUN');
  assert(run.status==='completed'&&['success','failure'].includes(run.conclusion)&&Number.isSafeInteger(run.id)&&run.id>0,'INCOMPLETE_MONITOR_RUN');
  assert(workflow.path==='.github/workflows/quality-security.yml'&&run.workflow_id===workflow.id,'WRONG_MONITOR_WORKFLOW');
  assert(source.sha===run.head_sha&&source.tree?.sha===record.context.sourceTree,'WRONG_MONITOR_SOURCE');
  assert(record.context.sourceCommit===run.head_sha&&record.context.runId===run.id&&record.context.runAttempt===run.run_attempt,'WRONG_MONITOR_ATTEMPT');
  assert(!artifact.expired&&sha.test(artifact.digest)&&artifact.size_in_bytes>0&&artifact.size_in_bytes<=3*1024*1024,'INVALID_MONITOR_ARTIFACT');
  assert(artifact.name===`published-monitoring-${run.id}-${run.run_attempt}`&&artifact.workflow_run?.id===run.id&&artifact.workflow_run.head_sha===run.head_sha&&artifact.workflow_run.repository_id===repositoryId&&artifact.workflow_run.head_repository_id===repositoryId,'WRONG_MONITOR_ARTIFACT');
  validateMonitoringEvidence(record,record.context,target,now);
  const monitors=jobs.filter(j=>j.name==='published-image');assert(monitors.length===1,'MISSING_MONITOR_JOB');
  assert(monitors[0].conclusion===(record.result==='success'?'success':'failure'),'MONITOR_JOB_MISMATCH');
  assert(run.conclusion===(record.result==='success'?'success':'failure'),'MONITOR_CONCLUSION_MISMATCH');
  if(record.classification==='VULNERABILITY_POLICY'){
    assert(record.stages.scan==='failure','MONITOR_SCAN_STAGE_MISMATCH');releaseFreshness(record.context.startedAt,record.scanner,now);
    for(const [name,outcome] of [['Initialize isolated anonymous monitoring','success'],['Authenticate and retrieve reviewed published digest','success'],['Verified monitoring scanner and fresh database','success'],['Scan authenticated published runtime only','failure']])assert(monitors[0].steps?.filter(s=>s.name===name&&s.conclusion===outcome).length===1,'MONITOR_STEP_MISMATCH');
  }
  return record;
}
export function policyVersions(text,names,repositories){
  const found=Object.fromEntries(names.map(n=>[n,[]]));let name,selected;
  for(const line of text.split(/\r?\n/)){
    const heading=line.match(/^([a-z][a-z0-9_-]*) policy:$/);if(heading){name=heading[1];assert(Object.hasOwn(found,name),'UNEXPECTED_UPSTREAM_PACKAGE');selected=null;continue;}
    const entry=line.match(/^\s{2}([^\s:]+):$/);if(entry){assert(version.test(entry[1]),'UNSUPPORTED_PACKAGE_VERSION');selected=entry[1];continue;}
    const location=line.trim();if(location.startsWith('https://')){assert(repositories.includes(location),'UNEXPECTED_PACKAGE_REPOSITORY');assert(name&&selected,'MALFORMED_PACKAGE_POLICY');found[name].push(selected);}
  }
  for(const name of names){assert(found[name].length,'PACKAGE_AVAILABILITY_UNVERIFIED');found[name]=found[name].sort(compare).at(-1);}return found;
}
export function validateUpstream(upstream,current){
  assert(sha.test(upstream.indexDigest)&&sha.test(upstream.platformDigest),'INVALID_UPSTREAM_IDENTITY');
  assert(upstream.alpine===upstream.approvedAlpine&&/^3\.\d+$/.test(upstream.alpine),'DISTRIBUTION_REVIEW_REQUIRED');
  assert(upstream.repositories.length===2&&equal([...upstream.repositories].sort(),['community','main'].map(r=>`https://dl-cdn.alpinelinux.org/alpine/v${upstream.alpine}/${r}`).sort()),'REPOSITORY_REVIEW_REQUIRED');
  const next=upstream.environment.find(e=>e.startsWith('NGINX_VERSION='))?.split('=')[1],old=current.environment.find(e=>e.startsWith('NGINX_VERSION='))?.split('=')[1];
  assert(next&&old&&next.split('.').slice(0,2).join('.')===old.split('.').slice(0,2).join('.'),'NGINX_TRACK_REVIEW_REQUIRED');
  assert(compare(next+'-r0',old+'-r0')>=0,'UPSTREAM_DOWNGRADE');
  assert(equal(upstream.environment.map(e=>e.split('=')[0]),current.environment.map(e=>e.split('=')[0])),'ENVIRONMENT_REVIEW_REQUIRED');
  for(const name of Object.keys(knownFloors(current))){assert((upstream.installed[name]===null||version.test(upstream.installed[name]))&&version.test(upstream.available[name]),'PACKAGE_AVAILABILITY_UNVERIFIED');}
  for(const name of Object.keys(current.baseFloors))assert(typeof upstream.installed[name]==='string','BASE_PACKAGE_INVENTORY_MISSING');
  return upstream;
}
export function resolveUpstream(current,exec=command,pinnedOnly=false){
  const environment={...process.env};for(const key of Object.keys(environment))if(/TOKEN|SECRET|PASSWORD|AUTH/i.test(key))delete environment[key];
  assert(environment.DOCKER_CONFIG,'ISOLATED_DOCKER_CONFIG_REQUIRED');
  assert(equal(JSON.parse(readFileSync(join(environment.DOCKER_CONFIG,'config.json'),'utf8')),{}),'ANONYMOUS_DOCKER_REQUIRED');
  assert(equal(JSON.parse(readFileSync(join(environment.DOCKER_CONFIG,'auth.json'),'utf8')),{auths:{}}),'ANONYMOUS_DOCKER_REQUIRED');
  const run=(bin,args)=>exec(bin,args,{env:environment});
  const raw=reference=>run('skopeo',['inspect','--authfile',join(environment.DOCKER_CONFIG,'auth.json'),'--raw','docker://docker.io/library/'+(reference.includes('@')?'nginx@'+reference.split('@')[1]:reference)]);
  const names=Object.keys(knownFloors(current));assert(names.every(n=>/^[a-z][a-z0-9_-]*$/.test(n)),'INVALID_PACKAGE_SET');
  function inspect(reference){
    const bytes=raw(reference),index=JSON.parse(bytes),indexDigest='sha256:'+hash(bytes),matches=index.manifests?.filter(m=>m.platform?.os==='linux'&&m.platform?.architecture==='amd64');
    assert(index.schemaVersion===2&&matches?.length===1&&sha.test(matches[0].digest),'INVALID_UPSTREAM_INDEX');
    const manifestRaw=raw('nginx@'+matches[0].digest),manifest=JSON.parse(manifestRaw);assert('sha256:'+hash(manifestRaw)===matches[0].digest&&sha.test(manifest.config?.digest),'INVALID_UPSTREAM_MANIFEST');
    const image='docker.io/library/nginx@'+indexDigest;run('docker',['pull','--platform','linux/amd64',image]);
    const config=JSON.parse(run('docker',['image','inspect',image]));assert(config.length===1&&config[0].Id===manifest.config.digest&&config[0].Os==='linux'&&config[0].Architecture==='amd64','UPSTREAM_CONFIG_MISMATCH');
    const container=(entry,args)=>run('docker',['run','--rm','--pull','never','--platform','linux/amd64','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','32','--memory','128m','--tmpfs','/tmp:rw,noexec,nosuid,size=32m','--tmpfs','/var/cache/apk:rw,noexec,nosuid,size=32m','--entrypoint',entry,image,...args]);
    const alpine=container('/bin/cat',['/etc/alpine-release']).trim().match(/^(3\.\d+)\.\d+$/)?.[1];assert(alpine,'DISTRIBUTION_REVIEW_REQUIRED');
    const repositories=container('/bin/cat',['/etc/apk/repositories']).trim().split(/\r?\n/);assert(equal([...repositories].sort(),['community','main'].map(r=>`https://dl-cdn.alpinelinux.org/alpine/v${alpine}/${r}`).sort()),'REPOSITORY_REVIEW_REQUIRED');
    // With package arguments apk info defaults to description/web/size fields.
    const installed=Object.fromEntries(names.map(n=>[n,null]));for(const line of container('/sbin/apk',['info','-v']).trim().split(/\r?\n/)){const name=names.find(n=>line.startsWith(n+'-')&&version.test(line.slice(n.length+1)));if(name){assert(installed[name]===null,'PACKAGE_INVENTORY_INVALID');installed[name]=line.slice(name.length+1);}}
    // Approved apk-add targets such as openssl need not be preinstalled in the upstream base.
    assert(Object.keys(current.baseFloors).every(n=>typeof installed[n]==='string'),'BASE_PACKAGE_INVENTORY_MISSING');
    // apk authenticates the stock repository indexes with the verified official image's keys.
    const available=policyVersions(container('/sbin/apk',['--no-cache','--no-progress','policy',...names]),names,repositories);
    return {indexDigest,platformDigest:matches[0].digest,environment:config[0].Config.Env,alpine,repositories,installed,available};
  }
  const approved=inspect(current.image);assert(approved.indexDigest===current.image.split('@')[1]&&approved.platformDigest===current.platformDigest,'APPROVED_BASE_IDENTITY_MISMATCH');
  const family=current.image.match(/^nginx:(\d+\.\d+)\.\d+-(alpine(?:-slim)?)@/);assert(family,'RUNTIME_VARIANT_REVIEW_REQUIRED');
  const next=pinnedOnly?approved:inspect('nginx:'+family[1]+'-'+family[2]);
  return validateUpstream({...next,approvedAlpine:approved.alpine},current);
}
export function maintenancePlan(record,current,upstream,sourceState,openPRs=[],state=null){
  assert(/^[a-f0-9]{64}$/.test(sourceState),'INVALID_SOURCE_STATE');
  const findings=(record.scan?.results??[]).flatMap(r=>r.vulnerabilities).map(v=>({id:v.id,package:v.package,installed:v.installed,fixed:v.fixed,severity:v.severity})).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
  const proposals=openPRs.filter(runtimeDependabot).map(p=>({number:p.number,head:p.head.sha,branch:p.head.ref})).sort((a,b)=>a.number-b.number);
  const fingerprint=hash({target:record.target,findings,classification:record.classification,sourceState,upstream,proposals});
  const result=(action,reason,metadata=null)=>({schemaVersion:1,fingerprint,action,reason,metadata,findings:findings.map(v=>({id:/^CVE-\d{4}-\d{4,}$/.test(v.id)?v.id:'unavailable',package:/^[a-z][a-z0-9_-]*$/.test(v.package)?v.package:'unavailable',installed:version.test(v.installed)?v.installed:'unavailable',fixed:version.test(v.fixed)?v.fixed:'unavailable',severity:['HIGH','CRITICAL','MEDIUM','LOW','UNKNOWN'].includes(v.severity)?v.severity:'UNKNOWN'}))});
  if(state?.fingerprint===fingerprint)return result('ignore','UNCHANGED_ATTEMPT');
  if(record.classification==='ACCEPTED')return result('ignore','NO_BLOCKING_FINDINGS');
  if(record.classification!=='VULNERABILITY_POLICY')return result('issue','MONITOR_INFRASTRUCTURE_OR_SECRET_FAILURE');
  const blockers=findings.filter(v=>['HIGH','CRITICAL'].includes(v.severity));assert(blockers.length,'MISSING_BLOCKING_FINDINGS');
  if(!blockers.every(v=>/^CVE-\d{4}-\d{4,}$/.test(v.id)&&Object.hasOwn(knownFloors(current),v.package)&&version.test(v.fixed)&&version.test(v.installed)))return result('issue','UNSUPPORTED_OR_AMBIGUOUS_FIX');
  if(blockers.every(v=>compare(knownFloors(current)[v.package],v.fixed)>=0))return result('issue','SOURCE_ALREADY_FIXED_RELEASE_PENDING');
  if(!upstream)return result('issue','UPSTREAM_RESOLUTION_REQUIRED');validateUpstream(upstream,current);
  const metadata=structuredClone(current),nginx=upstream.environment.find(e=>e.startsWith('NGINX_VERSION=')).split('=')[1];
  const variant=current.image.match(/-(alpine(?:-slim)?)@/)[1];metadata.image='nginx:'+nginx+'-'+variant+'@'+upstream.indexDigest;metadata.platformDigest=upstream.platformDigest;metadata.environment=upstream.environment;
  for(const [name,minimum] of Object.entries(metadata.baseFloors))metadata.baseFloors[name]=compare(upstream.installed[name],minimum)>0?upstream.installed[name]:minimum;
  for(const v of findings){
    if(!Object.hasOwn(metadata.upgradeFloors,v.package)||!version.test(v.fixed))continue;
    if(compare(upstream.available[v.package],v.fixed)>=0&&compare(v.fixed,metadata.upgradeFloors[v.package])>0)metadata.upgradeFloors[v.package]=v.fixed;
  }
  for(const v of blockers){const minimum=knownFloors(metadata)[v.package];if(compare(minimum,v.fixed)<0||compare(upstream.available[v.package],minimum)<0&&!installedMeets(upstream,v.package,minimum))return result('issue','NO_SUPPORTED_AVAILABLE_FIX');}
  if(Object.entries(metadata.baseFloors).some(([name,minimum])=>compare(upstream.installed[name],minimum)<0))return result('issue','BASE_PACKAGE_FLOOR_UNSATISFIED');
  if(Object.entries(metadata.upgradeFloors).some(([name,minimum])=>compare(upstream.available[name],minimum)<0&&!installedMeets(upstream,name,minimum)))return result('issue','NO_SUPPORTED_AVAILABLE_FIX');
  if(equal(metadata,current))return result('ignore','NO_DEPENDENCY_CHANGE');
  if(openPRs.some(runtimeDependabot))return result('issue','EXISTING_DEPENDABOT_NGINX_PROPOSAL');
  return result('candidate','COMPATIBLE_FIX_AVAILABLE',metadata);
}
export function candidateFiles(plan,baseline){
  assert(plan.schemaVersion===1&&plan.action==='candidate'&&/^[a-f0-9]{64}$/.test(plan.fingerprint),'INVALID_PLAN');
  const input={...baseline,'scripts/dependency-metadata.json':JSON.stringify(plan.metadata,null,2)+'\n'};
  const changes=planSynchronization(input,baseline);
  changes['scripts/dependency-metadata.json']=input['scripts/dependency-metadata.json'];
  assert(Object.keys(changes).every(p=>!p.startsWith('.github/')),'WORKFLOW_WRITE_NOT_PERMITTED');
  assert(Object.keys(changes).length>1,'NO_OP_CANDIDATE');return changes;
}
export function validatePlanFreshness(packet,now=Date.now()){
  const start=Date.parse(packet.context.monitorStartedAt),end=Date.parse(packet.context.monitorCompletedAt);
  assert(Number.isFinite(start)&&Number.isFinite(end)&&start<=end&&end<=now&&now-start<=86400000,'STALE_MAINTENANCE_PLAN');
  if(packet.plan.action==='candidate')releaseFreshness(packet.context.monitorStartedAt,packet.scanner,now);
}
export function decodeState(comments){
  const matches=comments.filter(c=>c.user?.login==='github-actions[bot]'&&c.body?.startsWith(statePrefix));assert(matches.length<=1,'AMBIGUOUS_MAINTENANCE_STATE');
  if(!matches.length)return null;const comment=matches[0],end=comment.body.indexOf(stateSuffix),state=JSON.parse(comment.body.slice(statePrefix.length,end));
  assert(/^[a-f0-9]{64}$/.test(state.fingerprint)&&(!state.head||commit.test(state.head)),'INVALID_MAINTENANCE_STATE');return {...state,commentId:comment.id};
}
function stateBody(state,plan){return statePrefix+JSON.stringify(state)+stateSuffix+'\nRuntime security maintenance: '+plan.reason+'.\nFingerprint: `'+plan.fingerprint+'`.\n'+(plan.upstreamFailure?'Upstream diagnostic: '+plan.upstreamFailure+'\n':'')+plan.findings.map(f=>f.id+' '+f.package+' '+f.installed+' -> '+f.fixed).join('\n')+'\nMonitoring: https://github.com/'+repository+'/actions/runs/'+state.monitorRun+'\nInspect the linked workflow/PR before retrying. Identical inputs are not retried automatically; new upstream, advisory or relevant source inputs are reconsidered. Owner-authorized retry can remove this bot state comment.\nTracking: #37. No automatic merge, release or publication.\n'+(state.pr?'PR #'+state.pr:'');}
export function writeProposal(plan,context,baseline,io){
  assert(commit.test(context.source)&&commit.test(context.tree)&&/^[a-f0-9]{64}$/.test(plan.fingerprint),'INVALID_PLAN_CONTEXT');
  assert(['candidate','issue','ignore'].includes(plan.action)&&/^[A-Z_]+$/.test(plan.reason)&&Number.isSafeInteger(context.monitorRun)&&context.monitorRun>0,'INVALID_PLAN');
  const state=io.state(),pulls=io.pulls();if(state?.fingerprint===plan.fingerprint||plan.action==='ignore')return {status:'no-op'};
  if(plan.action==='candidate')assert(!pulls.some(runtimeDependabot),'DEPENDABOT_PROPOSAL_CHANGED');
  const existing=pulls.filter(p=>p.head?.ref===branch);assert(existing.length<=1,'AMBIGUOUS_MAINTENANCE_PR');
  if(existing.length)assert(existing[0].user.login==='github-actions[bot]'&&state?.head===existing[0].head.sha,'HUMAN_BRANCH_REVIEW_REQUIRED');
  const changes=plan.action==='candidate'?candidateFiles(plan,baseline):null;
  // Reserve before branch/PR writes: a failed attempt cannot loop on identical inputs.
  let progress={fingerprint:plan.fingerprint,source:context.source,monitorRun:context.monitorRun,head:state?.head??null,pr:existing[0]?.number??null};
  const commentId=io.reserve(state?.commentId,stateBody(progress,plan));
  if(!changes)return {status:'reported'};
  const currentHead=io.branch();assert(!currentHead||currentHead===state?.head,'HUMAN_BRANCH_REVIEW_REQUIRED');
  const head=io.commit(changes,context,currentHead);
  if(head===null){assert(currentHead,'INVALID_NO_OP_CANDIDATE');io.reserve(commentId,stateBody(progress,plan));return {status:'no-op-candidate',pr:progress.pr};}
  io.updateBranch(head,currentHead);progress={...progress,head};io.reserve(commentId,stateBody(progress,plan));
  const summary=plan.findings.map(f=>'- '+f.id+' '+f.severity+' ('+f.package+': '+f.installed+' -> '+f.fixed+')').join('\n');
  const pr=io.pull(existing[0]?.number,{title:'Fix supported published runtime vulnerabilities',head:branch,base:'main',body:'Automated security maintenance for #37.\n\n'+statePrefix+plan.fingerprint+stateSuffix+'\nPublished findings have supported upstream fixes. Exact image, floor and compiler metadata checks remain mandatory.\nApprove normal required workflows if GitHub requests it; no auto-merge or publication.\n\n'+summary+'\n\nReviewed runtime metadata:\n```json\n'+JSON.stringify(plan.metadata,null,2)+'\n```\nSource: `'+context.source+'`\nMonitoring run: https://github.com/'+repository+'/actions/runs/'+context.monitorRun+'\n'});
  progress={...progress,head,pr};io.reserve(commentId,stateBody(progress,plan));return {status:'proposed',pr,head};
}
async function monitorInput(runId,trigger){
  assert(Number.isSafeInteger(runId)&&runId>0,'INVALID_RUN_ID');
  const run=api(`actions/runs/${runId}`);assert(run.run_attempt===trigger.run_attempt&&run.head_sha===trigger.head_sha&&run.event==='schedule'&&run.head_repository?.id===repositoryId,'UNTRUSTED_MONITOR_TRIGGER');const listing=api(`actions/runs/${runId}/artifacts?per_page=100`);assert(listing.total_count===listing.artifacts.length,'INCOMPLETE_ARTIFACT_LIST');
  const selected=listing.artifacts.filter(a=>a.name===`published-monitoring-${run.id}-${run.run_attempt}`);if(!selected.length)return null;assert(selected.length===1,'AMBIGUOUS_MONITOR_ARTIFACT');
  const artifact=api(`actions/artifacts/${selected[0].id}`),directory=join(mkdtempSync(join(tmpdir(),'zevyrn-monitor-')),'packet');
  const bytes=download(artifact.id);assert(bytes.length<=3*1024*1024,'OVERSIZED_MONITOR_ARTIFACT');
  await qualityZip(bytes,artifact.digest,directory,{files:['monitoring.json','summary.md']});
  const record=JSON.parse(readFileSync(join(directory,'monitoring.json'),'utf8')),workflow=api('actions/workflows/quality-security.yml'),source=api(`git/commits/${run.head_sha}`),jobs=api(`actions/runs/${run.id}/attempts/${run.run_attempt}/jobs?per_page=100`);assert(jobs.total_count===jobs.jobs.length,'INCOMPLETE_JOB_LIST');
  authenticateMonitor(record,{run,workflow,artifact,source,jobs:jobs.jobs},publishedImage());
  command('git',['merge-base','--is-ancestor',run.head_sha,'HEAD']);return record;
}
function currentMain(){const source=git('rev-parse','HEAD'),main=api('branches/main');assert(main.commit.sha===source,'MAIN_MOVED_RETRY_LATER');const runs=api(`actions/workflows/quality-security.yml/runs?head_sha=${source}&event=push&status=success&per_page=100`);assert(runs.workflow_runs.some(r=>r.head_branch==='main'&&r.repository.id===repositoryId&&r.head_repository.id===repositoryId),'SUCCESSFUL_MAIN_CI_REQUIRED');return {source,tree:git('rev-parse','HEAD^{tree}')};}
async function prepare(output){
  const context=currentMain(),event=JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH,'utf8'));assert(process.env.GITHUB_REPOSITORY===repository&&event.repository?.id===repositoryId,'WRONG_REPOSITORY');
  assert(event.workflow_run?.event==='schedule'&&event.workflow_run.head_branch==='main','UNTRUSTED_TRIGGER');
  const record=await monitorInput(event.workflow_run.id,event.workflow_run);if(!record){writeFileSync(output,JSON.stringify({action:'ignore',reason:'NOT_A_PUBLISHED_MONITOR_RUN'})+'\n');return;}
  if(await monitoringTransition(publishedImage())){writeFileSync(output,JSON.stringify({action:'ignore',reason:'PUBLISHED_TARGET_SYNCHRONIZATION_PENDING'})+'\n');return;}
  const baseline=files(),current=JSON.parse(baseline['scripts/dependency-metadata.json']),state=decodeState(pages(`issues/${issue}/comments`)),pulls=pages('pulls?state=open');
  const sourceState=relevantSource();let upstream=null,preliminary=maintenancePlan(record,current,null,sourceState,pulls);
  let resolutionError=null;if(preliminary.reason==='UPSTREAM_RESOLUTION_REQUIRED')try{upstream=resolveUpstream(current);}catch(error){const code=error.message?.split('\n')[0];resolutionError=/^[A-Z_]+$/.test(code)?code:'UPSTREAM_TOOL_FAILURE';}
  const plan=maintenancePlan(record,current,upstream,sourceState,pulls,state);if(resolutionError){plan.reason='UPSTREAM_REVIEW_REQUIRED';plan.upstreamFailure=resolutionError;plan.fingerprint=hash({fingerprint:plan.fingerprint,resolutionError});}
  const changes=plan.action==='candidate'?candidateFiles(plan,baseline):{};
  writeFileSync(output,JSON.stringify({plan,context:{...context,monitorRun:record.context.runId,monitorStartedAt:record.context.startedAt,monitorCompletedAt:record.completedAt},scanner:record.scanner,sourceState,hashes:Object.fromEntries(Object.entries(changes).map(([p,text])=>[p,hash(text)]))},null,2)+'\n');
}
async function publish(directory){
  assert(process.env.MAINTENANCE_WRITES_ENABLED==='true','LIVE_WRITES_DISABLED');
  const id=Number(process.env.PLAN_ARTIFACT_ID),digest=process.env.PLAN_ARTIFACT_DIGEST,artifact=api(`actions/artifacts/${id}`);assert(Number.isSafeInteger(id)&&id>0&&artifact.name===`maintenance-plan-${process.env.GITHUB_RUN_ID}-${process.env.GITHUB_RUN_ATTEMPT}`&&artifact.workflow_run?.id===Number(process.env.GITHUB_RUN_ID)&&artifact.digest===digest&&!artifact.expired,'WRONG_PLAN_ARTIFACT');
  const bytes=download(id);assert(bytes.length<=1024*1024,'OVERSIZED_PLAN');await qualityZip(bytes,digest,directory,{files:['plan.json']});
  const packet=JSON.parse(readFileSync(join(directory,'plan.json'),'utf8'));if(packet.action==='ignore')return;
  validatePlanFreshness(packet);
  assert(!await monitoringTransition(publishedImage()),'PUBLISHED_TARGET_SYNCHRONIZATION_PENDING');
  assert(equal(currentMain(),{source:packet.context.source,tree:packet.context.tree})&&packet.sourceState===relevantSource(),'SOURCE_CHANGED');
  const baseline=files(),changes=packet.plan.action==='candidate'?candidateFiles(packet.plan,baseline):{};assert(equal(packet.hashes,Object.fromEntries(Object.entries(changes).map(([p,text])=>[p,hash(text)]))),'CANDIDATE_HASH_MISMATCH');
  const io={state:()=>decodeState(pages(`issues/${issue}/comments`)),pulls:()=>pages('pulls?state=open'),reserve:(id,body)=>api(id?`issues/comments/${id}`:`issues/${issue}/comments`,id?'PATCH':'POST',{body}).id,
    branch:()=>{const refs=api('git/matching-refs/heads/automation/runtime-security-maintenance');assert(refs.length<=1,'AMBIGUOUS_BRANCH');return refs[0]?.object.sha??null;},
    commit:(changes,ctx,old)=>{const tree=api('git/trees','POST',{base_tree:ctx.tree,tree:Object.entries(changes).map(([path,content])=>({path,mode:'100644',type:'blob',content}))});if(old&&api(`git/commits/${old}`).tree.sha===tree.sha)return null;return api('git/commits','POST',{message:'Fix supported runtime vulnerabilities\n\nMaintenance '+packet.plan.fingerprint,tree:tree.sha,parents:[ctx.source,...(old&&old!==ctx.source?[old]:[])]}).sha;},
    updateBranch:(head,old)=>old?api(`git/refs/heads/${branch}`,'PATCH',{sha:head,force:false}):api('git/refs','POST',{ref:'refs/heads/'+branch,sha:head}),
    pull:(number,data)=>api(number?`pulls/${number}`:'pulls',number?'PATCH':'POST',number?{title:data.title,body:data.body}:data).number};
  console.log(JSON.stringify(writeProposal(packet.plan,packet.context,baseline,io)));
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try{const [mode,path]=process.argv.slice(2);assert(process.argv.length===4&&['prepare','publish','probe'].includes(mode),'USAGE_INVALID');if(mode==='prepare')await prepare(path);else if(mode==='publish')await publish(path);else{const current=JSON.parse(readFileSync('scripts/dependency-metadata.json','utf8'));writeFileSync(path,JSON.stringify(resolveUpstream(current,command,true),null,2)+'\n');}}
  catch(error){const first=error.message?.split('\n')[0],code=/^[A-Z_]+$/.test(first)?first:'MAINTENANCE_INPUT_OR_TOOL_FAILURE';console.error(JSON.stringify({error:code,...(error.operation?{operation:error.operation}:{}),action:'Review the monitoring run and issue #37. No automatic retry, merge or publication.'}));process.exitCode=1;}
}
