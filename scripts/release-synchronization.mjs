// Post-publication metadata only. Trusted main code; external content is data.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import {isDeepStrictEqual as equal} from 'node:util';
import {createRequire} from 'node:module';
import {repository,repositoryId,qualityZip,compareStable,stableVersion,registryReader,registryIdentity,publishedSourceTag} from './release-integrity.mjs';
import {parsePublishedImage} from './ci-security.mjs';
export const syncFiles=['README.md','INSTALLATION.md','RELEASE-NOTES.md','docs/RELEASING.md','.github/published-image.json'];
const workflowPath='.github/workflows/release.yml',botEmail='41898282+github-actions[bot]@users.noreply.github.com';
const digest=/^sha256:[a-f0-9]{64}$/,sha=/^[a-f0-9]{40}$/;
function command(bin,args,options={}){const r=spawnSync(bin,args,{encoding:'utf8',timeout:120000,maxBuffer:16*1024*1024,...options});assert(r.status===0,'SYNCHRONIZATION_TOOL_FAILURE');return r.stdout;}
function api(path,method='GET',data,optional=false){const r=spawnSync('gh',['api',`repos/${repository}/${path}`,'--method',method,...(data===undefined?[]:['--input','-'])],{encoding:'utf8',input:data===undefined?undefined:JSON.stringify(data),timeout:120000,maxBuffer:16*1024*1024});if(r.status!==0){let value;try{value=JSON.parse(r.stdout);}catch{}if(optional&&value?.status==='404'||optional&&value?.status===404)return null;throw Error('SYNCHRONIZATION_API_FAILURE');}return r.stdout?JSON.parse(r.stdout):null;}
function pages(path,key){const result=JSON.parse(command('gh',['api',`repos/${repository}/${path}${path.includes('?')?'&':'?'}per_page=100`,'--paginate','--slurp']));assert(Array.isArray(result)&&result.length<=20,'INCOMPLETE_GITHUB_STATE');return result.flatMap(p=>{const rows=key?p[key]:p;assert(Array.isArray(rows),'INCOMPLETE_GITHUB_STATE');return rows;});}
function jobs(run){return pages(`actions/runs/${run.id}/attempts/${run.run_attempt}/jobs`,'jobs');}
function readFiles(){return Object.fromEntries(syncFiles.map(p=>[p,readFileSync(p,'utf8')]));}
function targetKeys(x){const {image,version,sourceCommit,indexDigest,platform,platformDigest,configDigest}=x;return parsePublishedImage(JSON.stringify({image,version,sourceCommit,indexDigest,platform,platformDigest,configDigest}));}
export function completedPublication(run,workflow,jobs,consumer=true){
  assert(run.repository?.id===repositoryId&&run.head_repository?.id===repositoryId&&run.workflow_id===workflow.id&&run.path===workflowPath&&workflow.path===workflowPath,'UNTRUSTED_RELEASE_RUN');
  assert(Number.isSafeInteger(run.id)&&run.id>0&&Number.isSafeInteger(run.run_attempt)&&run.run_attempt>0&&sha.test(run.head_sha),'INVALID_RELEASE_IDENTITY');
  assert(['push','workflow_dispatch'].includes(run.event)&&/^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(run.head_branch),'NOT_A_TAGGED_RELEASE');
  assert(['in_progress','completed'].includes(run.status),'INCOMPLETE_RELEASE');
  for(const name of ['resolve','qualify','publish',...(consumer?['consumer']:[])]){const selected=jobs.filter(j=>j.name===name);assert(selected.length===1&&selected[0].run_id===run.id&&selected[0].run_attempt===run.run_attempt&&selected[0].status==='completed'&&selected[0].conclusion==='success','RELEASE_OR_CONSUMER_NOT_SUCCESSFUL');}
  return run.head_branch.slice(1);
}
export function authenticatePublication({run,workflow,jobs,source,receipt,outcome,publishedDigest,consumer,target,requireConsumer=true}){
  const version=completedPublication(run,workflow,jobs,requireConsumer);targetKeys(target);
  const entry=receipt.entry;
  assert(receipt.files&&['runtime/archive.oci.tar','runtime/identity.json','runtime-scan.json','builder-scan.json','scanner-version.json'].every(p=>/^[a-f0-9]{64}$/.test(receipt.files[p])),'MISSING_QUALIFIED_EVIDENCE');
  assert(source.sha===run.head_sha&&sha.test(source.tree?.sha)&&entry?.sourceTree===source.tree.sha,'WRONG_SOURCE_TREE');
  assert(entry.repositoryId===repositoryId&&entry.workflow===workflowPath&&entry.workflowId===workflow.id&&entry.workflowRevision===run.head_sha&&entry.sourceCommit===run.head_sha&&entry.runId===run.id&&entry.runAttempt===run.run_attempt&&entry.ref===`refs/tags/v${version}`&&entry.publish===true&&entry.operation==='release'&&entry.event===run.event,'WRONG_RELEASE_RECEIPT');
  assert(receipt.schemaVersion===1&&receipt.version===version&&receipt.purpose==='release'&&receipt.promotionEligible===true&&receipt.indexDigest===target.indexDigest&&/^[a-f0-9]{64}$/.test(receipt.archiveSHA256),'NOT_PUBLISHED_RELEASE_EVIDENCE');
  assert(target.version===version&&target.sourceCommit===run.head_sha&&publishedDigest.trim()===target.indexDigest,'WRONG_PUBLISHED_IDENTITY');
  assert(outcome.result==='success'&&outcome.version===version&&outcome.indexDigest===target.indexDigest&&outcome.versionPublication==='verified'&&['verified','unchanged','skip-older'].includes(outcome.latestPublication),'PARTIAL_OR_FAILED_PUBLICATION');
  const latest=targetKeys(outcome.consumerLatest);assert(outcome.consumerLatest.authenticated===true,'UNAUTHENTICATED_LATEST');
  if(outcome.latestPublication==='skip-older')assert(compareStable(latest.version,version)>0,'INVALID_LATEST_ORDER');else assert(equal(latest,target),'LATEST_IDENTITY_MISMATCH');
  if(!requireConsumer)return {target,latest,sourceTree:source.tree.sha,runId:run.id,runAttempt:run.run_attempt};
  assert(consumer['exit-codes.json']?.tagExitCode===0&&consumer['exit-codes.json'].digestExitCode===0&&consumer['latest-exit-code.json']?.latestExitCode===0,'CONSUMER_PULL_FAILED');
  for(const [file,expected] of [['tag-image.json',target],['digest-image.json',target],['latest-image.json',latest]]){
    const images=consumer[file];assert(Array.isArray(images)&&images.length===1,'INVALID_CONSUMER_IMAGE');const i=images[0],labels=i.Config?.Labels;
    assert(i.Id===expected.configDigest&&i.Os==='linux'&&i.Architecture==='amd64'&&i.RepoDigests?.includes(expected.image+'@'+expected.indexDigest)&&labels?.['org.opencontainers.image.version']===expected.version&&labels['org.opencontainers.image.revision']===expected.sourceCommit&&labels['org.opencontainers.image.source']===`https://github.com/${repository}`,'CONSUMER_IDENTITY_MISMATCH');
  }
  return {target,latest,sourceTree:source.tree.sha,runId:run.id,runAttempt:run.run_attempt};
}
export function validatePublicationArtifact(a,run,prefix){
  assert(Number.isSafeInteger(a.id)&&a.id>0&&!a.expired&&a.name===`${prefix}-${run.id}-${run.run_attempt}`&&digest.test(a.digest)&&a.size_in_bytes>0&&a.size_in_bytes<3*1024*1024&&a.workflow_run?.id===run.id&&a.workflow_run.head_sha===run.head_sha&&a.workflow_run.repository_id===repositoryId&&a.workflow_run.head_repository_id===repositoryId,'INVALID_PUBLICATION_ARTIFACT');
}
async function packet(run,prefix,files){
  const all=pages(`actions/runs/${run.id}/artifacts`,'artifacts'),found=all.filter(a=>a.name===`${prefix}-${run.id}-${run.run_attempt}`);assert(found.length===1,'MISSING_OR_AMBIGUOUS_PUBLICATION_ARTIFACT');
  const a=api(`actions/artifacts/${found[0].id}`);assert(a.id===found[0].id,'INVALID_PUBLICATION_ARTIFACT');validatePublicationArtifact(a,run,prefix);
  const flags=command('gh',['api','--help']).includes('--allow-escape-sequences')?['--allow-escape-sequences']:[];
  const bytes=command('gh',['api',`repos/${repository}/actions/artifacts/${a.id}/zip`,...flags],{encoding:null});assert(bytes.length<3*1024*1024,'OVERSIZED_PUBLICATION_ARTIFACT');
  const dir=join(mkdtempSync(join(tmpdir(),'zevyrn-release-sync-')),'packet');await qualityZip(bytes,a.digest,dir,{files});
  return {artifact:{id:a.id,digest:a.digest},data:Object.fromEntries(files.filter(n=>n.endsWith('.json')).map(n=>[n,JSON.parse(readFileSync(join(dir,n),'utf8'))])),text:n=>readFileSync(join(dir,n),'utf8')};
}
export function validateSourceWorkflow(text){
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(text);
  assert(w.jobs?.publish?.environment==='zevyrn-ghcr-publication'&&equal(w.jobs.publish.needs,['resolve','qualify'])&&equal(w.jobs.consumer.needs,['qualify','publish']),'MISSING_PROTECTED_PUBLICATION');
}
async function authority(runId,requireConsumer=true){
  assert(Number.isSafeInteger(runId)&&runId>0,'INVALID_RELEASE_RUN_ID');
  const run=api(`actions/runs/${runId}`),workflow=api('actions/workflows/release.yml'),runJobs=jobs(run);completedPublication(run,workflow,runJobs,requireConsumer);
  command('git',['merge-base','--is-ancestor',run.head_sha,'HEAD']);
  validateSourceWorkflow(command('git',['show',run.head_sha+':'+workflowPath]));
  const pub=await packet(run,'release-publication',['release.json','published-digest.txt','publication.json']);
  const consumer=requireConsumer?await packet(run,'release-consumer',['digest-image.json','digest-pull.txt','docker-version.txt','commands.txt','exit-codes.json','latest-exit-code.json','latest-image.json','latest-pull.txt','tag-image.json','tag-pull.txt']):null;
  const read=await registryReader(),target=await registryIdentity(read,run.head_branch.slice(1));assert(target,'PUBLISHED_IMAGE_MISSING');
  publishedSourceTag(command('git',['ls-remote','--exit-code','origin',`refs/tags/v${target.version}`,`refs/tags/v${target.version}^{}`]),target);
  const verified=authenticatePublication({run,workflow,jobs:runJobs,source:api(`git/commits/${run.head_sha}`),receipt:pub.data['release.json'],outcome:pub.data['publication.json'],publishedDigest:pub.text('published-digest.txt'),consumer:consumer?.data,target,requireConsumer});
  return {...verified,artifacts:[pub.artifact,...(consumer?[consumer.artifact]:[])]};
}
// API-authenticated successful publication jobs, not a mutable registry alias,
// suppress obsolete maintenance proposals until the normal sync PR is merged.
export async function newestPublishedVersion(knownVersion){
  const workflow=api('actions/workflows/release.yml'),runs=pages('actions/workflows/release.yml/runs','workflow_runs');
  const found=[];for(const run of runs){if(!/^v\d+\.\d+\.\d+$/.test(run.head_branch)||!['push','workflow_dispatch'].includes(run.event))continue;
    const selected=jobs(run);if(!selected.some(j=>j.name==='publish'&&j.conclusion==='success'))continue;
    found.push({version:completedPublication(run,workflow,selected,false),id:run.id});
  }
  const newest=found.sort((a,b)=>compareStable(a.version,b.version)).at(-1);if(!newest)return null;if(knownVersion===undefined||compareStable(newest.version,knownVersion)>0)await authority(newest.id,false);return newest.version;
}
export function transitionPending(target,newest){return newest!==null&&compareStable(newest,target.version)>0;}
export async function monitoringTransition(target){return transitionPending(target,await newestPublishedVersion(target.version));}
function block(target,runId){return `<!-- zevyrn-publication:start -->\nCurrent published stable version: **${target.version}** (Linux/amd64).\nSource: \`${target.sourceCommit}\`.\nOCI index: \`${target.indexDigest}\`.\n[Publication and anonymous consumer verification](https://github.com/${repository}/actions/runs/${runId}).\nOriginal version-specific notes and historical records below retain their original wording; this summary records completed publication.\n[Installation and updates](INSTALLATION.md). Supported deployments: private/internal networks or localhost only.\n<!-- zevyrn-publication:end -->`;}
function managed(text,value){const start='<!-- zevyrn-publication:start -->',end='<!-- zevyrn-publication:end -->';assert(text.split(start).length===text.split(end).length&&text.split(start).length<=2,'AMBIGUOUS_PUBLICATION_SECTION');return text.includes(start)?text.replace(/<!-- zevyrn-publication:start -->[\s\S]*?<!-- zevyrn-publication:end -->/,value):value+'\n\n'+text;}
export function documentationChanges(files,record){
  const target=targetKeys(record.target),old=targetKeys(JSON.parse(files['.github/published-image.json']));assert(compareStable(target.version,old.version)>=0,'STALE_SYNCHRONIZATION');
  if(target.version===old.version)assert(equal(target,old),'CONFLICTING_MONITOR_IDENTITY');
  assert(syncFiles.every(p=>typeof files[p]==='string'),'MISSING_SYNCHRONIZATION_FILE');const result={};
  const readme=`Current published stable version: **${target.version}**, available as\n\`ghcr.io/thestateofwhere/zevyrn:latest\` or \`:${target.version}\` for **Linux/amd64**.`;
  const pattern=/Current published stable version: \*\*\d+\.\d+\.\d+\*\*, available as\r?\n`ghcr\.io\/thestateofwhere\/zevyrn:latest` or `:\d+\.\d+\.\d+` for \*\*Linux\/amd64\*\*\./g;
  assert([...files['README.md'].matchAll(pattern)].length===1,'README_PUBLICATION_ANCHOR_CHANGED');const shown=files['README.md'].match(/Current published stable version: \*\*([0-9.]+)\*\*/)[1];assert(compareStable(shown,target.version)<=0,'STALE_SYNCHRONIZATION');result['README.md']=shown===target.version?files['README.md']:files['README.md'].replace(pattern,readme);
  const installed=files['INSTALLATION.md'].match(/Current stable version: \*\*(\d+\.\d+\.\d+)\*\*/),source=files['INSTALLATION.md'].match(/Source commit: `([a-f0-9]{40})`/),index=files['INSTALLATION.md'].match(/Immutable OCI index: `(sha256:[a-f0-9]{64})`/);
  assert(installed&&source&&index&&compareStable(installed[1],target.version)<=0,'INSTALLATION_PUBLICATION_ANCHOR_CHANGED');
  result['INSTALLATION.md']=files['INSTALLATION.md'].replace(new RegExp('([v:])'+installed[1].replaceAll('.','\\.')+'(?![0-9.])','g'),(_,prefix)=>prefix+target.version).replaceAll('**'+installed[1]+'**','**'+target.version+'**').replaceAll(source[1],target.sourceCommit).replaceAll(index[1],target.indexDigest);
  const alreadyPublished=files['RELEASE-NOTES.md'].split('\n')[0].includes('Zevyrn '+target.version)&&files['RELEASE-NOTES.md'].split('\n')[0].trim().endsWith('published');
  const alreadyCurrent=old.version===target.version&&result['README.md']===files['README.md']&&result['INSTALLATION.md']===files['INSTALLATION.md']&&alreadyPublished&&files['docs/RELEASING.md'].includes(target.sourceCommit);
  if(alreadyCurrent)return {};
  result['RELEASE-NOTES.md']=managed(files['RELEASE-NOTES.md'],block(target,record.runId));
  result['docs/RELEASING.md']=managed(files['docs/RELEASING.md'],block(target,record.runId).replace('(INSTALLATION.md)','(../INSTALLATION.md)'));
  result['.github/published-image.json']=JSON.stringify(target,null,2)+'\n';
  for(const [path,text]of Object.entries(result))if(text===files[path])delete result[path];
  assert(Object.keys(result).every(p=>syncFiles.includes(p)),'UNEXPECTED_CHANGED_FILE');return result;
}
export function releaseNotes(record){const t=record.target;return `Zevyrn v${t.version}\n\nPublished image: \`${t.image}:${t.version}\` (Linux/amd64).\nOCI index: \`${t.indexDigest}\`.\nSource: \`${t.sourceCommit}\`.\n\n[Version-specific changes](https://github.com/${repository}/blob/v${t.version}/RELEASE-NOTES.md).\n[Successful publication and anonymous consumer verification](https://github.com/${repository}/actions/runs/${record.runId}).\n\n\`\`\`bash\ndocker pull ${t.image}:latest\ndocker compose pull\ndocker compose up -d\ndocker compose ps\n\`\`\`\nOptional immutable version pin: \`${t.image}:${t.version}\`; digest pin: \`${t.image}@${t.indexDigest}\`.\nPulling alone does not recreate running containers. See [installation guidance](https://github.com/${repository}/blob/main/INSTALLATION.md) for a compose.yaml and optional source builds.\nSupported deployments are private/internal networks or localhost only. Public image availability is not approval for direct internet exposure.\n`;}
export function releaseAction(existing,record){if(!existing)return 'create';const t=record.target;assert(existing.tag_name==='v'+t.version&&!existing.draft&&!existing.prerelease&&(existing.name==='Zevyrn v'+t.version||existing.name?.startsWith('Zevyrn v'+t.version+' — '))&&typeof existing.body==='string'&&existing.body.includes(t.indexDigest)&&existing.body.includes(t.sourceCommit),'CONFLICTING_GITHUB_RELEASE');return 'keep';}
export async function synchronize(plan,io){
  let current=await io.revalidate();assert(equal(current,plan),'SYNCHRONIZATION_PLAN_CHANGED');if(plan.action==='superseded')return {status:'superseded'};
  assert(Object.keys(plan.changes).every(p=>syncFiles.includes(p)),'UNEXPECTED_CHANGED_FILE');
  const existing=await io.release();if(releaseAction(existing,plan.record)==='create')await io.createRelease();
  const latest=await io.latestRelease();if(latest?.tag_name!=='v'+plan.record.target.version){if(latest){const v=latest.tag_name?.replace(/^v/,'');stableVersion(v);assert(compareStable(v,plan.record.target.version)<=0,'NEWER_GITHUB_RELEASE');}await io.markLatest();}
  current=await io.revalidate();assert(equal(current,plan),'SYNCHRONIZATION_PLAN_CHANGED');
  if(!Object.keys(plan.changes).length)return {status:'no-op'};
  const pulls=await io.pulls();assert(pulls.length<=1,'DUPLICATE_SYNCHRONIZATION_PR');if(pulls.length){assert(pulls[0].user?.login==='github-actions[bot]','UNOWNED_SYNCHRONIZATION_PR');assert(pulls[0].state==='open','CLOSED_SYNCHRONIZATION_PR_REQUIRES_OWNER_REVIEW');}
  const head=await io.commit();await io.updateBranch(head);const pr=await io.pull(pulls[0]?.number);return {status:'proposed',pr};
}
function currentMain(){const source=command('git',['rev-parse','HEAD']).trim();assert(api('branches/main').commit.sha===source,'MAIN_MOVED_RETRY_SYNCHRONIZATION');const runs=pages(`actions/workflows/quality-security.yml/runs?head_sha=${source}&event=push&status=success`,'workflow_runs');assert(runs.some(r=>r.head_sha===source&&r.path==='.github/workflows/quality-security.yml'&&r.head_branch==='main'&&r.repository?.id===repositoryId&&r.head_repository?.id===repositoryId),'SUCCESSFUL_MAIN_CI_REQUIRED');return {source,tree:command('git',['rev-parse','HEAD^{tree}']).trim()};}
async function prepare(runId){const context=currentMain(),record=await authority(runId),newest=await newestPublishedVersion(record.target.version);assert(newest!==null,'NO_SUCCESSFUL_PUBLICATION');const old=JSON.parse(readFileSync('.github/published-image.json','utf8'));const superseded=compareStable(newest,record.target.version)>0||compareStable(old.version,record.target.version)>0||compareStable(record.latest.version,record.target.version)>0;
  const read=await registryReader(),observed=await registryIdentity(read,'latest');assert(observed,'MISSING_LATEST');if(!superseded)assert(equal(observed,record.latest),'LATEST_CHANGED_RETRY_SYNCHRONIZATION');
  return {schemaVersion:1,action:superseded?'superseded':'synchronize',context,record,changes:superseded?{}:documentationChanges(readFiles(),record)};
}
async function write(planFile){
  assert(process.env.SYNCHRONIZATION_WRITES_ENABLED==='true','SYNCHRONIZATION_WRITER_DISABLED');
  const id=Number(process.env.SYNC_ARTIFACT_ID),a=api(`actions/artifacts/${id}`),run=Number(process.env.GITHUB_RUN_ID),attempt=Number(process.env.GITHUB_RUN_ATTEMPT);
  assert(Number.isSafeInteger(id)&&id>0&&!a.expired&&a.name===`release-synchronization-${run}-${attempt}`&&a.digest===process.env.SYNC_ARTIFACT_DIGEST&&a.workflow_run?.id===run&&a.workflow_run.head_repository_id===repositoryId&&a.workflow_run.repository_id===repositoryId&&a.workflow_run.head_sha===process.env.GITHUB_SHA&&a.size_in_bytes<1024*1024,'INVALID_SYNCHRONIZATION_PLAN_ARTIFACT');
  const bytes=command('gh',['api',`repos/${repository}/actions/artifacts/${id}/zip`,...(command('gh',['api','--help']).includes('--allow-escape-sequences')?['--allow-escape-sequences']:[])],{encoding:null}),dir=join(mkdtempSync(join(tmpdir(),'zevyrn-sync-plan-')),'packet');assert(bytes.length<1024*1024,'OVERSIZED_SYNCHRONIZATION_PLAN');await qualityZip(bytes,a.digest,dir,{files:['plan.json']});
  const plan=JSON.parse(readFileSync(join(dir,'plan.json'),'utf8')),t=plan.record.target,branch='automation/release-synchronization-v'+stableVersion(t.version),marker='Synchronize published v'+t.version+'\n\nOCI '+t.indexDigest;
  let old,release;
  const io={revalidate:()=>prepare(plan.record.runId),release:async()=>release=api('releases/tags/v'+t.version,'GET',undefined,true),
    createRelease:async()=>{const dir=mkdtempSync(join(tmpdir(),'zevyrn-release-notes-')),path=join(dir,'notes.md');writeFileSync(path,releaseNotes(plan.record));command('gh',['release','create','v'+t.version,'--repo',repository,'--verify-tag','--latest=false','--title','Zevyrn v'+t.version,'--notes-file',path]);release=api('releases/tags/v'+t.version);releaseAction(release,plan.record);},
    latestRelease:async()=>api('releases/latest','GET',undefined,true),markLatest:async()=>{assert(release,'MISSING_GITHUB_RELEASE');api(`releases/${release.id}`,'PATCH',{make_latest:'true'});},
    pulls:async()=>pages(`pulls?state=all&head=TheStateOfWhere:${branch}`),
    commit:async()=>{
      const refs=api('git/matching-refs/heads/'+branch);assert(refs.length<=1,'AMBIGUOUS_SYNCHRONIZATION_BRANCH');old=refs[0]?.object.sha;
      if(old){const c=api('git/commits/'+old);assert(c.message===marker&&c.author?.email===botEmail&&c.parents.length>=1,'HUMAN_SYNCHRONIZATION_BRANCH_CHANGED');command('git',['merge-base','--is-ancestor',c.parents[0].sha,'HEAD']);const diff=api(`compare/${c.parents[0].sha}...${old}`);assert(diff.files?.length>0&&diff.files.length<=syncFiles.length&&diff.files.every(f=>syncFiles.includes(f.filename)&&f.status==='modified'),'UNEXPECTED_SYNCHRONIZATION_BRANCH_FILES');}
      const tree=api('git/trees','POST',{base_tree:plan.context.tree,tree:Object.entries(plan.changes).map(([path,content])=>({path,mode:'100644',type:'blob',content}))});
      if(old&&api('git/commits/'+old).tree.sha===tree.sha)return old;
      return api('git/commits','POST',{message:marker,author:{name:'github-actions[bot]',email:botEmail},tree:tree.sha,parents:[plan.context.source,...(old&&old!==plan.context.source?[old]:[])]}).sha;
    },updateBranch:async head=>{assert(equal(currentMain(),plan.context),'MAIN_MOVED_RETRY_SYNCHRONIZATION');if(head===old)return;api(old?'git/refs/heads/'+branch:'git/refs',old?'PATCH':'POST',old?{sha:head,force:false}:{ref:'refs/heads/'+branch,sha:head});},
    pull:async number=>{const body='Post-publication synchronization only. No image rebuild, publication, application change or automatic merge.\n\n'+releaseNotes(plan.record)+'\nApprove generated PR workflows when GitHub requests it; both required checks must pass before normal protected merge.\n';return api(number?'pulls/'+number:'pulls',number?'PATCH':'POST',{title:'Synchronize published Zevyrn v'+t.version,body,...(!number?{head:branch,base:'main'}:{})}).number;}};
  console.log(JSON.stringify(await synchronize(plan,io)));
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){try{const [mode,arg]=process.argv.slice(2);assert(process.env.GITHUB_REPOSITORY===repository&&process.argv.length===4,'INVALID_SYNCHRONIZATION_CONTEXT');if(mode==='prepare'){const plan=await prepare(Number(arg));writeFileSync('plan.json',JSON.stringify(plan,null,2)+'\n');}else if(mode==='write')await write(arg);else throw Error('INVALID_SYNCHRONIZATION_MODE');}catch(e){const code=/^[A-Z_]+$/.test(e.message)?e.message:'SYNCHRONIZATION_VALIDATION_FAILURE';console.error(JSON.stringify({error:code,action:'Review publication and consumer evidence; retry synchronization only. Never rebuild or republish to repair metadata.'}));process.exitCode=1;}}
