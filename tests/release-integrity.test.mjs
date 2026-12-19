import {stableVersion,coordinatedVersion,versionMetadataFiles,reviewedVersion,validateSourceTag,version} from '../scripts/release-integrity.mjs';
import {bootstrapTarget,bootstrapEntry,compareStable,latestDecision,publishStable,validateBootstrapReceipt,stableRegistryState,imageDiagnostic} from '../scripts/release-integrity.mjs';
import {test} from 'node:test';
import {resolveQualitySelection} from '../scripts/release-integrity.mjs';
import {qualityRoute,monitoringSchedule,monitoringContext,publishedMetadata,publishedSourceTag,retrievePublishedMetadata,validateMonitoringEvidence} from '../scripts/release-integrity.mjs';
import {approvedTrivy} from '../scripts/ci-security.mjs';
import {gzipSync} from 'node:zlib';
import {Readable} from 'node:stream';
import {rm} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,readFileSync,existsSync,mkdirSync,renameSync,symlinkSync,cpSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import {qualityIdentity,validateQualityArtifact,validateQualityRecord,validateQualitySecurity,validateQualityBrowser,inspectArchive,qualityZip,releaseFreshness,combinedEntry,selectQualityRun,authenticateMainQuality,inspectBuilderGraph,inspectBuilderArchive,verifyBuilderLoaded,builderDiagnostic,validateBuilderBinding,validateCombinedPhase,validateReleaseReceipt,validateVersionCollision,authenticatePackets,combinedSecurity,snapshot} from '../scripts/release-integrity.mjs';
import {hash,inspectDockerGraph,inspectDockerArchive,validateScanIdentity,validateRuntimeReportIdentity,validateSBOMIdentity,validateCompleteScanEvidence,runtimeScanArgs,sanitizedFailureStages,sanitizedScannerMetadata,sanitizedScanSummary,assetSnapshot,validateRuntimeAssets,verifyRetainedAssets,nginxAssetSHA256,inspectGraph,diagnosticCode,inspectionDiagnostic,sanitizedToolIdentity,qualificationIdentity,validatePacketPurpose,validateConfig,validateRun,validateEvidence,validateTags,validateReleaseRef,validateQuality,verifyLoaded,verifyContainer,repository,repositoryId,suites} from '../scripts/release-integrity.mjs';
const source='a'.repeat(40),tree='b'.repeat(40),now=Date.UTC(2026,10,16,5),sha='sha256:'+'c'.repeat(64);
const clone=structuredClone;
test('latest deployment channel never supplies or changes canonical source-version authority',()=>{
  for(const expected of [version,'1.2.5','2.0.0']){const f=versionFixture(expected);f['compose.ghcr.yaml']=f['compose.ghcr.yaml'].replace('zevyrn:'+expected,'zevyrn:latest');assert.equal(coordinatedVersion(path=>f[path]),expected);
    for(const alias of ['development','1.2.99','latest@sha256:'+ 'a'.repeat(64)]){const bad={...f,'compose.ghcr.yaml':f['compose.ghcr.yaml'].replace('zevyrn:latest','zevyrn:'+alias)};assert.throws(()=>coordinatedVersion(path=>bad[path]));}
    const bad={...f,Dockerfile:f.Dockerfile.replace(expected,'9.9.9')};assert.throws(()=>coordinatedVersion(path=>bad[path]));
  }
});
function aliasTransport(target,initial,options={}){
  const state=clone(initial),writes=[],records=[],checks=[];let reads=0;
  const io={authorize:async()=>{checks.push('authorization');assert(options.approved!==false,'Owner/source authorization rejected');if(options.expireAt===checks.length)throw Error('Expired post-approval evidence');},
    state:async()=>{reads++;if(options.onRead)options.onRead(state,reads);return clone(state);},
    copy:async tag=>{if(options.failCopy===tag)throw Error('Simulated copy failure');writes.push({tag,indexDigest:target.indexDigest});if(!state.tags.includes(tag))state.tags.push(tag);if(tag==='latest')state.latest={...target,authenticated:true};},
    verify:async tag=>{if(options.failVerify===tag)throw Error('Simulated readback mismatch');assert(state.tags.includes(tag));},record:async record=>records.push(clone(record))};
  return {io,state,writes,records,checks};
}
const oldStable=()=>({...bootstrapTarget(),authenticated:true});
const nextStable=()=>({version:'1.2.5',sourceCommit:source,indexDigest:sha,configDigest:sha});
test('latest write coordinator establishes only exact initial approved published alias, without version publication',async()=>{
  const target=bootstrapTarget(),t=aliasTransport(target,{tags:['1.2.1','1.2.2','1.2.3','1.2.4'],latest:null});
  const result=await publishStable(target,true,t.io);assert.deepEqual(t.writes,[{tag:'latest',indexDigest:target.indexDigest}]);assert.equal(result.versionPublication,'not-requested');assert.equal(result.latestPublication,'verified');
  const same=aliasTransport(target,{tags:['1.2.4','latest'],latest:oldStable()});assert.equal((await publishStable(target,true,same.io)).latestPublication,'unchanged');assert.equal(same.writes.length,0);
  for(const field of ['version','sourceCommit','indexDigest']){const bad={...target,[field]:field==='version'?'1.2.5':field==='sourceCommit'?source:sha};const t=aliasTransport(bad,{tags:['1.2.4'],latest:null});await assert.rejects(publishStable(bad,true,t.io));assert.equal(t.writes.length,0);}
});
test('latest stable advancement preserves qualified digest, while immutable destination collisions still reject',async()=>{
  const target=nextStable(),t=aliasTransport(target,{tags:['1.2.4','latest'],latest:oldStable()});const result=await publishStable(target,false,t.io);
  assert.deepEqual(t.writes.map(x=>x.tag),['1.2.5','latest']);assert(t.writes.every(x=>x.indexDigest===target.indexDigest));assert.equal(result.result,'success');assert(t.checks.length>=4);
  const collision=aliasTransport(target,{tags:['1.2.4','1.2.5','latest'],latest:oldStable()});await assert.rejects(publishStable(target,false,collision.io),/already exists/);assert.equal(collision.writes.length,0);
});
test('latest ordering is numeric and prevents downgrade for older recovery and out-of-order publications',async()=>{
  assert.equal(compareStable('1.2.9','1.2.10'),-1);assert.equal(compareStable('1.9.0','1.10.0'),-1);assert.equal(compareStable('2.0.0','1.99.99'),1);
  const newer={version:'1.2.6',sourceCommit:tree,indexDigest:'sha256:'+'f'.repeat(64),authenticated:true};
  const t=aliasTransport(nextStable(),{tags:['1.2.4','1.2.6','latest'],latest:newer});assert.equal((await publishStable(nextStable(),false,t.io)).latestPublication,'skip-older');assert.deepEqual(t.writes.map(x=>x.tag),['1.2.5']);assert.deepEqual(t.state.latest,newer);
  const boot=aliasTransport(bootstrapTarget(),{tags:['1.2.4','1.2.6','latest'],latest:newer});await assert.rejects(publishStable(bootstrapTarget(),true,boot.io));assert.equal(boot.writes.length,0);
  const concurrent=aliasTransport(nextStable(),{tags:['1.2.4','latest'],latest:oldStable()},{onRead:(s,n)=>{if(n===3){s.tags.push('1.2.6');s.latest=newer;}}});
  await assert.rejects(publishStable(nextStable(),false,concurrent.io));assert.deepEqual(concurrent.writes.map(x=>x.tag),['1.2.5']);assert.equal(concurrent.records[0].result,'failure');
});
test('latest rejects unapproved, expired, invalid or conflicting state before alias mutation',async()=>{
  const states=[{tags:['latest'],latest:null},{tags:['1.2.4','latest'],latest:{...oldStable(),authenticated:false}},{tags:['1.2.4','latest'],latest:{...oldStable(),version:'1.2.4-rc1'}},{tags:['1.2.4','latest'],latest:{...oldStable(),indexDigest:sha}},{tags:['1.2.4','1.2.4'],latest:null},{tags:['1.2.4'],latest:oldStable()}];
  for(const state of states){const t=aliasTransport(bootstrapTarget(),state);await assert.rejects(publishStable(bootstrapTarget(),true,t.io));assert.equal(t.writes.length,0);}
  for(const options of [{approved:false},{expireAt:1},{expireAt:3},{failVerify:'1.2.4'}]){const t=aliasTransport(bootstrapTarget(),{tags:['1.2.4'],latest:null},options);await assert.rejects(publishStable(bootstrapTarget(),true,t.io));assert.equal(t.writes.length,0);}
});
test('latest accurately records version failure, alias partial failure and readback uncertainty, without retries',async()=>{
  for(const options of [{failCopy:'1.2.5'},{failCopy:'latest'},{failVerify:'latest'}]){const t=aliasTransport(nextStable(),{tags:['1.2.4','latest'],latest:oldStable()},options);await assert.rejects(publishStable(nextStable(),false,t.io));const result=t.records.at(-1);assert.equal(t.records.length,1);assert.equal(result.result,'failure');
    if(options.failCopy==='1.2.5'){assert.equal(result.versionPublication,'write-attempted');assert.equal(t.writes.length,0);assert.equal(result.latestPublication,'not-started');}
    else{assert.equal(result.versionPublication,'verified');assert.equal(result.classification,'ALIAS_OR_CONSUMER_PARTIAL_FAILURE');assert.equal(t.writes.filter(x=>x.tag==='1.2.5').length,1);}
  }
});
function bootstrapReceiptFixture(){
  const target=bootstrapTarget(),start=new Date(now-600000).toISOString(),entry={operation:'bootstrap-latest',publish:false,startedAt:start};
  const context={entry,selection:{createdAt:start,startedAt:start},target,historicalPromotionRenewed:false};
  const identity={...target,sourceTree:'27d9df1e244f5f25ac37ea25d0602af97f65c4c3',archiveSHA256:'a'.repeat(64),diffIDs:[sha]};
  const files=Object.fromEntries(['selection.json','runtime/archive.oci.tar','runtime/identity.json','runtime-scan.json','release-scan-identity.json','scanner-version.json'].map(n=>[n,'b'.repeat(64)]));
  const receipt={purpose:'published-alias',promotionEligible:false,aliasEligible:true,historicalPromotionRenewed:false,context,files,indexDigest:identity.indexDigest,archiveSHA256:identity.archiveSHA256};
  const runtime={imageID:identity.configDigest,blocked:false,blockingVulnerabilities:0,secrets:0,results:[{type:'alpine',secrets:[],vulnerabilities:[]}]};
  const scan={...identity,scanArchiveSHA256:'c'.repeat(64),runtimeImageID:identity.configDigest,scanners:['vuln','secret'],imageConfigScanners:['secret']};
  return {receipt,context,identity,files,runtime,scan,scanner:evidenceFixture().evidence.scanner};
}
const checkBootstrap=(f,promotion=true)=>validateBootstrapReceipt(f.receipt,f.context,f.identity,f.files,f.runtime,f.scan,f.scanner,now,promotion);

// Exercise the complete production seal/revalidation bodies, including the real
// archive inspector and source/qualification validators. Only external Git/GH
// reads and the fixed image pins use offline, synthetic fixture authorities.
// No live credentials, network, compiler-policy override or registry writes.
async function bootstrapSealFixture({original=false,change=()=>{}}={}){
  const root=mkdtempSync(join(tmpdir(),'zevyrn-bootstrap-seal-')),scripts=join(root,'scripts'),packet=join(root,'qualified'),archiveRoot=join(root,'oci');
  mkdirSync(scripts);mkdirSync(join(packet,'runtime'),{recursive:true});mkdirSync(join(archiveRoot,'blobs/sha256'),{recursive:true});
  const target={...bootstrapTarget()},members=new Map(),store=(bytes,mediaType)=>{
    bytes=Buffer.isBuffer(bytes)?bytes:Buffer.from(JSON.stringify(bytes));const digest='sha256:'+hash(bytes);
    members.set('blobs/sha256/'+digest.slice(7),bytes);return {mediaType,digest,size:bytes.length};
  };
  const layers=[Buffer.alloc(1024),Buffer.alloc(2048)],c=config(target.version);c.config.Labels['org.opencontainers.image.revision']=target.sourceCommit;c.rootfs.diff_ids=layers.map(b=>'sha256:'+hash(b));
  const descriptor={...store({schemaVersion:2,mediaType:mt,config:store(c,ct),layers:layers.map(b=>store(gzipSync(b),'application/vnd.oci.image.layer.v1.tar+gzip'))},mt),platform:{os:'linux',architecture:'amd64'}};
  const index={schemaVersion:2,mediaType:it,manifests:[descriptor]};members.set('index.json',Buffer.from(JSON.stringify(index)));members.set('oci-layout',Buffer.from('{"imageLayoutVersion":"1.0.0"}'));
  Object.assign(target,{indexDigest:'sha256:'+hash(members.get('index.json')),platformDigest:descriptor.digest,configDigest:JSON.parse(members.get('blobs/sha256/'+descriptor.digest.slice(7))).config.digest});
  for(const [name,bytes]of members)writeFileSync(join(archiveRoot,name),bytes);
  const archive=join(packet,'runtime/archive.oci.tar'),tar=spawnSync('tar',['-cf',archive,'-C',archiveRoot,...members.keys()],{encoding:'utf8'});assert.equal(tar.status,0,tar.stderr);
  const identity={...await inspectArchive(archive,target.sourceCommit,target.version),sourceTree:'27d9df1e244f5f25ac37ea25d0602af97f65c4c3'};
  const main=mainReleaseFixture(),selection={...main.check(),sourceCIRun:42,sourceCIAttempt:2},env={...releaseEntryFixture(),RELEASE_OPERATION:'bootstrap-latest',LIVE_PUBLICATION_ENABLED:'true',QUALITY_RUN_ID:'42'};
  const bootstrapRun={id:90,run_attempt:1,workflow_id:72,path:'.github/workflows/release.yml',head_sha:source,head_branch:'main',event:'workflow_dispatch',repository:{id:repositoryId},head_repository:{id:repositoryId},status:'in_progress',conclusion:null,run_started_at:new Date(now-300000).toISOString()};
  // Construct historical context with the explicit fixed version. The copied
  // production module below still executes its unchanged v1.2.4 bootstrap guard.
  const entry={...combinedEntry({...env,RELEASE_OPERATION:'verify'},source,tree,true,target.version),operation:'bootstrap-latest',workflowId:72,startedAt:bootstrapRun.run_started_at},context={entry,selection,target,historicalPromotionRenewed:false};
  const api={
    'branches/main':{commit:{sha:source}},'actions/workflows/release.yml':{id:72,path:'.github/workflows/release.yml',state:'active'},
    'actions/workflows/quality-security.yml':main.workflow,[`git/commits/${source}`]:main.sourceInfo,
    [`actions/workflows/quality-security.yml/runs?branch=main&head_sha=${source}&per_page=100&page=1`]:{total_count:1,workflow_runs:[main.run]},
    'actions/runs/42':main.run,'actions/runs/42/attempts/2/jobs?per_page=100':main.jobs,'actions/runs/42/artifacts?per_page=100':main.artifacts,
    'actions/runs/90':bootstrapRun,'actions/runs/90/attempts/1/jobs?per_page=100':{total_count:2,jobs:['resolve','qualify'].map(name=>({name,run_id:90,run_attempt:1,status:'completed',conclusion:'success'}))},
    'actions/runs/45944211344':{id:45944211344,repository:{id:repositoryId},head_repository:{id:repositoryId},head_sha:target.sourceCommit,head_branch:'v1.2.4',run_attempt:1,path:'.github/workflows/release.yml',conclusion:'success'},
    'actions/runs/45944211344/attempts/1/jobs?per_page=100':{total_count:4,jobs:['resolve','qualify','publish','consumer'].map(name=>({name,run_id:45944211344,run_attempt:1,status:'completed',conclusion:'success'}))}
  };
  const runtime={imageID:identity.configDigest,blocked:false,blockingVulnerabilities:0,secrets:0,results:[{type:'alpine',secrets:[],vulnerabilities:[]}]};
  const scan={...identity,scanArchiveSHA256:'c'.repeat(64),runtimeImageID:identity.configDigest,scanners:['vuln','secret'],imageConfigScanners:['secret']},scanner=evidenceFixture().evidence.scanner;
  const sourceFiles={...versionFixture(target.version),'scripts/ci-builder-exceptions.json':readFileSync(new URL('../scripts/ci-builder-exceptions.json',import.meta.url),'utf8')};
  const state={root,packet,identity,context,api,env,runtime,scan,scanner,sourceFiles};change(state);
  for(const [name,value]of Object.entries({'runtime/identity.json':identity,'selection.json':context,'runtime-scan.json':runtime,'release-scan-identity.json':scan,'scanner-version.json':scanner}))writeFileSync(join(packet,name),JSON.stringify(value));
  if(state.missingFile)renameSync(join(packet,state.missingFile),join(root,'missing-evidence.json'));
  if(state.corruptArchive)writeFileSync(archive,'invalid OCI archive');
  let module=readFileSync(new URL('../scripts/release-integrity.mjs',import.meta.url),'utf8');
  if(original)module=module.replace("filter(([k])=>k!=='sourceTree')","filter(([k])=>!['sourceCommit','sourceTree'].includes(k))");
  // Preserve the actual function bodies. Synthetic content-addressed OCI pins
  // replace only the immutable fixture target, never its source/version scope.
  module=module.replace(/const bootstrapImage=Object\.freeze\(\{[^\n]+\}\);/,'const bootstrapImage=Object.freeze('+JSON.stringify(target)+');');
  assert(module.includes('const bootstrapImage=Object.freeze('+JSON.stringify(target)+');'));
  writeFileSync(join(scripts,'release-integrity.mjs'),module+'\nexport {bootstrapSeal};\n');
  writeFileSync(join(root,'package.json'),sourceFiles['package.json']);
  writeFileSync(join(scripts,'ci-builder-exceptions.json'),sourceFiles['scripts/ci-builder-exceptions.json']);
  writeFileSync(join(scripts,'ci-security.mjs'),`export * from ${JSON.stringify(new URL('../scripts/ci-security.mjs',import.meta.url).href)};\nexport function publishedImage(){return ${JSON.stringify(target)};}\n`);
  const runner=`import cp from 'node:child_process';import {syncBuiltinESMExports} from 'node:module';import {readFileSync,writeFileSync} from 'node:fs';import assert from 'node:assert/strict';
const state=JSON.parse(readFileSync(process.argv[1])),real=cp.spawnSync,tooling=${JSON.stringify(source)},target=${JSON.stringify(target)},calls=[];Date.now=()=>${now};Object.assign(process.env,state.env);delete process.env.GH_TOKEN;delete process.env.GITHUB_TOKEN;globalThis.fetch=()=>{throw Error('Unexpected network access');};
cp.spawnSync=(program,args,options)=>{calls.push({program,args});let output;if(program==='gh'){assert.equal(args[0],'api');assert.equal(args.length,2);const path=args[1].replace(${JSON.stringify('repos/'+repository+'/')},'');assert(Object.hasOwn(state.api,path),'Unexpected fixture API '+path);output=JSON.stringify(state.api[path]);}
else if(program==='git'){if(args[0]==='-C')args=args.slice(2);if(args.join(' ')==='rev-parse HEAD')output=tooling;else if(args.join(' ')==='rev-parse HEAD^{tree}')output=${JSON.stringify(tree)};else if(args[0]==='merge-base'){assert.deepEqual(args,['merge-base','--is-ancestor',tooling,'origin/main']);output='';}else if(args[0]==='show'){const [revision,...name]=args[1].split(':');assert([tooling,target.sourceCommit].includes(revision));assert(Object.hasOwn(state.sourceFiles,name.join(':')));output=state.sourceFiles[name.join(':')];}else{assert.deepEqual(args,['ls-remote','--exit-code','origin','refs/tags/v1.2.4','refs/tags/v1.2.4^{}']);output=target.sourceCommit+'\\trefs/tags/v1.2.4\\n';}}
else{assert.equal(program,'tar');assert(['-tf','-xOf'].includes(args[0]));return real(program,args,options);}return {status:0,stdout:Buffer.from(output),stderr:Buffer.alloc(0)};};syncBuiltinESMExports();
try{const m=await import(${JSON.stringify(pathToFileURL(join(scripts,'release-integrity.mjs')).href)});
// Retain positive and context-negative coverage under actual fixed historical
// metadata, even when the parent test module uses newer candidate tooling.
const guardEnv=${JSON.stringify({...releaseEntryFixture(),RELEASE_OPERATION:'bootstrap-latest',LIVE_PUBLICATION_ENABLED:'true'})};
assert.equal(m.bootstrapEntry(guardEnv,tooling,${JSON.stringify(tree)},true).operation,'bootstrap-latest');
for(const changes of [{GITHUB_EVENT_NAME:'pull_request'},{GITHUB_EVENT_NAME:'push'},{RELEASE_OPERATION:'verify'},{RELEASE_OPERATION:'release'},{GITHUB_REF:'refs/tags/v1.2.4'},{GITHUB_WORKFLOW_SHA:${JSON.stringify(tree)}},{GITHUB_SHA:${JSON.stringify(tree)}},{LIVE_PUBLICATION_ENABLED:'false'}])assert.throws(()=>m.bootstrapEntry({...guardEnv,...changes},tooling,${JSON.stringify(tree)},true));
assert.throws(()=>m.bootstrapEntry(guardEnv,tooling,${JSON.stringify(tree)},false));
await m.bootstrapSeal(state.packet,process.argv[2]==='revalidate');writeFileSync(state.root+'/result.json',JSON.stringify({ok:true,calls}));}catch(e){writeFileSync(state.root+'/result.json',JSON.stringify({ok:false,code:e.code,diagnostic:(await import(${JSON.stringify(pathToFileURL(join(scripts,'release-integrity.mjs')).href)})).diagnosticCode(e),message:e.message,stack:e.stack,calls}));process.exitCode=1;}`;
  const stateFile=join(root,'fixture.json');writeFileSync(stateFile,JSON.stringify(state));
  const run=(revalidate=false)=>{const child=spawnSync(process.execPath,['--input-type=module','-e',runner,stateFile,revalidate?'revalidate':'seal'],{encoding:'utf8',env:{...process.env,GH_TOKEN:'',GITHUB_TOKEN:''}});assert(existsSync(join(root,'result.json')),child.stderr);return {...JSON.parse(readFileSync(join(root,'result.json'))),status:child.status};};
  return {root,packet,identity,context,target,run,read:name=>JSON.parse(readFileSync(join(packet,name))),write:(name,value)=>writeFileSync(join(packet,name),JSON.stringify(value))};
}

test('bootstrap sealing reproduces the original sourceCommit mismatch in the actual seal path',async()=>{
  const f=await bootstrapSealFixture({original:true});try{const result=f.run();assert.equal(result.status,1);assert.equal(result.code,'ERR_ASSERTION');assert.match(result.message,/sourceCommit/);assert.match(result.stack,/bootstrapSeal/);assert(!existsSync(join(f.packet,'release.json')));}finally{await rm(f.root,{recursive:true,force:true});}
});

test('bootstrap sealing accepts authenticated archive source and supports downstream revalidation and transport',async()=>{
  const f=await bootstrapSealFixture();try{
    const result=f.run();assert.equal(result.status,0,result.message+'\n'+result.stack);const receipt=f.read('release.json');
    assert.equal(receipt.purpose,'published-alias');assert.equal(receipt.promotionEligible,false);assert.equal(receipt.aliasEligible,true);assert.equal(receipt.historicalPromotionRenewed,false);assert.equal(receipt.context.historicalPromotionRenewed,false);assert.equal(receipt.context.target.sourceCommit,f.identity.sourceCommit);
    assert.equal(f.run(true).status,0);assert.throws(()=>validatePacketPurpose(receipt,{purpose:'release',pullRequest:null}));
    const files=await snapshot(f.packet),zip=await artifactZip(Object.keys(files).map(name=>({name,data:readFileSync(join(f.packet,name))})),undefined,false,{},false);
    await qualityZip(zip,'sha256:'+hash(zip),undefined,{manifest:'transport.json'});
    for(const [field,value]of [['promotionEligible',true],['purpose','release'],['historicalPromotionRenewed',true]]){f.write('release.json',{...receipt,[field]:value});const bad=f.run(true);assert.equal(bad.status,1,field);assert.match(bad.stack,/validateBootstrapReceipt/);}f.write('release.json',receipt);
  }finally{await rm(f.root,{recursive:true,force:true});}
});

test('bootstrap sealing rejects exact identity, archive, authorization and freshness violations',async t=>{
  const cases=[
    ['changed sourceCommit',f=>f.identity.sourceCommit=source,/sourceCommit/],
    ['missing sourceCommit',f=>delete f.identity.sourceCommit,/sourceCommit/],
    ['changed sourceTree',f=>f.identity.sourceTree=tree,/sourceTree/],
    ['missing sourceTree',f=>delete f.identity.sourceTree,/sourceTree/],
    ['changed OCI index',f=>f.identity.indexDigest=sha,/indexDigest/],
    ['changed platform manifest',f=>f.identity.platformDigest=sha,/platformDigest/],
    ['changed configuration',f=>f.identity.configDigest=sha,/configDigest/],
    ['reordered layer identities',f=>f.identity.diffIDs.reverse(),/diffIDs/],
    ['changed archive checksum',f=>f.identity.archiveSHA256='f'.repeat(64),/archiveSHA256/],
    ['invalid OCI archive',f=>f.corruptArchive=true,/OCI_ARCHIVE_READ_INVALID/],
    ['missing qualification evidence',f=>f.missingFile='scanner-version.json',/ENOENT/],
    ['expired upstream source CI',f=>f.api['actions/runs/42'].created_at=new Date(now-86400001).toISOString(),/expired/],
    ['expired security database',f=>f.scanner.VulnerabilityDB.NextUpdate=new Date(now-1).toISOString(),/stale or invalid/],
    ['unauthorized bootstrap entry',f=>f.env.RELEASE_OPERATION='verify',/bootstrapEntry/],
    ['different current main',f=>f.api['branches/main'].commit.sha=tree,/current main/],
    ['blocking runtime evidence',f=>f.runtime.blocked=true,/runtime\.blocked/]
  ];
  for(const [name,change,reason]of cases)await t.test(name,async()=>{const f=await bootstrapSealFixture({change});try{const result=f.run();assert.equal(result.status,1);assert.match(result.message+'\n'+result.stack+'\n'+result.diagnostic,reason);assert(!existsSync(join(f.packet,'release.json')));}finally{await rm(f.root,{recursive:true,force:true});}});
});
test('bootstrap freshness is new runtime/current tooling evidence, never renewal of historical promotion eligibility',()=>{
  const f=bootstrapReceiptFixture();checkBootstrap(f);
  for(const change of [f=>f.receipt.promotionEligible=true,f=>f.receipt.purpose='release',f=>f.receipt.aliasEligible=false,f=>f.receipt.historicalPromotionRenewed=true,f=>f.context.historicalPromotionRenewed=true,f=>f.context.entry.operation='verify',f=>f.context.entry.publish=true,f=>f.context.target={...f.context.target,indexDigest:sha},f=>f.identity.sourceCommit=source,f=>f.identity.sourceTree=tree,f=>f.context.selection.createdAt=new Date(now-86400001).toISOString(),f=>f.scanner.VulnerabilityDB.DownloadedAt=new Date(now-3600001).toISOString(),f=>f.scanner.VulnerabilityDB.NextUpdate=new Date(now-1).toISOString(),f=>delete f.files['runtime-scan.json'],f=>f.runtime.secrets=1,f=>f.runtime.blocked=true,f=>f.runtime.results=[],f=>f.runtime.results[0].vulnerabilities=[{severity:'HIGH'}],f=>f.scan.imageConfigScanners=[],f=>f.scan.scanners=['vuln'],f=>f.scanner.Version='invalid']){const bad=bootstrapReceiptFixture();change(bad);assert.throws(()=>checkBootstrap(bad));}
  assert.throws(()=>validatePacketPurpose(f.receipt,{purpose:'release',pullRequest:null}));
});
test('bootstrap entry rejects PR, verification-only, tag, changed tooling and unapproved publication contexts',()=>{
  const env={...releaseEntryFixture(),RELEASE_OPERATION:'bootstrap-latest',LIVE_PUBLICATION_ENABLED:'true'};if(version==='1.2.4') assert.equal(bootstrapEntry(env,source,tree,true).operation,'bootstrap-latest');
  else assert.throws(()=>bootstrapEntry(env,source,tree,true),/Bootstrap is restricted to the reviewed 1.2.4 tooling version/);
  for(const change of [e=>e.GITHUB_EVENT_NAME='pull_request',e=>e.GITHUB_EVENT_NAME='push',e=>e.RELEASE_OPERATION='verify',e=>e.RELEASE_OPERATION='release',e=>e.GITHUB_REF='refs/tags/v1.2.4',e=>e.GITHUB_WORKFLOW_SHA=tree,e=>e.GITHUB_SHA=tree,e=>e.LIVE_PUBLICATION_ENABLED='false']){const x=clone(env);change(x);assert.throws(()=>bootstrapEntry(x,source,tree,true));}
  assert.throws(()=>bootstrapEntry(env,source,tree,false));
});
test('latest missing/expired bootstrap evidence fails in the actual write path with zero copies',async()=>{
  for(const corrupt of [f=>delete f.files['runtime-scan.json'],f=>f.scanner.VulnerabilityDB.NextUpdate=new Date(now-1).toISOString(),f=>f.context.selection.createdAt=new Date(now-86400001).toISOString(),f=>f.runtime.secrets=1,f=>f.identity.configDigest=sha]){
    const f=bootstrapReceiptFixture();corrupt(f);const t=aliasTransport(bootstrapTarget(),{tags:['1.2.4'],latest:null});t.io.authorize=async()=>checkBootstrap(f);await assert.rejects(publishStable(bootstrapTarget(),true,t.io));assert.equal(t.writes.length,0);
  }
  for(const latest of [null,oldStable()]){const t=aliasTransport(nextStable(),{tags:['1.2.4','1.2.6',...(latest?['latest']:[])],latest});await assert.rejects(publishStable(nextStable(),false,t.io),/no matching latest/);assert.equal(t.writes.length,0);}
  const t=aliasTransport(nextStable(),{tags:['1.2.4','1.2.6','1.2.7','latest'],latest:{version:'1.2.6',sourceCommit:tree,indexDigest:sha,authenticated:true}});await assert.rejects(publishStable(nextStable(),false,t.io),/no matching latest/);assert.equal(t.writes.length,0);
});
test('actual latest registry reader authenticates paginated identity and rejects mismatches before write (synthetic HTTP)',async()=>{
  const f=monitorFixture(),approved=[];const base=new Map([
    ['tags/list?n=100',{body:{name:'thestateofwhere/zevyrn',tags:['1.2.4']},link:'</v2/thestateofwhere/zevyrn/tags/list?n=100&last=1.2.4>; rel="next"'}],
    ['tags/list?n=100&last=1.2.4',{body:{name:'thestateofwhere/zevyrn',tags:['latest']},link:null}],
    ['manifests/latest',{bytes:f.index,body:JSON.parse(f.index)}],['manifests/1.2.4',{bytes:f.index,body:JSON.parse(f.index)}],
    ['manifests/'+f.target.platformDigest,{bytes:f.manifest,body:JSON.parse(f.manifest)}],['blobs/'+f.target.configDigest,{bytes:f.config,body:JSON.parse(f.config)}]
  ]);
  const read=async path=>{assert(base.has(path),path);return base.get(path);};
  const state=await stableRegistryState(read,undefined,async target=>approved.push(target));assert.deepEqual(state.tags,['1.2.4','latest']);assert.equal(state.latest.indexDigest,f.target.indexDigest);assert.equal(approved.length,1);
  for(const corrupt of [m=>m.set('tags/list?n=100',{body:{name:'wrong',tags:[]}}),m=>m.set('tags/list?n=100',{body:{name:'thestateofwhere/zevyrn',tags:[]},link:'<https://evil.invalid/v2/thestateofwhere/zevyrn/tags/list?n=100>; rel="next"'}),m=>m.set('manifests/latest',{bytes:Buffer.from('{}'),body:{}}),m=>m.set('blobs/'+f.target.configDigest,{bytes:Buffer.from('{}'),body:{}}),m=>m.set('manifests/1.2.4',{bytes:Buffer.from('{}'),body:{}})]){
    const map=new Map(base);corrupt(map);const t=aliasTransport(nextStable(),{tags:[],latest:null});t.io.state=()=>stableRegistryState(async path=>map.get(path),undefined,async()=>{});await assert.rejects(publishStable(nextStable(),false,t.io));assert.equal(t.writes.length,0);
  }
  const t=aliasTransport(nextStable(),state);t.io.state=()=>stableRegistryState(read,undefined,async()=>{throw Error('Publication provenance unavailable');});await assert.rejects(publishStable(nextStable(),false,t.io));assert.equal(t.writes.length,0);
});
// Match the builder's deliberate source omissions, not a failed validation or
// one missing file in an otherwise intended source checkout.
const sourceCheckoutOnly={skip:!['.git','.github','compose.ghcr.yaml'].some(name=>existsSync(new URL('../'+name,import.meta.url)))&&'Requires full source checkout; Docker builder omits .git, .github and compose.ghcr.yaml'};
function monitorFixture(changeConfig=()=>{},expectedVersion=bootstrapTarget().version) {
  const c=config(expectedVersion);changeConfig(c);const configBytes=Buffer.from(JSON.stringify(c));
  const manifest=Buffer.from(JSON.stringify({schemaVersion:2,mediaType:mt,config:{mediaType:ct,digest:'sha256:'+hash(configBytes),size:configBytes.length},layers:[{mediaType:'application/vnd.oci.image.layer.v1.tar+gzip',digest:sha,size:10}]}));
  const index=Buffer.from(JSON.stringify({schemaVersion:2,mediaType:it,manifests:[{mediaType:mt,digest:'sha256:'+hash(manifest),size:manifest.length,platform:{os:'linux',architecture:'amd64'}}]}));
  const target={image:'ghcr.io/thestateofwhere/zevyrn',version:expectedVersion,sourceCommit:source,indexDigest:'sha256:'+hash(index),platform:'linux/amd64',platformDigest:'sha256:'+hash(manifest),configDigest:'sha256:'+hash(configBytes)};
  return {target,index,manifest,config:configBytes};
}

// Exercise the real prior-latest parser and write coordinator, without a registry.
test('authenticated older latest and current candidate keep separate environment contracts and publication order',async()=>{
  const older=monitorFixture(c=>{c.config.Env=c.config.Env.map(v=>v==='NGINX_VERSION=1.30.9'?'NGINX_VERSION=1.30.8':v);},'1.2.5'),candidate=monitorFixture(()=>{},version);
  assert.equal(publishedMetadata(older.index,older.manifest,older.config,older.target).version,'1.2.5');
  assert.equal(publishedMetadata(candidate.index,candidate.manifest,candidate.config,candidate.target,'candidate').version,version);
  const t=aliasTransport(candidate.target,{tags:['1.2.5','latest'],latest:null});let latest=older,verified=false;const approvals=[];
  const blobs=new Map();for(const f of [older,candidate]){blobs.set('manifests/'+f.target.platformDigest,f.manifest);blobs.set('blobs/'+f.target.configDigest,f.config);}
  const read=async path=>{
    if(path==='tags/list?n=100')return {body:{name:'thestateofwhere/zevyrn',tags:t.state.tags},link:null};
    const bytes=path==='manifests/latest'?latest.index:path==='manifests/1.2.5'?older.index:path==='manifests/'+version?candidate.index:blobs.get(path);assert(bytes,path);return {bytes,body:JSON.parse(bytes),link:null};
  };
  t.io.state=()=>stableRegistryState(read,verified?candidate.target:undefined,async target=>{assert.deepEqual(target,older.target);approvals.push(target);});
  const copy=t.io.copy;t.io.copy=async tag=>{await copy(tag);if(tag==='latest')latest=candidate;};
  t.io.verify=async tag=>{assert(t.state.tags.includes(tag));const f=tag==='latest'?latest:candidate;assert.equal(publishedMetadata(f.index,f.manifest,f.config,f.target,'candidate').indexDigest,candidate.target.indexDigest);verified=true;};
  const before=Buffer.from(older.config);const result=await publishStable(candidate.target,false,t.io);
  assert.equal(result.result,'success');assert(approvals.length>0);assert.deepEqual(t.writes.map(w=>w.tag),[version,'latest']);assert.deepEqual(older.config,before);
});

test('candidate still rejects each dependency environment change and added or missing environment entries',()=>{
  const current=config();validateConfig(current,source);
  for(const replacement of ['NGINX_VERSION=1.30.8','NJS_VERSION=9.8.7','PKG_RELEASE=2','ACME_VERSION=9.8.7']){
    const changed=clone(current),key=replacement.split('=')[0];changed.config.Env=changed.config.Env.map(v=>v.startsWith(key+'=')?replacement:v);
    assert.throws(()=>validateConfig(changed,source),e=>diagnosticCode(e)==='OCI_RUNTIME_CONFIG_INVALID'&&imageDiagnostic(e).imageContext==='candidate');
    const f=monitorFixture(c=>{c.config.Env=changed.config.Env;},version);assert.throws(()=>publishedMetadata(f.index,f.manifest,f.config,f.target,'candidate'));
  }
  for(const env of [current.config.Env.slice(1),[...current.config.Env,'EXTRA_VERSION=1.2.3']]){const c=clone(current);c.config.Env=env;assert.throws(()=>validateConfig(c,source));}
});

test('historical configuration values remain digest-bound without inheriting future candidate dependency contracts',()=>{
  for(const mutate of [c=>{c.config.Env=c.config.Env.map(v=>v==='NJS_VERSION=1.0.2'?'NJS_VERSION=0.9.0':v);},c=>{c.config.Env.push('OPTIONAL_MODULE_VERSION=0.2.0');},c=>{c.config.Env=c.config.Env.map(v=>v==='PKG_RELEASE=1'?'PKG_RELEASE=2':v);}]){
    const f=monitorFixture(mutate,'1.2.5');assert.equal(publishedMetadata(f.index,f.manifest,f.config,f.target).indexDigest,f.target.indexDigest);
    assert.throws(()=>validateConfig(JSON.parse(f.config),source,'1.2.5'));
    const changed=JSON.parse(f.config);changed.config.Env.push('TOKEN=fixture-secret');assert.throws(()=>publishedMetadata(f.index,f.manifest,Buffer.from(JSON.stringify(changed)),f.target));
  }
});

test('historical digest, source metadata and all common hardening invariants still fail closed',()=>{
  for(const mutate of [c=>c.config.User='0',c=>c.config.WorkingDir='/other',c=>c.config.StopSignal='SIGTERM',c=>c.config.Entrypoint=['sh'],c=>c.config.Cmd=['other'],c=>c.config.ExposedPorts={'80/tcp':{}},c=>c.config.Healthcheck.Retries=1,c=>c.config.Labels['org.opencontainers.image.revision']=tree,c=>c.config.Labels['org.opencontainers.image.source']='https://example.invalid',c=>c.config.Env.push('NGINX_VERSION=1.30.8'),c=>{c.config.Env=c.config.Env.map(v=>v.startsWith('PATH=')?'PATH=/unsafe':v);}]){
    const f=monitorFixture(mutate,'1.2.5');assert.throws(()=>publishedMetadata(f.index,f.manifest,f.config,f.target));
  }
  const f=monitorFixture(()=>{},'1.2.5');for(const key of ['indexDigest','platformDigest','configDigest'])assert.throws(()=>publishedMetadata(f.index,f.manifest,f.config,{...f.target,[key]:sha}));
});

test('historical image parser success never substitutes for publication provenance or immutable tag collision checks',async()=>{
  const f=monitorFixture(c=>{c.config.Env.push('OPTIONAL_MODULE_VERSION=0.2.0');},'1.2.5');const t=aliasTransport({version,indexDigest:sha,sourceCommit:source},{tags:[],latest:null});
  const map=new Map([['tags/list?n=100',{body:{name:'thestateofwhere/zevyrn',tags:['1.2.5','latest']},link:null}],['manifests/latest',{bytes:f.index,body:JSON.parse(f.index)}],['manifests/1.2.5',{bytes:f.index,body:JSON.parse(f.index)}],['manifests/'+f.target.platformDigest,{bytes:f.manifest,body:JSON.parse(f.manifest)}],['blobs/'+f.target.configDigest,{bytes:f.config,body:JSON.parse(f.config)}]]);
  let approved=0;t.io.state=()=>stableRegistryState(async path=>map.get(path),undefined,async()=>{approved++;throw Error('Unapproved historical config digest');});await assert.rejects(publishStable({version,indexDigest:sha,sourceCommit:source},false,t.io));assert.equal(approved,1);assert.equal(t.writes.length,0);
  const corrupt=new Map(map);corrupt.set('blobs/'+f.target.configDigest,{bytes:Buffer.from('{}'),body:{}});
  await assert.rejects(stableRegistryState(async path=>corrupt.get(path),undefined,async()=>{}),e=>diagnosticCode(e)==='PUBLISHED_IMAGE_METADATA_INVALID'&&imageDiagnostic(e).imageContext==='historical'&&imageDiagnostic(e).invariant==='registry-image-identity');
  const collision=aliasTransport({version,indexDigest:sha,sourceCommit:source},{tags:[version],latest:null});await assert.rejects(publishStable({version,indexDigest:sha,sourceCommit:source},false,collision.io),/already exists/);assert.equal(collision.writes.length,0);
});

test('historical and candidate failures expose only typed sanitized phase and invariant diagnostics',()=>{
  const secret='TOKEN=fixture-secret-do-not-print',c=config();c.config.Env[1]='NGINX_VERSION=1.30.8';c.config.Env.push(secret);let error;
  try{validateConfig(c,source);}catch(e){error=e;}
  const diagnostic=imageDiagnostic(error);assert.equal(diagnostic.phase,'runtime-configuration');assert.equal(diagnostic.imageContext,'candidate');assert.equal(diagnostic.invariant,'exact-current-environment');assert.equal(diagnostic.expected.NGINX_VERSION,'1.30.9');assert.equal(diagnostic.actual.NGINX_VERSION,'1.30.8');assert(!JSON.stringify(diagnostic).includes(secret));
  c.config.Env[1]='NGINX_VERSION='+secret;try{validateConfig(c,source);}catch(e){assert.equal(imageDiagnostic(e).actual.NGINX_VERSION,null);assert(!JSON.stringify(imageDiagnostic(e)).includes(secret));}
  const f=monitorFixture(c=>{c.config.Env=c.config.Env.map(v=>v.startsWith('PATH=')?'PATH='+secret:v);},'1.2.5');assert.throws(()=>publishedMetadata(f.index,f.manifest,f.config,f.target),e=>{assert.equal(diagnosticCode(e),'HISTORICAL_RUNTIME_CONFIG_INVALID');assert.equal(imageDiagnostic(e).imageContext,'historical');assert(!JSON.stringify(imageDiagnostic(e)).includes(secret));return true;});
  const good=monitorFixture();assert.throws(()=>publishedMetadata(Buffer.from('{}'),good.manifest,good.config,good.target),e=>imageDiagnostic(e).invariant==='digest-and-descriptor-bindings');
  assert.equal(imageDiagnostic(Object.assign(new Error(secret),{imageContext:'candidate',invariant:secret})),null);
});

function monitoringRecordFixture() {
  const f=monitorFixture(),start=new Date(now-600000).toISOString();
  const env={GITHUB_REPOSITORY:repository,GITHUB_SHA:source,GITHUB_REF:'refs/heads/main',GITHUB_EVENT_NAME:'schedule',GITHUB_WORKFLOW_REF:`${repository}/.github/workflows/quality-security.yml@refs/heads/main`,GITHUB_RUN_ID:'42',GITHUB_RUN_ATTEMPT:'2'};
  const event={repository:{id:repositoryId},schedule:monitoringSchedule},context=monitoringContext(env,event,source,tree,start);
  const identity=publishedMetadata(f.index,f.manifest,f.config,f.target);delete identity.config;identity.scanArchiveSHA256='c'.repeat(64);
  const scanner={Version:approvedTrivy.version,VulnerabilityDB:{Version:2,UpdatedAt:start,DownloadedAt:new Date(now-1000).toISOString(),NextUpdate:new Date(now+86400000).toISOString()},archiveSHA256:approvedTrivy.sha256,databaseSHA256:'d'.repeat(64)};
  const record={schemaVersion:1,purpose:'published-monitoring',promotionEligible:false,context,target:f.target,identity,scannerPolicy:approvedTrivy,scanner,scan:{imageID:identity.configDigest,blocked:false,blockingVulnerabilities:0,secrets:0,results:[{type:'alpine',vulnerabilities:[]}]},policy:{blockingSeverities:['HIGH','CRITICAL'],secretLimit:0,runtimeDispositions:false},stages:{init:'success',retrieval:'success',scanner:'success',scan:'success'},result:'success',classification:'ACCEPTED',completedAt:new Date(now).toISOString()};
  return {...f,env,event,context,record,check:r=>validateMonitoringEvidence(r??record,context,f.target,now)};
}
test('monitor routing permits only exact daily main schedule and preserves weekly and ordinary quality',()=>{
  assert.equal(qualityRoute('schedule',monitoringSchedule,'refs/heads/main'),'monitor');
  assert.equal(qualityRoute('schedule','23 7 * * 1','refs/heads/main'),'quality');
  for(const event of ['pull_request','push','workflow_dispatch'])assert.equal(qualityRoute(event,undefined,'refs/heads/main'),'quality');
  for(const [event,schedule,ref] of [['schedule','other','refs/heads/main'],['schedule',monitoringSchedule,'refs/tags/v1.2.4'],['push',monitoringSchedule,'refs/heads/main'],['pull_request_target',undefined,'refs/heads/main']])assert.equal(qualityRoute(event,schedule,ref),'reject');
  const f=monitoringRecordFixture();for(const change of [e=>e.GITHUB_SHA=tree,e=>e.GITHUB_REF='refs/heads/other',e=>e.GITHUB_REPOSITORY='other/repo',e=>e.GITHUB_EVENT_NAME='workflow_dispatch',e=>e.GITHUB_WORKFLOW_REF+='-other',e=>e.GITHUB_RUN_ATTEMPT='0']){const env=clone(f.env);change(env);assert.throws(()=>monitoringContext(env,f.event,source,tree,f.context.startedAt));}
});
test('published metadata authenticates digest graph, config, source, version and platform independently of monitoring source',()=>{
  const f=monitorFixture();assert.equal(publishedMetadata(f.index,f.manifest,f.config,f.target).configDigest,f.target.configDigest);
  for(const key of ['index','manifest','config']){const g={...f,[key]:Buffer.from('{}')};assert.throws(()=>publishedMetadata(g.index,g.manifest,g.config,g.target));}
  for(const key of ['indexDigest','platformDigest','configDigest']){const t={...f.target,[key]:sha};assert.throws(()=>publishedMetadata(f.index,f.manifest,f.config,t));}
  for(const change of [c=>c.os='windows',c=>c.architecture='arm64',c=>c.config.Labels['org.opencontainers.image.version']='1.2.5',c=>c.config.Labels['org.opencontainers.image.revision']=tree,c=>c.config.User='0']){const g=monitorFixture(change);assert.throws(()=>publishedMetadata(g.index,g.manifest,g.config,g.target));}
  publishedSourceTag(source+'\trefs/tags/v1.2.4',f.target);for(const text of [tree+'\trefs/tags/v1.2.4',source+'\trefs/tags/latest',source+'\trefs/tags/v1.2.4\n'+source+'\trefs/tags/v1.2.4'])assert.throws(()=>publishedSourceTag(text,f.target));
});
test('anonymous metadata retrieval uses only reviewed digests and fails on unavailable, substituted or oversized responses (synthetic HTTP)',async()=>{
  const f=monitorFixture(),calls=[],prefix='https://ghcr.io/v2/thestateofwhere/zevyrn/';
  const bodies=new Map([[prefix+'manifests/'+f.target.indexDigest,f.index],[prefix+'manifests/'+f.target.platformDigest,f.manifest],[prefix+'blobs/'+f.target.configDigest,f.config]]);
  const request=async(url,options)=>{calls.push({url,options});return new Response(url.includes('/token?')?'{"token":"synthetic-anonymous-token"}':bodies.get(url),{status:200});};
  const got=await retrievePublishedMetadata(f.target,request);assert.equal(got.identity.configDigest,f.target.configDigest);assert.equal(calls.length,4);assert(calls.slice(1).every(c=>!c.url.includes(':latest')&&!c.url.includes('/manifests/1.2.4')));
  assert(calls.slice(1).every(c=>c.options.headers.Authorization==='Bearer synthetic-anonymous-token'));
  for(const request of [async()=>new Response('unavailable',{status:503}),async()=>{throw Error('network unavailable');},async url=>new Response(url.includes('/token?')?'{"token":"fixture"}':'{}'),async()=>new Response('x'.repeat(1024*1024+1))])await assert.rejects(retrievePublishedMetadata(f.target,request));
});
test('strict monitoring evidence rejects stale intelligence, missing coverage, identity substitutions and false success',()=>{
  const f=monitoringRecordFixture();f.check();
  for(const change of [r=>r.promotionEligible=true,r=>r.purpose='release',r=>r.unexpected='raw-secret',r=>r.context.runAttempt++,r=>r.context.schedule='other',r=>r.context.sourceCommit=tree,r=>r.target.configDigest=sha,r=>r.identity.configDigest=sha,r=>r.identity.diffIDs=[],r=>r.identity.scanArchiveSHA256='invalid',r=>r.scanner.Version='99.0.0',r=>r.scanner.archiveSHA256='e'.repeat(64),r=>r.scanner.databaseSHA256='bad',r=>r.scanner.VulnerabilityDB.NextUpdate=new Date(now-1).toISOString(),r=>r.scanner.VulnerabilityDB.DownloadedAt=new Date(now-86400000).toISOString(),r=>r.completedAt=new Date(now+1).toISOString(),r=>r.context.startedAt=new Date(now-86400001).toISOString(),r=>r.scan=null,r=>r.scanner=null,r=>r.stages.retrieval='failure',r=>r.scan.blocked=true,r=>r.scan.secrets=1,r=>r.scan.results[0].vulnerabilities=[{id:'CVE-2099-12345',severity:'CRITICAL',package:'nginx',installed:'1',fixed:'2'}]]){const r=clone(f.record);change(r);assert.throws(()=>f.check(r));}
  for(const [stage,classification] of [['retrieval','IMAGE_RETRIEVAL_OR_IDENTITY_FAILURE'],['scanner','SCANNER_OR_DATABASE_FAILURE'],['scan','SCAN_OR_EVIDENCE_FAILURE']]){const r=clone(f.record);r.stages[stage]='failure';r.result='failure';r.classification=classification;f.check(r);}
});
test('monitoring records and scheduled runs cannot enter quality, release or promotion consumers',()=>{
  const f=monitoringRecordFixture();for(const purpose of ['pr','release'])assert.throws(()=>validatePacketPurpose(f.record,{purpose,pullRequest:purpose==='pr'?1:null}));
  const main=mainReleaseFixture();main.run.event='schedule';assert.throws(()=>main.check());
  const e=evidenceFixture();assert.throws(()=>validateQualityRecord(f.record,e.context,{},e.identity));
  const entry={...f.record.context,publish:true};assert.throws(()=>validateReleaseReceipt(f.record,entry,{},e.identity,{},f.record.scanner,now,true));
});
test('ordinary quality accepts historical two-job records and exactly one skipped monitor, rejecting executed or substituted jobs',()=>{
  const f=mainReleaseFixture();f.check();f.jobs.jobs.push({name:'published-image',run_id:42,run_attempt:2,status:'completed',conclusion:'skipped'});f.jobs.total_count=3;f.check();
  for(const change of [x=>x.jobs.jobs[2].conclusion='success',x=>x.jobs.jobs[2].conclusion='failure',x=>x.jobs.jobs[2].status='in_progress',x=>x.jobs.jobs[2].run_attempt=1,x=>x.jobs.jobs[2].name='unknown',x=>x.jobs.jobs[0].conclusion='skipped',x=>x.jobs.jobs.pop(),x=>x.jobs.jobs[1].name='quality-image']){const g=clone({run:f.run,jobs:f.jobs,artifacts:f.artifacts,workflow:f.workflow,sourceInfo:f.sourceInfo});change(g);assert.throws(()=>authenticateMainQuality(g.run,g.jobs,g.artifacts,g.workflow,g.sourceInfo,source,now));}
});
test('actual monitoring CLI fails closed and retains sanitized diagnostics without image retrieval on failure',{skip:!existsSync('.github/published-image.json')&&'Requires source checkout'},()=>{
  const directory=mkdtempSync(join(tmpdir(),'zevyrn-monitor-failure-')),event=join(directory,'event.json'),scratch=join(directory,'scratch'),out=join(directory,'evidence');
  const actualSource=spawnSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).stdout.trim();assert.match(actualSource,/^[0-9a-f]{40}$/);
  writeFileSync(event,JSON.stringify({repository:{id:repositoryId},schedule:monitoringSchedule}));
  const env={...process.env,GITHUB_REPOSITORY:repository,GITHUB_SHA:actualSource,GITHUB_REF:'refs/heads/main',GITHUB_EVENT_NAME:'schedule',GITHUB_WORKFLOW_REF:`${repository}/.github/workflows/quality-security.yml@refs/heads/main`,GITHUB_RUN_ID:'42',GITHUB_RUN_ATTEMPT:'1',GITHUB_EVENT_PATH:event};
  const cli=(...args)=>spawnSync(process.execPath,['scripts/release-integrity.mjs',...args],{env,encoding:'utf8'});
  assert.equal(cli('monitor-init',scratch).status,0);writeFileSync(join(scratch,'identity.json'),JSON.stringify({secret:'raw-secret-fixture'}));writeFileSync(join(scratch,'scan.json'),JSON.stringify({Match:'raw-secret-fixture'}));
  const failed=cli('monitor-finalize',scratch,out,JSON.stringify({init:'success',retrieval:'failure',scanner:'skipped',scan:'skipped'}));assert.equal(failed.status,1);
  const record=JSON.parse(readFileSync(join(out,'monitoring.json')));assert.equal(record.result,'failure');assert.equal(record.classification,'IMAGE_RETRIEVAL_OR_IDENTITY_FAILURE');assert.equal(record.promotionEligible,false);assert(!readFileSync(join(out,'monitoring.json'),'utf8').includes('raw-secret-fixture'));assert(!failed.stderr.includes('raw-secret-fixture'));
  writeFileSync(event,JSON.stringify({repository:{id:repositoryId},schedule:'unexpected-raw-secret-fixture'}));
  const fallback=join(directory,'fallback');assert.equal(cli('monitor-finalize',scratch,fallback,'{}').status,1);
  const diagnostic=JSON.parse(readFileSync(join(fallback,'monitoring.json')));assert.deepEqual(diagnostic,{schemaVersion:1,purpose:'published-monitoring-diagnostic',promotionEligible:false,result:'failure',classification:'MONITORING_EVIDENCE_INVALID'});assert.throws(()=>validatePacketPurpose(diagnostic,{purpose:'release',pullRequest:null}));
});
const nginxPage=`<!DOCTYPE html>
<html>
<head>
<title>Error</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>An error occurred.</h1>
<p>Sorry, the page you are looking for is currently unavailable.<br/>
Please try again later.</p>
<p>If you are the system administrator of this resource then you should check
the error log for details.</p>
<p><em>Faithfully yours, nginx.</em></p>
</body>
</html>
`;
function assetFixture(){
  const root=mkdtempSync(join(tmpdir(),'zevyrn-asset-inventory-')),application=join(root,'application'),runtime=join(root,'assets');
  for(const directory of [application,runtime]){mkdirSync(join(directory,'licenses'),{recursive:true});writeFileSync(join(directory,'index.html'),'application fixture');writeFileSync(join(directory,'licenses','LICENSE.txt'),'license fixture');}
  writeFileSync(join(runtime,'50x.html'),nginxPage);return {root,application,runtime};
}
test('exact application-plus-approved-Nginx inventory validates actual recursive files and fixed hash',async()=>{
  assert.equal(hash(Buffer.from(nginxPage)),nginxAssetSHA256);const f=assetFixture();
  const runtime=await assetSnapshot(f.runtime);assert.deepEqual(validateRuntimeAssets(await assetSnapshot(f.application),runtime),runtime.files);
  assert.deepEqual(runtime.directories,['licenses']);assert.equal(runtime.files['50x.html'],nginxAssetSHA256);
});
test('asset inventory rejects missing, modified, renamed, extra and nested application files',async()=>{
  const f=assetFixture(),application=await assetSnapshot(f.application),runtime=await assetSnapshot(f.runtime);
  for(const change of [r=>delete r.files['index.html'],r=>r.files['index.html']='e'.repeat(64),r=>{r.files['renamed.html']=r.files['index.html'];delete r.files['index.html'];},
    r=>r.files['extra.txt']=sha.slice(7),r=>{r.files['unexpected/file.txt']=sha.slice(7);r.directories.push('unexpected');},r=>r.directories.push('empty')]){
    const r=clone(runtime);change(r);assert.throws(()=>validateRuntimeAssets(application,r));
  }
});
test('server asset must be present at the exact root path and cannot collide with application assets',async()=>{
  const f=assetFixture(),application=await assetSnapshot(f.application),runtime=await assetSnapshot(f.runtime);
  for(const change of [r=>delete r.files['50x.html'],r=>r.files['50x.html']='f'.repeat(64),r=>{r.files['licenses/50x.html']=r.files['50x.html'];delete r.files['50x.html'];}]){
    const r=clone(runtime);change(r);assert.throws(()=>validateRuntimeAssets(application,r));
  }
  for(const path of ['50x.html','licenses/50x.html']){const a=clone(application);a.files[path]=nginxAssetSHA256;assert.throws(()=>validateRuntimeAssets(a,runtime));}
  writeFileSync(join(f.runtime,'50x.html'),nginxPage.replace('Error','error'));assert.equal(readFileSync(join(f.runtime,'50x.html')).length,Buffer.byteLength(nginxPage));
  const awaitedRuntime=await assetSnapshot(f.runtime);assert.throws(()=>validateRuntimeAssets(application,awaitedRuntime));
});
test('asset paths reject traversal, absolute paths, separators, controls and portability collisions',async()=>{
  const f=assetFixture(),application=await assetSnapshot(f.application),runtime=await assetSnapshot(f.runtime);
  for(const path of ['../escape','/absolute','a/../escape','a//file','a/./file','a\\file','C:/file','bad\nfile','a/%2e%2e/file','NUL','con.txt','trailing.']){
    const r=clone(runtime);r.files[path]='a'.repeat(64);assert.throws(()=>validateRuntimeAssets(application,r));
  }
  const duplicate=clone(runtime);duplicate.files['INDEX.HTML']=duplicate.files['index.html'];assert.throws(()=>validateRuntimeAssets(application,duplicate));
  const collision=clone(runtime);collision.files.licenses='a'.repeat(64);assert.throws(()=>validateRuntimeAssets(application,collision));
});
test('filesystem enumeration rejects unexpected empty directories and changed or renamed files',async()=>{
  const f=assetFixture(),application=await assetSnapshot(f.application);renameSync(join(f.runtime,'index.html'),join(f.runtime,'renamed.html'));
  const awaitedRuntime=await assetSnapshot(f.runtime);assert.throws(()=>validateRuntimeAssets(application,awaitedRuntime));
  mkdirSync(join(f.application,'unexpected-empty'));await assert.rejects(assetSnapshot(f.application));
});
test('filesystem enumeration rejects directory symlinks/junctions including a linked root',async()=>{
  const f=assetFixture(),link=join(f.root,'linked-root');symlinkSync(f.application,link,process.platform==='win32'?'junction':'dir');await assert.rejects(assetSnapshot(link));
  symlinkSync(f.application,join(f.runtime,'linked-directory'),process.platform==='win32'?'junction':'dir');await assert.rejects(assetSnapshot(f.runtime));
});
test('filesystem enumeration rejects non-regular FIFO entries',{skip:process.platform==='win32'&&'POSIX FIFO entries are unavailable on Windows'},async()=>{
  const f=assetFixture();const fifo=spawnSync('mkfifo',[join(f.runtime,'pipe')],{encoding:'utf8'});assert.equal(fifo.status,0);await assert.rejects(assetSnapshot(f.runtime));
});
test('retained assets and manifest remain bound before browser qualification and packet sealing',async()=>{
  const f=assetFixture(),runtime=await assetSnapshot(f.runtime);validateRuntimeAssets(await assetSnapshot(f.application),runtime);
  const path=join(f.root,'assets.json');writeFileSync(path,JSON.stringify(runtime.files));const identity={assetsSHA256:hash(readFileSync(path))};await verifyRetainedAssets(f.root,identity);
  writeFileSync(join(f.runtime,'index.html'),'modified fixture!!!');await assert.rejects(verifyRetainedAssets(f.root,identity));
  const changed=await assetSnapshot(f.runtime);writeFileSync(path,JSON.stringify(changed.files));await assert.rejects(verifyRetainedAssets(f.root,identity));
  writeFileSync(path,JSON.stringify(runtime.files));writeFileSync(join(f.runtime,'index.html'),'application fixture');mkdirSync(join(f.runtime,'unexpected-empty'));await assert.rejects(verifyRetainedAssets(f.root,identity));
});
const mt='application/vnd.oci.image.manifest.v1+json',it='application/vnd.oci.image.index.v1+json',ct='application/vnd.oci.image.config.v1+json';
function config(expectedVersion=version){return {os:'linux',architecture:'amd64',rootfs:{type:'layers',diff_ids:[sha]},config:{User:'10001:10001',WorkingDir:'/',StopSignal:'SIGQUIT',Entrypoint:['nginx'],Cmd:['-g','daemon off;'],ExposedPorts:{'8080/tcp':{}},Healthcheck:{Test:['CMD-SHELL','wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1'],Interval:30000000000,Timeout:3000000000,StartPeriod:10000000000,Retries:3},Env:['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','NGINX_VERSION=1.30.9','PKG_RELEASE=1','DYNPKG_RELEASE=1','NJS_VERSION=1.0.2','NJS_RELEASE=1','ACME_VERSION=0.4.2'],Labels:{'org.opencontainers.image.version':expectedVersion,'org.opencontainers.image.revision':source,'org.opencontainers.image.source':'https://github.com/'+repository}}};}
function graph(change=()=>{},attest=true){
  const members=new Map(),store=(value,mediaType)=>{const bytes=Buffer.isBuffer(value)?value:Buffer.from(JSON.stringify(value));const digest='sha256:'+hash(bytes);members.set('blobs/sha256/'+digest.slice(7),bytes);return {mediaType,digest,size:bytes.length};};
  const c=config(),s={_type:'https://in-toto.io/Statement/v1',predicateType:'https://slsa.dev/provenance/v1',subject:[],predicate:{}};
  const model={config:c,statement:s,extra:null,duplicate:false,corrupt:false,orphan:false,duplicateMember:false,artifact:false,attestationConfig:null,attestationConfigType:null,artifactType:null,manifestSubject:null,badSize:false};change(model);
  const runtime={...store({schemaVersion:2,mediaType:mt,config:store(c,ct),layers:[store(Buffer.from('synthetic compressed layer'),'application/vnd.oci.image.layer.v1.tar+gzip')]},mt),platform:{os:'linux',architecture:'amd64'}};
  if(model.badSize)runtime.size++;
  const descriptors=[runtime];if(model.duplicate)descriptors.push(clone(runtime));
  if(attest){if(!s.subject.length)s.subject=[{name:'runtime',digest:{sha256:runtime.digest.slice(7)}}];const layer={...store(s,'application/vnd.in-toto+json'),annotations:{'in-toto.io/predicate-type':s.predicateType}};const legacy={architecture:'unknown',os:'unknown',config:{},rootfs:{type:'layers',diff_ids:[layer.digest]}};const manifest={schemaVersion:2,mediaType:mt,config:store(model.attestationConfig??(model.artifact?{}:legacy),model.attestationConfigType??(model.artifact?'application/vnd.oci.empty.v1+json':ct)),layers:[layer]};if(model.artifact){manifest.artifactType=model.artifactType??'application/vnd.docker.attestation.manifest.v1+json';manifest.subject=model.manifestSubject??{mediaType:runtime.mediaType,digest:runtime.digest,size:runtime.size};}descriptors.push({...store(manifest,mt),platform:{os:'unknown',architecture:'unknown'},annotations:{'vnd.docker.reference.type':'attestation-manifest','vnd.docker.reference.digest':runtime.digest}});}
  if(model.extra)descriptors.push({...clone(runtime),platform:model.extra});
  const index={schemaVersion:2,mediaType:it,manifests:descriptors};members.set('index.json',Buffer.from(JSON.stringify({schemaVersion:2,mediaType:it,manifests:[store(index,it)]})));members.set('oci-layout',Buffer.from('{"imageLayoutVersion":"1.0.0"}'));
  if(model.corrupt)members.set('blobs/sha256/'+runtime.digest.slice(7),Buffer.from('{}'));
  if(model.orphan)store({unexpected:'unreferenced manifest'},mt);
  const names=[...members.keys()];if(model.duplicateMember)names.push('index.json');
  const check=()=>inspectGraph(name=>{assert(members.has(name));return members.get(name);},names,source);
  check.members=members;return check;
}
test('OCI graph accepts only one runtime and recognized subject-bound provenance, including no-attestation case',()=>{assert.equal(graph()().version,version);assert.equal(graph(()=>{},false)().version,version);});
test('OCI graph separately accepts documented legacy image and OCI artifact attestation configurations',()=>{
  assert.equal(graph()().version,version);assert.equal(graph(m=>m.artifact=true)().version,version);
});
const rejectsCode=(operation,code)=>assert.throws(operation,error=>diagnosticCode(error)===code);
test('attestation config rejects wrong media types, hybrid formats, bad content and artifact types',()=>{
  for(const change of [m=>m.attestationConfig={},m=>m.attestationConfigType='unknown',m=>m.attestationConfigType='application/vnd.oci.empty.v1+json',
    m=>{m.artifact=true;m.attestationConfigType=ct;},m=>{m.artifact=true;m.attestationConfig={unexpected:'content'};},
    m=>{m.artifact=true;m.artifactType='unknown';},m=>m.attestationConfig={architecture:'amd64',os:'linux',config:{},rootfs:{type:'layers',diff_ids:[]}},
    m=>m.attestationConfig={architecture:'unknown',os:'unknown',config:{},rootfs:{type:'layers',diff_ids:[sha]}}]){
    rejectsCode(graph(change),'OCI_ATTESTATION_CONFIG_INVALID');
  }
});
test('OCI artifact manifest subject must match runtime digest, media type and size',()=>{
  for(const subject of [{mediaType:mt,digest:sha,size:1},{mediaType:'unknown',digest:sha,size:1},{}])
    rejectsCode(graph(m=>{m.artifact=true;m.manifestSubject=subject;}),'OCI_PROVENANCE_SUBJECT_INVALID');
});
test('digest and size corruption, duplicate runtime and changed runtime protections retain specific blocking codes',()=>{
  for(const change of [m=>m.badSize=true,m=>m.corrupt=true])rejectsCode(graph(change),'OCI_BLOB_DIGEST_MISMATCH');
  rejectsCode(graph(m=>m.duplicate=true),'OCI_RUNTIME_DESCRIPTOR_INVALID');
  for(const change of [c=>c.config.User='0',c=>c.config.Labels['org.opencontainers.image.revision']=tree,c=>c.config.Healthcheck.Retries=1])
    rejectsCode(graph(m=>change(m.config)),'OCI_RUNTIME_CONFIG_INVALID');
  rejectsCode(graph(m=>m.statement.subject=[{digest:{sha256:'d'.repeat(64)}}]),'OCI_PROVENANCE_SUBJECT_INVALID');
});
test('diagnostic codes cannot be spoofed by secret-like messages or exception properties',()=>{
  const secret='TOKEN=fixture-secret-do-not-print';const error=Object.assign(new Error(secret),{code:'OCI_LAYOUT_INVALID',stage:secret});
  assert.equal(diagnosticCode(error),'RELEASE_INTEGRITY_UNEXPECTED');
  assert.equal(JSON.stringify(inspectionDiagnostic(diagnosticCode(error))).includes(secret),false);
  assert.throws(()=>inspectionDiagnostic(secret));
  assert.equal(inspectionDiagnostic('OCI_LAYOUT_INVALID').promotionEligible,false);
});
test('tool diagnostics accept only recognized version and immutable image identity fields',()=>{
  const image='sha256:'+'e'.repeat(64);
  assert.deepEqual(sanitizedToolIdentity('github.com/docker/buildx v0.30.1 abc','Nodes:\nBuildKit version: v0.26.2\n',image+'\n'),{buildxVersion:'v0.30.1',buildkitVersion:'v0.26.2',buildkitImageID:image});
  assert.equal(sanitizedToolIdentity('','BuildKit:       v0.26.2','').buildkitVersion,'v0.26.2');
  assert.deepEqual(sanitizedToolIdentity('TOKEN=fixture-secret v1.2.3','TOKEN=fixture-secret v1.2.3','TOKEN=fixture-secret'),{buildxVersion:null,buildkitVersion:null,buildkitImageID:null});
});
test('CLI inspection failures emit one safe code, retain sanitized results and exit 1',()=>{
  const directory=mkdtempSync(join(tmpdir(),'zevyrn-inspection-diagnostics-')),output=join(directory,'inspection.json');
  const env={...process.env,GITHUB_SHA:source};delete env.QUALIFICATION_KIND;delete env.QUALITY_SOURCE;
  const git=spawnSync('git',['rev-parse','HEAD'],{encoding:'utf8'});
  const result=spawnSync(process.execPath,['scripts/release-integrity.mjs','inspect',join(directory,'TOKEN=fixture-secret.oci.tar'),join(directory,'identity.json'),output],{env,encoding:'utf8'});
  const code=git.status===0?'OCI_ARCHIVE_READ_INVALID':'SOURCE_IDENTITY_INVALID';
  assert.equal(result.status,1);assert.equal(result.stdout,'');assert.equal(result.stderr.trim(),code);
  assert.deepEqual(JSON.parse(readFileSync(output)),inspectionDiagnostic(code));
  const fallback=spawnSync(process.execPath,['scripts/release-integrity.mjs','TOKEN=fixture-secret'],{encoding:'utf8'});
  assert.equal(fallback.status,1);assert.equal(fallback.stdout,'');assert.equal(fallback.stderr.trim(),'RELEASE_INTEGRITY_UNEXPECTED');
});
test('actual CLI emits sanitized candidate configuration diagnostics without arbitrary environment contents',sourceCheckoutOnly,()=>{
  const secret='TOKEN=fixture-secret-do-not-print',root=mkdtempSync(join(tmpdir(),'zevyrn-config-diagnostic-')),input=join(root,'files'),archive=join(root,'image.tar');mkdirSync(input);
  const fixture=graph(m=>{m.config.config.Env[1]='NGINX_VERSION=1.30.8';m.config.config.Env.push(secret);});
  for(const [name,bytes] of fixture.members){const file=join(input,name);mkdirSync(resolve(file,'..'),{recursive:true});writeFileSync(file,bytes);}
  const tar=spawnSync('tar',['-cf',archive,'-C',input,...fixture.members.keys()],{encoding:'utf8'});assert.equal(tar.status,0,tar.stderr);
  const env={...process.env,GITHUB_SHA:source};delete env.QUALIFICATION_KIND;delete env.QUALITY_SOURCE;
  const result=spawnSync(process.execPath,['scripts/release-integrity.mjs','inspect',archive,join(root,'identity.json'),join(root,'diagnostic.json')],{env,encoding:'utf8'});
  assert.equal(result.status,1);assert.equal(result.stdout,'');assert(!result.stderr.includes(secret));const lines=result.stderr.trim().split(/\r?\n/);assert.equal(lines[0],'OCI_RUNTIME_CONFIG_INVALID');const details=JSON.parse(lines[1]);assert.equal(details.imageContext,'candidate');assert.equal(details.invariant,'exact-current-environment');assert.equal(details.actual.NGINX_VERSION,'1.30.8');
});

test('CLI diagnostic evidence contains only archive hash, validated index digest and sanitized tool identities',()=>{
  const directory=mkdtempSync(join(tmpdir(),'zevyrn-failed-evidence-')),archive=join(directory,'archive'),metadata=join(directory,'metadata'),output=join(directory,'diagnostics.json');
  writeFileSync(archive,'synthetic archive fixture');writeFileSync(metadata,JSON.stringify({'containerimage.digest':sha,secret:'TOKEN=fixture-secret'}));
  for(const name of ['release-buildx.txt','release-buildkit.txt','release-buildkit-image.txt'])writeFileSync(join(directory,name),'TOKEN=fixture-secret');
  const result=spawnSync(process.execPath,['scripts/release-integrity.mjs','diagnostics',archive,metadata,output],{env:{...process.env,RUNNER_TEMP:directory},encoding:'utf8'});
  assert.equal(result.status,0);assert.equal(result.stdout,'');assert.equal(result.stderr,'');
  assert.deepEqual(JSON.parse(readFileSync(output)),{schemaVersion:1,promotionEligible:false,archiveSHA256:hash(Buffer.from('synthetic archive fixture')),indexDigest:sha,indexDigestVerified:false,runtimeConfigDigest:null,stages:null,failures:[],scanner:null,summaries:{runtime:null,builder:null},scanArchiveSHA256:null,buildxVersion:null,buildkitVersion:null,buildkitImageID:null});
  writeFileSync(metadata,JSON.stringify({'containerimage.digest':'TOKEN=fixture-secret'}));
  const malformed=spawnSync(process.execPath,['scripts/release-integrity.mjs','diagnostics',join(directory,'missing'),metadata,output],{env:{...process.env,RUNNER_TEMP:directory},encoding:'utf8'});
  assert.equal(malformed.status,0);const sanitized=JSON.parse(readFileSync(output));assert.equal(sanitized.archiveSHA256,null);assert.equal(sanitized.indexDigest,null);
});
test('OCI graph rejects additional platforms, duplicate runtimes, orphan blobs, corrupt blobs and duplicate members',()=>{for(const change of [m=>m.extra={os:'linux',architecture:'arm64'},m=>m.extra={os:'windows',architecture:'amd64'},m=>m.duplicate=true,m=>m.orphan=true,m=>m.corrupt=true,m=>m.duplicateMember=true])assert.throws(graph(change));});
test('OCI graph rejects unknown provenance and incorrect or multiple attestation subjects',()=>{for(const change of [m=>m.statement.predicateType='https://unrecognized',m=>m.statement._type='unknown',m=>m.statement.subject=[{digest:{sha256:'d'.repeat(64)}}],m=>m.statement.subject=[{digest:{sha256:'d'.repeat(64)}},{digest:{sha256:'e'.repeat(64)}}]])assert.throws(graph(change));});
test('archive config rejects historical version, false source labels and changed runtime protections',()=>{for(const change of [c=>c.config.Labels['org.opencontainers.image.version']='1.2.1',c=>c.config.Labels['org.opencontainers.image.revision']='f'.repeat(40),c=>c.config.User='0',c=>c.config.Entrypoint=['sh'],c=>c.config.Env.push('EXTRA=1'),c=>c.config.ExposedPorts['80/tcp']={},c=>c.config.Healthcheck.Retries=1]){const c=config();change(c);assert.throws(()=>validateConfig(c,source));}});
// Historical maintenance-run fixtures keep the retained legacy validator contracts covered.
function runFixture(){const start=new Date(now-600000).toISOString();return {run:{id:42,run_attempt:2,repository:{id:repositoryId,full_name:repository},head_repository:{id:repositoryId},path:'.github/workflows/qualify-maintenance-image.yml',event:'workflow_dispatch',head_branch:'main',head_sha:source,status:'completed',conclusion:'success',created_at:start,run_started_at:start},jobs:{total_count:3,jobs:['runtime','browser','seal'].map((name,id)=>({id,name,run_id:42,run_attempt:2,status:'completed',conclusion:'success'}))},artifacts:{total_count:1,artifacts:[{id:9,name:'zevyrn-v1.2.4-qualified-42-2',size_in_bytes:100,digest:sha,expired:false,created_at:new Date(now).toISOString(),workflow_run:{id:42,head_sha:source,head_branch:'main',repository_id:repositoryId,head_repository_id:repositoryId}}]}};}
const assess=f=>validateRun(f.run,f.jobs,f.artifacts,source,now);
test('historical and active scanner evidence cannot substitute a different scanner via receipt fields',()=>{
  const f=evidenceFixture();validateEvidence(f.identity,f.evidence,f.context);
  const changed=clone(f);changed.evidence.scanner.Version='0.77.0';changed.evidence.scanner.ciToolchain={trivy:{version:'0.77.0',sha256:'a'.repeat(64)}};
  assert.throws(()=>validateEvidence(changed.identity,changed.evidence,changed.context));
  assert.throws(()=>releaseFreshness(new Date(now-600000).toISOString(),changed.evidence.scanner,now));
  assert.throws(()=>sanitizedScannerMetadata(changed.evidence.scanner));
});
test('qualification selects the immutable artifact from the exact successful source/run/attempt',()=>{assert.equal(assess(runFixture()).artifactId,9);});
test('qualification rejects wrong repository, workflow, source, branch, event, status, conclusion and stale runs',()=>{for(const change of [f=>f.run.repository.id++,f=>f.run.head_repository.id++,f=>f.run.path='.github/workflows/other.yml',f=>f.run.head_sha='d'.repeat(40),f=>f.run.head_branch='other',f=>f.run.event='pull_request',f=>f.run.status='in_progress',f=>f.run.conclusion='failure',f=>f.run.created_at=new Date(now-86400001).toISOString()]){const f=runFixture();change(f);assert.throws(()=>assess(f));}});
test('qualification rejects every unsuccessful, skipped, missing, duplicate or previous-attempt required job',()=>{for(let i=0;i<3;i++)for(const change of [j=>j.conclusion='failure',j=>j.conclusion='skipped',j=>j.status='in_progress',j=>j.run_attempt=1,j=>j.run_id=41]){const f=runFixture();change(f.jobs.jobs[i]);assert.throws(()=>assess(f));}for(const change of [f=>f.jobs.jobs.pop(),f=>f.jobs.jobs[2]=clone(f.jobs.jobs[0])]){const f=runFixture();change(f);assert.throws(()=>assess(f));}});
test('qualification rejects expired, duplicate, foreign, wrong-attempt and unauthenticated artifacts',()=>{for(const change of [f=>f.artifacts.artifacts[0].expired=true,f=>f.artifacts.artifacts[0].name='zevyrn-v1.2.4-qualified-42-1',f=>f.artifacts.artifacts[0].digest='invalid',f=>f.artifacts.artifacts[0].workflow_run.head_sha='d'.repeat(40),f=>f.artifacts.artifacts[0].workflow_run.repository_id++,f=>f.artifacts.artifacts[0].created_at=new Date(now-86400000).toISOString(),f=>{f.artifacts.artifacts.push(clone(f.artifacts.artifacts[0]));f.artifacts.total_count++;}]){const f=runFixture();change(f);assert.throws(()=>assess(f));}});
function evidenceFixture(){const identity={version:'1.2.4',sourceCommit:source,sourceTree:tree,archiveSHA256:'c'.repeat(64),indexDigest:sha,assetsSHA256:'d'.repeat(64),configDigest:sha,diffIDs:[sha]};const context={purpose:'release',pullRequest:null,qualityEvent:'push',qualityBranch:'main',runId:42,runAttempt:2,sourceCommit:source,sourceTree:tree,startedAt:now-600000};const evidence={browser:{...context,archiveSHA256:identity.archiveSHA256,indexDigest:sha,assetsSHA256:identity.assetsSHA256,suites:suites.map(name=>({name,conclusion:'success'}))},health:{archiveSHA256:identity.archiveSHA256,indexDigest:sha,passed:true,checks:['image-config-and-rootfs','container-hardening','health','nginx-config','headers','assets','no-build-tools','graceful-stop']},runtime:{blocked:false,blockingVulnerabilities:0,secrets:0,results:[]},builder:{blocked:false,blockingVulnerabilities:0,secrets:0,approvedHighCount:0,rawBlockingVulnerabilities:0,unapprovedHighCount:0,advisoryHighCount:0,results:[{type:'alpine',vulnerabilities:[],secrets:[]}]},builderIdentity:{sourceCommit:source,sourceTree:tree,imageID:sha,archiveSHA256:"f".repeat(64)},npm:{blocked:false,counts:{high:0,critical:0}},scanner:{Version:'0.76.0',VulnerabilityDB:{Version:2,UpdatedAt:new Date(now-600000).toISOString(),DownloadedAt:new Date(now).toISOString(),NextUpdate:new Date(now+86400000).toISOString()}},sbom:{bomFormat:'CycloneDX',metadata:{component:{properties:[{name:'aquasecurity:trivy:ImageID',value:sha},{name:'aquasecurity:trivy:DiffID',value:sha}]}},components:[{name:'nginx'}]},scanIdentity:{...identity,scanArchiveSHA256:'e'.repeat(64),runtimeImageID:sha,sbomImageID:sha,scanners:['vuln','secret'],imageConfigScanners:['secret']}};return {identity,context,evidence};}
const evidenceCheck=f=>validateEvidence(f.identity,f.evidence,f.context);
test('qualification evidence accepts exact archive/source/assets with all required results',()=>{evidenceCheck(evidenceFixture());});
test('release acceptance allows zero through three exact authorized remaining HIGH findings',()=>{
  const policy=JSON.parse(readFileSync(new URL('../scripts/ci-builder-exceptions.json',import.meta.url)));
  for(let count=0;count<=3;count++) {
    const f=evidenceFixture(),vulnerabilities=policy.exceptions.slice(0,count).map(e=>({id:e.cve,package:e.package,installed:e.version,path:e.path,severity:'HIGH',exception:{rationale:e.rationale,reviewReference:e.reviewReference}}));
    f.evidence.builder={...f.evidence.builder,approvedHighCount:count,rawBlockingVulnerabilities:count,advisoryHighCount:count,results:[{type:'node-pkg',vulnerabilities,secrets:[]}]};
    evidenceCheck(f);
    if(count) {f.evidence.builder.results[0].vulnerabilities[0].path='other/package.json';assert.throws(()=>evidenceCheck(f));}
  }
});
test('qualification evidence rejects mismatched archives, source, assets, failed browser/runtime, missing SBOM and unsafe scans',()=>{for(const change of [f=>f.evidence.browser.archiveSHA256='e'.repeat(64),f=>f.evidence.browser.sourceTree='e'.repeat(40),f=>f.evidence.browser.assetsSHA256='e'.repeat(64),f=>f.evidence.browser.suites[0].conclusion='failure',f=>f.evidence.browser.suites.pop(),f=>f.evidence.health.passed=false,f=>f.evidence.health.checks.pop(),f=>f.evidence.runtime.blocked=true,f=>f.evidence.builder.secrets=1,f=>f.evidence.builder.unapprovedHighCount=1,f=>f.evidence.builderIdentity.sourceCommit=tree,f=>f.context.startedAt=null,f=>f.evidence.runtime.results=[{vulnerabilities:[{id:'CVE-2026-107891',severity:'MEDIUM'}]}],f=>delete f.evidence.sbom,f=>delete f.evidence.scanner.VulnerabilityDB,f=>f.evidence.scanner.Version='other',f=>f.evidence.scanner.VulnerabilityDB.DownloadedAt=new Date(now-86400000).toISOString()]){const f=evidenceFixture();change(f);assert.throws(()=>evidenceCheck(f));}});
test('derived Docker image must preserve exact rootfs and execution configuration',()=>{const identity={sourceCommit:source,configDigest:sha,config:config(),diffIDs:[sha]},image={Id:sha,Os:'linux',Architecture:'amd64',Config:clone(identity.config.config),RootFS:{Layers:[sha]}};verifyLoaded(identity,image);for(const change of [i=>i.RootFS.Layers=[sha256Other()],i=>i.Config.Env.push('UNEXPECTED=1'),i=>i.Config.User='0']){const i=clone(image);change(i);assert.throws(()=>verifyLoaded(identity,i));}});
function sha256Other(){return 'sha256:'+'d'.repeat(64);}
function mainReleaseFixture(){
  const f=runFixture();Object.assign(f.run,{path:'.github/workflows/quality-security.yml',event:'push',workflow_id:71});f.run.head_repository.full_name=repository;
  f.jobs={total_count:2,jobs:['quality-image','browser'].map((name,id)=>({id,name,run_id:42,run_attempt:2,status:'completed',conclusion:'success'}))};
  f.artifacts={total_count:3,artifacts:['runtime','builder','browser'].map((role,index)=>({...clone(f.artifacts.artifacts[0]),id:9+index,name:`quality-${role}-42-2`}))};
  f.workflow={id:71,path:'.github/workflows/quality-security.yml',state:'active'};f.sourceInfo={sha:source,tree:{sha:tree}};
  f.check=(refresh=false)=>authenticateMainQuality(f.run,f.jobs,f.artifacts,f.workflow,f.sourceInfo,source,now,refresh);return f;
}
function releaseEntryFixture(){
  return {GITHUB_REPOSITORY:repository,GITHUB_SHA:source,GITHUB_WORKFLOW_SHA:source,GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_REF:'refs/heads/main',GITHUB_WORKFLOW_REF:`${repository}/.github/workflows/release.yml@refs/heads/main`,GITHUB_RUN_ID:'90',GITHUB_RUN_ATTEMPT:'1',LIVE_PUBLICATION_ENABLED:'false'};
}
test('combined release authenticates exact main workflow/source/tree/run/attempt and all three artifact identities',()=>{
  const f=mainReleaseFixture(),selected=f.check();assert.equal(selected.sourceTree,tree);assert.equal(selected.workflowRevision,source);assert.equal(selected.artifacts.builder.id,10);
  for(const change of [x=>x.run.repository.id++,x=>x.run.repository.full_name='other/repo',x=>x.run.head_repository.id++,x=>x.run.head_repository.full_name='other/repo',x=>x.run.path='.github/workflows/other.yml',x=>x.run.workflow_id++,x=>x.workflow.state='disabled_manually',x=>x.sourceInfo.sha=tree,x=>x.sourceInfo.tree.sha='bad',x=>x.run.head_sha=tree,x=>x.run.head_branch='feature',x=>x.run.event='pull_request',x=>x.run.event='schedule',x=>x.run.status='in_progress',x=>x.run.conclusion='failure',x=>x.run.run_attempt++,x=>x.run.run_started_at=new Date(now-86400001).toISOString()]){
    const x=mainReleaseFixture();change(x);assert.throws(()=>x.check());
  }
});
test('main artifact selection rejects missing builder, duplicate identities, stale attempts, substituted IDs and expired coverage',()=>{
  const changes=[x=>x.artifacts.artifacts.splice(1,1),x=>x.artifacts.artifacts[1].id=9,x=>x.artifacts.artifacts[1].id=null,x=>x.artifacts.artifacts[1].name='quality-builder-42-1',x=>x.artifacts.artifacts[1].expired=true,x=>x.artifacts.artifacts[1].digest='bad',x=>x.artifacts.artifacts[1].workflow_run.id++,x=>x.artifacts.artifacts[1].workflow_run.head_sha=tree,x=>x.artifacts.artifacts[1].workflow_run.repository_id++,x=>x.artifacts.artifacts[1].workflow_run.head_repository_id++,x=>x.artifacts.artifacts[1].created_at=new Date(now-3600000).toISOString(),x=>x.artifacts.artifacts.push(clone(x.artifacts.artifacts[1]))];
  for(const change of changes){const x=mainReleaseFixture();change(x);x.artifacts.total_count=x.artifacts.artifacts.length;assert.throws(()=>x.check());}
});
test('main evidence rejects failed/cancelled/skipped/incomplete jobs, including previous attempts',()=>{
  for(const name of ['quality-image','browser'])for(const change of [j=>j.status='in_progress',j=>j.conclusion='failure',j=>j.conclusion='cancelled',j=>j.conclusion='skipped',j=>j.run_attempt--,j=>j.run_id--]){
    const x=mainReleaseFixture();change(x.jobs.jobs.find(j=>j.name===name));assert.throws(()=>x.check());
  }
  const queued=mainReleaseFixture();queued.run.created_at=new Date(now-86400001).toISOString();assert.throws(()=>queued.check(),/expired/);
});
test('explicit main manual quality refresh requires separate successful push-CI validation and never accepts a side branch',()=>{
  const f=mainReleaseFixture();f.run.event='workflow_dispatch';assert.throws(()=>f.check());assert.equal(f.check(true).event,'workflow_dispatch');
  // The unchanged push prerequisite rejects dispatch, and selectUpstream applies it separately.
  assert.throws(()=>validateQuality(f.run,f.jobs,source));f.run.head_branch='feature';assert.throws(()=>f.check(true));
});
test('run resolution pins newest exact-source main push run without falling back past a newer failure',()=>{
  const f=mainReleaseFixture(),older={...f.run,id:41,created_at:new Date(now-1200000).toISOString()},latest={...f.run,conclusion:'failure'};
  const runs={total_count:2,workflow_runs:[older,latest]};assert.equal(selectQualityRun(runs,source),42);
  assert.throws(()=>authenticateMainQuality(latest,f.jobs,f.artifacts,f.workflow,f.sourceInfo,source,now));
  assert.throws(()=>selectQualityRun({...runs,total_count:101},source));assert.throws(()=>selectQualityRun(runs,tree));
});
// The API-driven entry point below is also called by the real combined-resolve CLI.
function resolverRun(id,event,created=now-600000){
  const f=mainReleaseFixture();Object.assign(f.run,{id,event,created_at:new Date(created).toISOString(),run_started_at:new Date(created).toISOString()});
  for(const j of f.jobs.jobs)j.run_id=id;
  for(const [i,a] of f.artifacts.artifacts.entries()){a.id=id*10+i;a.name=`quality-${['runtime','builder','browser'][i]}-${id}-2`;a.workflow_run.id=id;}
  return f;
}
function resolverFixture(){
  const f={push:resolverRun(42,'push'),refresh:resolverRun(43,'workflow_dispatch',now-60000),entry:{sourceCommit:source,sourceTree:tree},calls:[]};
  f.list=[f.push.run,f.refresh.run];f.records=new Map([[42,f.push],[43,f.refresh]]);
  f.read=path=>{
    f.calls.push(path);const query=`actions/workflows/quality-security.yml/runs?branch=main&head_sha=${source}&per_page=100&page=`;
    if(path.startsWith(query)){const start=(Number(path.slice(query.length))-1)*100;return clone({total_count:f.list.length,workflow_runs:f.list.slice(start,start+100)});}
    if(path==='actions/workflows/quality-security.yml')return clone(f.push.workflow);
    if(path===`git/commits/${source}`)return clone(f.push.sourceInfo);
    const m=path.match(/^actions\/runs\/(\d+)(.*)$/);assert(m,'Unexpected API request: '+path);const record=f.records.get(Number(m[1]));assert(record,'Unexpected run');
    if(m[2]==='')return clone(record.run);
    if(m[2]===`/attempts/${record.run.run_attempt}/jobs?per_page=100`)return clone(record.jobs);
    assert.equal(m[2],'/artifacts?per_page=100');return clone(record.artifacts);
  };
  f.check=id=>resolveQualitySelection(f.entry,id,f.read,now);return f;
}
test('automatic resolver accepts fresh push and expired push with a fresh exact-main manual refresh',async()=>{
  const push=resolverFixture();push.list=[push.push.run];assert.equal((await push.check()).runId,42);
  const f=resolverFixture();f.push.run.created_at=new Date(now-86400001).toISOString();f.push.run.run_started_at=f.push.run.created_at;
  const s=await f.check();assert.equal(s.runId,43);assert.equal(s.event,'workflow_dispatch');assert.equal(s.sourceCIRun,42);assert.equal(s.sourceCIAttempt,2);
});
test('automatic resolver orders original creation time and run ID, never update or upload time',async()=>{
  const f=resolverFixture();f.push.run.updated_at=new Date(now).toISOString();f.push.run.run_started_at=new Date(now-1000).toISOString();assert.equal((await f.check()).runId,43);
  f.push.run.created_at=f.refresh.run.created_at;assert.equal((await f.check()).runId,43);f.list.reverse();assert.equal((await f.check()).runId,43);
  const third=resolverRun(44,'workflow_dispatch',Date.parse(f.refresh.run.created_at));f.records.set(44,third);f.list.push(third.run);assert.equal((await f.check()).runId,44);
});
test('automatic resolver excludes wrong-source, feature, unrelated workflow, PR and scheduled evidence',async()=>{
  for(const change of [r=>r.head_sha=tree,r=>r.head_branch='feature',r=>r.path='.github/workflows/untrusted.yml',r=>r.event='pull_request',r=>r.event='schedule']){
    const f=resolverFixture();f.push.run.created_at=new Date(now-86400001).toISOString();f.push.run.run_started_at=f.push.run.created_at;change(f.refresh.run);
    await assert.rejects(f.check(),/expired/);assert(!f.calls.includes('actions/runs/43'));
  }
});
test('automatic resolver rejects tree, workflow, repository and run substitutions without fallback',async()=>{
  for(const change of [f=>f.entry.sourceTree=source,f=>f.push.sourceInfo.tree.sha=source,f=>f.refresh.run.repository.id++,f=>f.refresh.run.repository.full_name='foreign/repo',f=>f.refresh.run.head_repository.id++,f=>f.refresh.run.head_repository.full_name='foreign/repo',f=>f.refresh.run.workflow_id++,f=>f.push.workflow.state='disabled_manually']){
    const f=resolverFixture();change(f);await assert.rejects(f.check());assert(!f.calls.includes('actions/runs/42'));
  }
  const f=resolverFixture(),read=f.read;await assert.rejects(resolveQualitySelection(f.entry,undefined,path=>{const r=read(path);if(path==='actions/runs/43')r.id=42;return r;},now),/run ID changed/);
});
test('automatic resolver rejects newest failed or incomplete workflows and unsuccessful required jobs',async()=>{
  const changes=[f=>f.refresh.run.status='in_progress',f=>f.refresh.run.conclusion='failure',f=>f.refresh.run.conclusion='cancelled',f=>f.refresh.run.conclusion=null,
    ...['quality-image','browser'].flatMap(name=>['failure','cancelled','skipped',null].map(outcome=>f=>f.refresh.jobs.jobs.find(j=>j.name===name).conclusion=outcome)),
    f=>f.refresh.jobs.jobs[0].status='in_progress',f=>f.refresh.jobs.jobs[0].run_attempt--,f=>f.refresh.jobs.jobs[0].run_id++,f=>f.refresh.jobs.jobs.pop()];
  for(const change of changes){const f=resolverFixture();change(f);await assert.rejects(f.check());assert(!f.calls.includes('actions/runs/42'));}
});
test('automatic resolver rejects expired push/manual evidence and expired reruns with new uploads',async()=>{
  const f=resolverFixture();for(const [i,r] of [f.push,f.refresh].entries())r.run.created_at=new Date(now-86410000+i*1000).toISOString();
  f.refresh.run.run_attempt=3;f.refresh.run.run_started_at=new Date(now-1000).toISOString();for(const j of f.refresh.jobs.jobs)j.run_attempt=3;
  for(const a of f.refresh.artifacts.artifacts){a.name=a.name.replace('-43-2','-43-3');a.created_at=new Date(now).toISOString();}
  await assert.rejects(f.check(),/expired/);assert(!f.calls.includes('actions/runs/42'));
  const push=resolverFixture();push.list=[push.push.run];push.push.run.created_at=new Date(now-86400001).toISOString();await assert.rejects(push.check(),/expired/);
});
test('automatic resolver rejects missing, substituted, wrong-attempt and malformed artifacts',async()=>{
  for(const change of [f=>f.refresh.artifacts.artifacts.splice(1,1),f=>f.refresh.artifacts.artifacts[1].id=f.refresh.artifacts.artifacts[0].id,f=>f.refresh.artifacts.artifacts[0].digest='bad',f=>f.refresh.artifacts.artifacts[0].workflow_run.id++,f=>f.refresh.artifacts.artifacts[1].name='quality-builder-43-1',f=>f.refresh.artifacts.artifacts[0].workflow_run.head_sha=tree,f=>f.refresh.artifacts.artifacts[0].expired=true,f=>f.refresh.run.run_attempt++,f=>f.refresh.artifacts.artifacts[0].created_at=new Date(now-86400000).toISOString()]){
    const f=resolverFixture();change(f);f.refresh.artifacts.total_count=f.refresh.artifacts.artifacts.length;await assert.rejects(f.check());assert(!f.calls.includes('actions/runs/42'));
  }
});
test('automatic resolver paginates all events and rejects gaps, duplicate IDs and unstable counts',async()=>{
  const f=resolverFixture(),unrelated=Array.from({length:99},(_,i)=>({...f.refresh.run,id:1000+i,event:'schedule'}));f.list=[...unrelated,f.push.run,f.refresh.run];
  assert.equal((await f.check()).runId,43);assert(f.calls.some(p=>p.endsWith('page=2')));assert(f.calls.every(p=>!p.includes('&event=')));
  for(const corrupt of [r=>r.workflow_runs.pop(),r=>r.workflow_runs[1]=r.workflow_runs[0],r=>r.total_count++,r=>r.total_count=1001]){
    const x=resolverFixture(),read=x.read;await assert.rejects(resolveQualitySelection(x.entry,undefined,path=>{const r=read(path);if(path.includes('/runs?'))corrupt(r);return r;},now),/listing/);
  }
  const x=resolverFixture();x.list=[...unrelated,x.push.run,x.refresh.run];const read=x.read;await assert.rejects(resolveQualitySelection(x.entry,undefined,path=>{const r=read(path);if(path.endsWith('page=2'))r.total_count++;return r;},now),/changed during pagination/);
});
test('automatic resolver fails actionably without evidence and preserves explicit recovery and push CI',async()=>{
  const none=resolverFixture();none.list=[];await assert.rejects(none.check(),/explicitly refresh quality on the approved main source/);
  const noPush=resolverFixture();noPush.list=[noPush.refresh.run];await assert.rejects(noPush.check(),/main push quality run/);
  const f=resolverFixture();assert.equal((await f.check(42)).runId,42);assert.equal((await f.check(43)).runId,43);await assert.rejects(f.check(NaN));
  const bad=resolverFixture();bad.push.run.conclusion='failure';await assert.rejects(bad.check(43));
  const changed=resolverFixture(),read=changed.read;await assert.rejects(resolveQualitySelection(changed.entry,undefined,path=>{const r=read(path);if(path.includes('/runs?'))r.workflow_runs.find(r=>r.id===43).run_attempt++;return r;},now),/listing identity changed/);
});

test('combined-resolve uses the tested automatic entry point and current API selection identity',()=>{
  const implementation=readFileSync(new URL('../scripts/release-integrity.mjs',import.meta.url),'utf8');
  const cli=implementation.slice(implementation.indexOf('async function combinedResolve('),implementation.indexOf('async function combinedFetch('));
  assert(cli.includes('resolveQualitySelection(entry,requested)'));assert(!cli.includes('&event=push'));
  assert(implementation.includes("publicReleaseErrors.add('No exact-source main quality evidence; explicitly refresh quality on the approved main source')"));
});

test('read-only dispatch cannot request publication; tag publication requires the literal migration activation',()=>{
  const env=releaseEntryFixture();assert.equal(combinedEntry(env,source,tree,true).publish,false);
  assert.equal(combinedEntry({...env,LIVE_PUBLICATION_ENABLED:'true'},source,tree,true).publish,false);
  const tag={...env,GITHUB_EVENT_NAME:'push',GITHUB_REF:'refs/tags/v'+version,GITHUB_WORKFLOW_REF:`${repository}/.github/workflows/release.yml@refs/tags/v${version}`};
  assert.throws(()=>combinedEntry(tag,source,tree,true),/disabled/);assert.equal(combinedEntry({...tag,LIVE_PUBLICATION_ENABLED:'true'},source,tree,true).publish,true);
  const recovery={...tag,GITHUB_EVENT_NAME:'workflow_dispatch',RELEASE_OPERATION:'release'};
  assert.throws(()=>combinedEntry(recovery,source,tree,true),/disabled/);
  assert.equal(combinedEntry({...recovery,LIVE_PUBLICATION_ENABLED:'true'},source,tree,true).publish,true);
  assert.throws(()=>combinedEntry({...recovery,RELEASE_OPERATION:'verify',LIVE_PUBLICATION_ENABLED:'true'},source,tree,true));
  assert.throws(()=>combinedEntry({...env,RELEASE_OPERATION:'release',LIVE_PUBLICATION_ENABLED:'true'},source,tree,true));
  for(const changes of [{GITHUB_REPOSITORY:'other/repo'},{GITHUB_WORKFLOW_SHA:tree},{GITHUB_SHA:tree},{GITHUB_WORKFLOW_REF:env.GITHUB_WORKFLOW_REF.replace('release.yml','other.yml')},{GITHUB_EVENT_NAME:'pull_request'},{GITHUB_REF:'refs/heads/feature'},{GITHUB_RUN_ATTEMPT:'0'}])assert.throws(()=>combinedEntry({...env,...changes},source,tree,true));
  assert.throws(()=>combinedEntry(env,source,tree,false));assert.throws(()=>combinedEntry(env,source,'bad',true));
});
test('release freshness never resets main evidence age and expires during owner approval',()=>{
  const scanner=evidenceFixture().evidence.scanner,start=new Date(now-600000).toISOString();releaseFreshness(start,scanner,now,true);
  assert.throws(()=>releaseFreshness(new Date(now-86400001).toISOString(),scanner,now),/expired/);
  assert.throws(()=>releaseFreshness(start,scanner,now+3600001,true),/freshness/);
  for(const change of [s=>s.VulnerabilityDB.DownloadedAt=new Date(now-1200000).toISOString(),s=>s.VulnerabilityDB.NextUpdate=new Date(now).toISOString(),s=>s.VulnerabilityDB.UpdatedAt=new Date(now+3600000).toISOString(),s=>s.Version='new']){
    const s=clone(scanner);change(s);assert.throws(()=>releaseFreshness(start,s,now));
  }
});
test('combined in-progress run accepts only successful read-only jobs from its own current attempt',()=>{
  const entry={...combinedEntry(releaseEntryFixture(),source,tree,true),workflowId:81},info={...mainReleaseFixture().run,id:90,run_attempt:1,path:'.github/workflows/release.yml',workflow_id:81,event:'workflow_dispatch',status:'in_progress',conclusion:null};
  const jobs={total_count:2,jobs:['resolve','qualify'].map(name=>({name,run_id:90,run_attempt:1,status:'completed',conclusion:'success'}))};
  validateCombinedPhase(info,jobs,entry);
  for(const event of ['push','workflow_dispatch']){
    const live={...entry,publish:true,event,operation:'release',ref:'refs/tags/v'+version};
    validateCombinedPhase({...info,event,head_branch:'v'+version},jobs,live);
  }
  for(const outcome of ['failure','cancelled','skipped',null])for(const name of ['resolve','qualify']){const j=clone(jobs);j.jobs.find(j=>j.name===name).conclusion=outcome;assert.throws(()=>validateCombinedPhase(info,j,entry));}
  for(const change of [j=>j.jobs.pop(),j=>j.jobs[1].run_attempt++,j=>j.jobs[1].run_id++,j=>j.jobs[1].name='publish']){const j=clone(jobs);change(j);j.total_count=j.jobs.length;assert.throws(()=>validateCombinedPhase(info,j,entry));}
  for(const change of [r=>r.run_attempt++,r=>r.workflow_id++,r=>r.head_sha=tree,r=>r.conclusion='cancelled']){const r=clone(info);change(r);assert.throws(()=>validateCombinedPhase(r,jobs,entry));}
});
test('separate verification receipt cannot relabel original quality evidence or become promotable',()=>{
  const selection=mainReleaseFixture().check(),entry={...combinedEntry(releaseEntryFixture(),source,tree,true),startedAt:new Date(now-100000).toISOString()},identity={...evidenceFixture().identity,version},files={'runtime/quality.json':'a'.repeat(64)},scanner=evidenceFixture().evidence.scanner;
  const receipt={schemaVersion:1,version,purpose:'verification',promotionEligible:false,entry,upstream:selection,qualifiedAt:now,archiveSHA256:identity.archiveSHA256,indexDigest:identity.indexDigest,files};
  validateReleaseReceipt(receipt,entry,selection,identity,files,scanner,now);
  for(const change of [r=>r.promotionEligible=true,r=>r.purpose='release',r=>r.upstream.sourceTree=source,r=>r.upstream.workflowRevision=tree,r=>r.upstream.artifacts.builder.id++,r=>r.archiveSHA256='f'.repeat(64),r=>r.indexDigest=sha256Other(),r=>r.files['runtime/quality.json']='e'.repeat(64),r=>r.entry.runAttempt++]){
    const r=clone(receipt);change(r);assert.throws(()=>validateReleaseReceipt(r,entry,selection,identity,files,scanner,now));
  }
  const oldSelection={...selection,createdAt:new Date(now-86400001).toISOString()};assert.throws(()=>validateReleaseReceipt({...receipt,upstream:oldSelection},entry,oldSelection,identity,files,scanner,now),/expired/);
  const live={...combinedEntry({...releaseEntryFixture(),GITHUB_REF:'refs/tags/v'+version,GITHUB_WORKFLOW_REF:`${repository}/.github/workflows/release.yml@refs/tags/v${version}`,RELEASE_OPERATION:'release',LIVE_PUBLICATION_ENABLED:'true'},source,tree,true),startedAt:entry.startedAt},release={...receipt,purpose:'release',promotionEligible:true,entry:live};validateReleaseReceipt(release,live,selection,identity,files,scanner,now);
  assert.throws(()=>validateReleaseReceipt(release,live,selection,identity,files,scanner,now+86400001));
});
test('builder reference binds config, OCI/archive, source/tree, run/attempt and exact artifact ID/checksum',()=>{
  const selection=mainReleaseFixture().check(),identity={sourceCommit:source,sourceTree:tree,runId:42,runAttempt:2,configDigest:sha,indexDigest:sha,archiveSHA256:'c'.repeat(64)},reference={identity:clone(identity),artifact:clone(selection.artifacts.builder)},summary={imageID:sha};
  validateBuilderBinding(identity,reference,selection,summary);
  for(const change of [r=>r.artifact.id++,r=>r.artifact.digest=sha256Other(),r=>r.identity.archiveSHA256='e'.repeat(64),r=>r.identity.configDigest=sha256Other()]){const r=clone(reference);change(r);assert.throws(()=>validateBuilderBinding(identity,r,selection,summary));}
  for(const change of [i=>i.sourceCommit=tree,i=>i.sourceTree=source,i=>i.runId++,i=>i.runAttempt++]){const i=clone(identity);change(i);assert.throws(()=>validateBuilderBinding(i,{...reference,identity:i},selection,summary));}
  assert.throws(()=>validateBuilderBinding(identity,reference,selection,{imageID:sha256Other()}));
});
test('existing version collision always stops, including when a different digest might replace it',()=>{
  validateVersionCollision({Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:['1.2.2']});
  assert.throws(()=>validateVersionCollision({Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:[version]}),/already exists/);
});
function builderGraphFixture(change=()=>{},options={}){
  const layers=options.layers??[Buffer.from('builder filesystem fixture')],layer=layers[0],c={os:'linux',architecture:'amd64',config:{User:'',Env:['NODE_VERSION=24.22.1']},rootfs:{type:'layers',diff_ids:layers.map(bytes=>'sha256:'+hash(bytes))}};change(c);
  const members=new Map(),store=(bytes,mediaType)=>{bytes=Buffer.isBuffer(bytes)?bytes:Buffer.from(JSON.stringify(bytes));const descriptor={mediaType,digest:'sha256:'+hash(bytes),size:bytes.length};members.set('blobs/sha256/'+descriptor.digest.slice(7),bytes);return descriptor;};
  const m={schemaVersion:2,mediaType:mt,config:store(c,ct),layers:layers.map(bytes=>store(gzipSync(bytes),'application/vnd.oci.image.layer.v1.tar+gzip'))};
  let descriptor={...store(m,mt),platform:{os:'linux',architecture:'amd64'}};if(options.wrapped)descriptor=store({schemaVersion:2,mediaType:it,manifests:[descriptor]},it);
  members.set('index.json',Buffer.from(JSON.stringify({schemaVersion:2,manifests:[descriptor]})));members.set('oci-layout',Buffer.from('{"imageLayoutVersion":"1.0.0"}'));
  return {members,config:c,layer,layers,check:()=>inspectBuilderGraph(name=>members.get(name),[...members.keys()])};
}
test('builder OCI verification authenticates actual config and decompressed layers without relaxing runtime rules',()=>{
  const f=builderGraphFixture(),identity=f.check();assert.equal(identity.config.config.User,'');assert.throws(()=>validateConfig(identity.config,source));
  for(const change of [c=>c.architecture='arm64',c=>c.os='windows',c=>c.rootfs.diff_ids=[sha]])assert.throws(()=>builderGraphFixture(change).check());
  const corrupt=builderGraphFixture();corrupt.members.set('blobs/sha256/'+corrupt.check().configDigest.slice(7),Buffer.from('{}'));assert.throws(corrupt.check);
  const orphan=builderGraphFixture();orphan.members.set('blobs/sha256/'+'f'.repeat(64),Buffer.from('extra'));assert.throws(orphan.check);
});
function builderDockerFixture(f,compressed=false,configBytes=Buffer.from(JSON.stringify(f.config))){
  const identity=f.check(),names=f.layers.map((_,i)=>'layer-'+i+'.tar');
  const files=new Map([['manifest.json',Buffer.from(JSON.stringify([{Config:'config.json',Layers:names,RepoTags:null}]))],['config.json',configBytes],...names.map((name,i)=>[name,compressed?gzipSync(f.layers[i]):f.layers[i]])]);
  return {identity,files,check:()=>inspectDockerGraph(name=>files.get(name),[...files.keys()],identity,'builder')};
}
test('canonical flat and Buildx-wrapped builder OCI preserve config/index identity and ordered DiffIDs (synthetic archives)',()=>{
  for(const wrapped of [false,true])for(const compressed of [false,true]){
    const f=builderGraphFixture(()=>{},{wrapped,layers:[Buffer.from('base layer'),Buffer.from('application layer')]}),d=builderDockerFixture(f,compressed),i=d.identity;
    assert.equal(i.indexDigest,'sha256:'+hash(f.members.get('index.json')));assert.equal(d.check(),i.configDigest);
    const loaded={Id:i.configDigest,Os:'linux',Architecture:'amd64',RootFS:{Layers:i.diffIDs},Config:{...f.config.config,OnBuild:null,Labels:null}};
    verifyBuilderLoaded(i,loaded);
    for(const change of [x=>x.Id=sha,x=>x.Architecture='arm64',x=>x.Os='windows',x=>x.RootFS.Layers=[...i.diffIDs].reverse(),x=>x.Config.Env=['changed']]){const x=clone(loaded);change(x);assert.throws(()=>verifyBuilderLoaded(i,x));}
  }
});
test('configuration reserialization remains rejected even for semantically identical JSON; diagnostics contain only digests',()=>{
  const f=builderGraphFixture(),pretty=Buffer.from(JSON.stringify(f.config,null,2)),d=builderDockerFixture(f,false,pretty);assert.deepEqual(JSON.parse(pretty),f.config);assert.notEqual(hash(pretty),d.identity.configDigest.slice(7));
  let failure;assert.throws(d.check,error=>{failure=error;return diagnosticCode(error)==='BUILDER_CONFIG_DIGEST_MISMATCH';});
  assert.deepEqual(builderDiagnostic(failure,'scan-archive'),{schemaVersion:1,promotionEligible:false,stage:'builder-scan-archive',result:'failure',code:'BUILDER_CONFIG_DIGEST_MISMATCH',category:'configuration-digest',expectedDigest:d.identity.configDigest,observedDigest:'sha256:'+hash(pretty)});
  const original='sha256:c5aad5839dadeaab0ff80be03768bb1b96d93beecb52551fd002ddb6d4434961',converted='sha256:187aba7563db19871e734a2c3618de72698046720c5caf97a7be3109bf732ee3';
  assert.throws(()=>verifyBuilderLoaded({...d.identity,configDigest:original},{Id:converted}),error=>diagnosticCode(error)==='BUILDER_CONFIG_DIGEST_MISMATCH');
  assert.throws(()=>verifyBuilderLoaded(d.identity,{Id:'TOKEN=fixture-secret'}),error=>{assert.equal(builderDiagnostic(error,'loaded-image').observedDigest,null);assert(!JSON.stringify(builderDiagnostic(error,'loaded-image')).includes('fixture-secret'));return true;});
  assert(!JSON.stringify(builderDiagnostic(Object.assign(new Error('TOKEN=fixture-secret'),{code:'spoof'}),'oci-export')).includes('fixture-secret'));
});
test('builder conversion rejects substituted config bytes, changed/reordered layers and false platform descriptors',()=>{
  for(const mutate of [d=>d.files.set('config.json',Buffer.from('{}')),d=>d.files.set('layer-0.tar',Buffer.from('altered')),d=>d.files.set('manifest.json',Buffer.from(JSON.stringify([{Config:'config.json',Layers:['layer-1.tar','layer-0.tar']}]))),d=>d.files.delete('config.json')]){
    const d=builderDockerFixture(builderGraphFixture(()=>{},{layers:[Buffer.from('one'),Buffer.from('two')]}));mutate(d);assert.throws(d.check);
  }
  const wrong=builderGraphFixture(),index=JSON.parse(wrong.members.get('index.json'));index.manifests[0].platform.architecture='arm64';wrong.members.set('index.json',Buffer.from(JSON.stringify(index)));assert.throws(wrong.check);
  const malformed=builderGraphFixture(),broken=JSON.parse(malformed.members.get('index.json'));broken.manifests=[];malformed.members.set('index.json',Buffer.from(JSON.stringify(broken)));assert.throws(malformed.check);
  for(const mediaType of [null,false,'','unsupported']){const f=builderGraphFixture(),index=JSON.parse(f.members.get('index.json'));index.mediaType=mediaType;f.members.set('index.json',Buffer.from(JSON.stringify(index)));assert.throws(f.check);}
});
test('main builder retention command verifies actual OCI against the exact original scanned Docker-save bytes',{skip:!existsSync('.github/workflows/quality-security.yml')&&'Requires a Git source checkout'},async()=>{
  const root=mkdtempSync(join(tmpdir(),'zevyrn-retain-builder-')),members=join(root,'members'),retained=join(root,'retained'),docker=join(root,'docker');for(const dir of [members,retained,docker])mkdirSync(dir);
  const f=builderGraphFixture();for(const [name,bytes] of f.members){const path=join(members,name);mkdirSync(join(path,'..'),{recursive:true});writeFileSync(path,bytes);}
  const archive=join(retained,'builder.oci.tar'),scan=join(root,'scan.tar');assert.equal(spawnSync('tar',['-cf',archive,'-C',members,...f.members.keys()],{encoding:'utf8'}).status,0);
  writeFileSync(join(docker,'config.json'),JSON.stringify(f.config));writeFileSync(join(docker,'layer.tar'),f.layer);writeFileSync(join(docker,'manifest.json'),JSON.stringify([{Config:'config.json',Layers:['layer.tar'],RepoTags:['zevyrn-ci-builder:latest']}]));
  assert.equal(spawnSync('tar',['-cf',scan,'-C',docker,'config.json','layer.tar','manifest.json'],{encoding:'utf8'}).status,0);
  const actualSource=spawnSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).stdout.trim(),event=join(root,'event.json');writeFileSync(event,JSON.stringify({repository:{id:repositoryId}}));
  const env={...process.env,QUALITY_SOURCE:actualSource,GITHUB_SHA:actualSource,GITHUB_REPOSITORY:repository,GITHUB_EVENT_NAME:'push',GITHUB_REF:'refs/heads/main',GITHUB_WORKFLOW_REF:`${repository}/.github/workflows/quality-security.yml@refs/heads/main`,GITHUB_RUN_ID:'42',GITHUB_RUN_ATTEMPT:'2',GITHUB_EVENT_PATH:event};
  const retain=()=>spawnSync(process.execPath,['scripts/release-integrity.mjs','retain-builder',archive,scan,retained],{env,encoding:'utf8'});
  assert.equal(retain().status,1);assert(!existsSync(join(retained,'quality.json')),'Missing authoritative evidence must fail before sealing');
  const inspected=spawnSync(process.execPath,['scripts/release-integrity.mjs','inspect-builder',archive,join(retained,'builder-identity.json')],{env,encoding:'utf8'});assert.equal(inspected.status,0,inspected.stderr);
  const authoritative=JSON.parse(readFileSync(join(retained,'builder-identity.json'))),loaded=join(root,'loaded.json'),diagnostic=join(root,'builder-diagnostic.json');
  for(const invalid of [{},{...authoritative,archiveSHA256:'e'.repeat(64)}]){writeFileSync(join(retained,'builder-identity.json'),JSON.stringify(invalid));const rejected=retain();assert.equal(rejected.status,1);assert.equal(rejected.stderr.trim(),'BUILDER_SCAN_ARCHIVE_INVALID');assert(!existsSync(join(retained,'quality.json')));}
  writeFileSync(join(retained,'builder-identity.json'),JSON.stringify(authoritative));
  writeFileSync(loaded,JSON.stringify([{Id:authoritative.configDigest,Os:'linux',Architecture:'amd64',RootFS:{Layers:authoritative.diffIDs},Config:f.config.config}]));
  const loadedCheck=()=>spawnSync(process.execPath,['scripts/release-integrity.mjs','builder-loaded',join(retained,'builder-identity.json'),loaded,diagnostic],{env,encoding:'utf8'});
  assert.equal(loadedCheck().status,0);assert.equal(JSON.parse(readFileSync(diagnostic)).result,'success');
  const result=spawnSync(process.execPath,['scripts/release-integrity.mjs','retain-builder',archive,scan,retained],{env,encoding:'utf8'});assert.equal(result.status,0,result.stderr);
  const identity=JSON.parse(readFileSync(join(retained,'builder-identity.json')));assert.equal(identity.scanArchiveSHA256,hash(readFileSync(scan)));
  const raw=join(root,'report.json');writeFileSync(raw,JSON.stringify({SchemaVersion:2,ArtifactType:'container_image',Metadata:{ImageID:identity.configDigest,DiffIDs:identity.diffIDs}}));
  const check=()=>spawnSync(process.execPath,['scripts/release-integrity.mjs','builder-scan-binding',join(retained,'builder-identity.json'),scan,raw],{encoding:'utf8'});
  assert.equal(check().status,0);writeFileSync(raw,JSON.stringify({SchemaVersion:2,ArtifactType:'container_image',Metadata:{ImageID:sha,DiffIDs:identity.diffIDs}}));assert.equal(check().status,1);
  writeFileSync(raw,JSON.stringify({SchemaVersion:2,ArtifactType:'container_image',Metadata:{ImageID:identity.configDigest,DiffIDs:identity.diffIDs}}));
  writeFileSync(scan,Buffer.from('changed scanned archive'));const checksumFailure=check();assert.equal(checksumFailure.status,1);assert.equal(checksumFailure.stderr.trim(),'BUILDER_SCAN_REPORT_INVALID');
  // Real CLI diagnostic path, but simulated inspection data; no Engine is used.
  writeFileSync(loaded,JSON.stringify([{Id:'TOKEN=fixture-secret'}]));const rejected=loadedCheck();assert.equal(rejected.status,1);assert(rejected.stderr.includes('BUILDER_CONFIG_DIGEST_MISMATCH'));assert(!rejected.stderr.includes('fixture-secret'));assert.equal(JSON.parse(readFileSync(diagnostic)).observedDigest,null);
  writeFileSync(loaded,JSON.stringify([{Id:authoritative.configDigest,Os:'linux',Architecture:'amd64',RootFS:{Layers:authoritative.diffIDs},Config:f.config.config}]));
  const missing=join(root,'missing-builder.json');const noEvidence=spawnSync(process.execPath,['scripts/release-integrity.mjs','builder-loaded',missing,loaded,diagnostic],{env,encoding:'utf8'});assert.equal(noEvidence.status,1);assert.equal(JSON.parse(readFileSync(diagnostic)).code,'BUILDER_LOADED_IDENTITY_INVALID');
});
test('fresh combined security rejects inconsistent HIGH counts and missing config-secret coverage',async()=>{
  const directory=mkdtempSync(join(tmpdir(),'zevyrn-combined-security-'));mkdirSync(join(directory,'builder'));
  const f=evidenceFixture();f.evidence.runtime.imageID=sha;f.evidence.runtime.results=[{type:'alpine',vulnerabilities:[],secrets:[]}];f.evidence.builder.imageID=sha;
  const write=()=>{for(const [name,value] of Object.entries({'runtime-scan.json':f.evidence.runtime,'builder-scan.json':f.evidence.builder,'release-scan-identity.json':f.evidence.scanIdentity,'builder/builder-identity.json':{configDigest:sha}}))writeFileSync(join(directory,name),JSON.stringify(value));};
  write();await combinedSecurity(directory,f.identity);
  const changes=[()=>f.evidence.builder.results[0].vulnerabilities.push({id:'CVE-2026-999999',severity:'HIGH'}),()=>f.evidence.builder.secrets=1,()=>f.evidence.runtime.imageID=sha256Other(),()=>f.evidence.scanIdentity.imageConfigScanners=[],()=>f.evidence.scanIdentity.scanners=['vuln'],()=>f.evidence.scanIdentity.runtimeImageID=sha256Other()];
  for(const change of changes){const before=clone(f);change();write();await assert.rejects(combinedSecurity(directory,f.identity));Object.assign(f,before);}
});
test('release ZIP transport and browser-only transfer preserve pre-extraction special-entry and checksum rejection',async()=>{
  const {yazl}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle');
  const plain=async entries=>{const zip=new yazl.ZipFile(),chunks=[];const done=new Promise(resolve=>{zip.outputStream.on('data',b=>chunks.push(b));zip.outputStream.on('end',()=>resolve(Buffer.concat(chunks)));});for(const [name,bytes] of Object.entries(entries))zip.addReadStream(Readable.from([bytes]),name,{mode:0o100644,forceDosTimestamp:true});zip.end();return done;};
  const content=Buffer.from('{"suites":[]}'),browser=await plain({'browser-results.json':content}),root=mkdtempSync(join(tmpdir(),'zevyrn-release-zip-'));
  await qualityZip(browser,'sha256:'+hash(browser),join(root,'browser'),{files:['browser-results.json']});assert.equal(readFileSync(join(root,'browser/browser-results.json'),'utf8'),content.toString());
  const transport=Buffer.from(JSON.stringify({schemaVersion:1,purpose:'quality',promotionEligible:false,files:{'release.json':hash(content)}})),bundle=await plain({'release.json':content,'transport.json':transport});
  await qualityZip(bundle,'sha256:'+hash(bundle),join(root,'release'),{manifest:'transport.json'});
  await assert.rejects(qualityZip(bundle,sha,join(root,'bad-checksum'),{manifest:'transport.json'}));assert(!existsSync(join(root,'bad-checksum')));
  const symlink=await artifactZip([{name:'builder.oci.tar',mode:0o120777}]);await assert.rejects(qualityZip(symlink,'sha256:'+hash(symlink),join(root,'symlink'),{manifest:'quality.json',builder:true}));assert(!existsSync(join(root,'symlink')));
  await assert.rejects(qualityZip(bundle,'sha256:'+hash(bundle),join(root,'wrong-browser'),{files:['browser-results.json']}));assert(!existsSync(join(root,'wrong-browser')));
});
function dockerFixture(compressed=false){
  const layer=Buffer.from('synthetic layer bytes'),c=config();c.rootfs.diff_ids=['sha256:'+hash(layer)];c.history=[{created_by:'COPY runtime fixture',empty_layer:false}];
  const bytes=Buffer.from(JSON.stringify(c)),identity={sourceCommit:source,sourceTree:tree,archiveSHA256:'e'.repeat(64),indexDigest:sha,configDigest:'sha256:'+hash(bytes),config:c,diffIDs:c.rootfs.diff_ids};
  const files=new Map([['manifest.json',Buffer.from(JSON.stringify([{Config:'config.json',RepoTags:null,Layers:['layer.tar']}]))],['config.json',bytes],['layer.tar',compressed?gzipSync(layer):layer]]);
  return {identity,files,check:()=>inspectDockerGraph(name=>{assert(files.has(name));return files.get(name);},[...files.keys()],identity)};
}
test('Docker-save verification binds exact configuration/history and plain or gzip layer identities',()=>{
  for(const compressed of [false,true]){const f=dockerFixture(compressed);assert.equal(f.check(),f.identity.configDigest);const image={Id:f.identity.configDigest,Os:'linux',Architecture:'amd64',Config:clone(f.identity.config.config),RootFS:{Layers:f.identity.diffIDs}};verifyLoaded(f.identity,image);}
});
test('loaded image binding rejects tag-only selection, wrong ID, config digest, platform and diff IDs',()=>{
  const f=dockerFixture(),image={Id:f.identity.configDigest,Os:'linux',Architecture:'amd64',Config:clone(f.identity.config.config),RootFS:{Layers:f.identity.diffIDs}};
  for(const change of [i=>i.Id='zevyrn-release-runtime:1.2.4',i=>i.Id=sha,i=>i.Architecture='arm64',i=>i.Os='windows',i=>i.RootFS.Layers=[sha],i=>i.Config.User='0',i=>i.Config.Labels['org.opencontainers.image.revision']=tree]){const i=clone(image);change(i);assert.throws(()=>verifyLoaded(f.identity,i));}
  assert.throws(()=>verifyLoaded({...f.identity,configDigest:sha},image));
});
test('Docker-save verification rejects changed config/history, layers, unsafe references and multiple images',()=>{
  for(const change of [f=>f.files.set('config.json',Buffer.from('{}')),f=>{const c=clone(f.identity.config);c.history[0].created_by='changed';f.files.set('config.json',Buffer.from(JSON.stringify(c)));},
    f=>f.files.set('layer.tar',Buffer.from('modified layer bytes')),f=>f.identity.diffIDs=[sha],
    f=>f.files.set('manifest.json',Buffer.from(JSON.stringify([{Config:'../escape',Layers:['layer.tar']}]))),
    f=>f.files.set('manifest.json',Buffer.from(JSON.stringify([{Config:'config.json',Layers:['layer.tar']},{Config:'config.json',Layers:['layer.tar']}]))),
    f=>f.files.set('manifest.json',Buffer.from(JSON.stringify([{Config:'config.json',Layers:[]}])))] ) {const f=dockerFixture();change(f);assert.throws(f.check);}
});
test('scan evidence binds original OCI, source, immutable image, derived archive, report and SBOM',()=>{
  const f=evidenceFixture();validateCompleteScanEvidence(f.identity,f.evidence.scanIdentity,f.evidence.sbom);
  validateRuntimeReportIdentity(f.identity,{SchemaVersion:2,ArtifactType:'container_image',Metadata:{ImageID:sha,DiffIDs:[sha]}});
  for(const key of ['sourceCommit','sourceTree','archiveSHA256','indexDigest','configDigest','diffIDs','scanArchiveSHA256','runtimeImageID','sbomImageID','scanners','imageConfigScanners']){
    const scan=clone(f.evidence.scanIdentity);delete scan[key];assert.throws(()=>validateCompleteScanEvidence(f.identity,scan,f.evidence.sbom));
  }
  for(const report of [{},{SchemaVersion:2,ArtifactType:'container_image',Metadata:{ImageID:sha256Other(),DiffIDs:[sha]}},{SchemaVersion:2,ArtifactType:'container_image',Metadata:{ImageID:sha,DiffIDs:[sha256Other()]}}])assert.throws(()=>validateRuntimeReportIdentity(f.identity,report));
  const sbom=clone(f.evidence.sbom);sbom.metadata.component.properties[0].value=sha256Other();assert.throws(()=>validateSBOMIdentity(f.identity,sbom));
});
test('runtime command construction always enables vulnerability, file-secret and configuration-secret scanners',()=>{
  assert.deepEqual(runtimeScanArgs('/scan.tar','/report.json'),['image','--input','/scan.tar','--scanners','vuln,secret','--image-config-scanners','secret','--format','json','--output','/report.json']);
  assert.deepEqual(runtimeScanArgs('/scan.tar','/sbom.json',true),['image','--input','/scan.tar','--format','cyclonedx','--output','/sbom.json']);
  const f=evidenceFixture();for(const change of [s=>s.scanners=['vuln'],s=>s.imageConfigScanners=[],s=>s.runtimeImageID=sha256Other(),s=>s.sbomImageID=sha256Other()]){const scan=clone(f.evidence.scanIdentity);change(scan);assert.throws(()=>validateCompleteScanEvidence(f.identity,scan,f.evidence.sbom));}
});
test('CLI scan initialization failure blocks and modified Docker-save archives never reach the scanner',async()=>{
  const f=dockerFixture(),root=mkdtempSync(join(tmpdir(),'zevyrn-scan-archive-'));for(const [name,bytes] of f.files)writeFileSync(join(root,name),bytes);
  const archive=join(root,'scan.tar'),tar=spawnSync('tar',['-cf',archive,'-C',root,...f.files.keys()],{encoding:'utf8'});assert.equal(tar.status,0);
  const scanArchiveSHA256=await inspectDockerArchive(archive,f.identity),record={...f.identity,scanArchiveSHA256};
  const identityFile=join(root,'identity.json'),recordFile=join(root,'scan.json');writeFileSync(identityFile,JSON.stringify(f.identity));writeFileSync(recordFile,JSON.stringify(record));
  const result=spawnSync(process.execPath,['scripts/release-integrity.mjs','scan-runtime',process.execPath,identityFile,archive,recordFile,join(root,'report.json')],{encoding:'utf8'});
  assert.equal(result.status,1);assert.equal(result.stdout,'');assert.equal(result.stderr.trim(),'RUNTIME_SCAN_FAILED');assert(!JSON.parse(readFileSync(recordFile)).runtimeImageID);
  writeFileSync(archive,Buffer.from('modified archive TOKEN=fixture-secret'));await assert.rejects(inspectDockerArchive(archive,f.identity));
  const modified=spawnSync(process.execPath,['scripts/release-integrity.mjs','scan-runtime','TOKEN=fixture-secret',identityFile,archive,recordFile,join(root,'report.json')],{encoding:'utf8'});assert.equal(modified.status,1);assert.equal(modified.stdout,'');assert(!modified.stderr.includes('fixture-secret'));
});
test('failure metadata contains only fixed stage outcomes and pinned scanner/database fields',()=>{
  const stages={archive:'success',scanArchive:'success',security:'failure',sbom:'skipped',hardening:'skipped'};
  assert.deepEqual(sanitizedFailureStages({...stages,secret:'TOKEN=fixture-secret'}),stages);
  assert.throws(()=>sanitizedFailureStages({...stages,security:'TOKEN=fixture-secret'}));
  const scanner=evidenceFixture().evidence.scanner;assert.deepEqual(sanitizedScannerMetadata({...scanner,secret:'TOKEN=fixture-secret'}),scanner);
  assert.throws(()=>sanitizedScannerMetadata({...scanner,Version:'TOKEN=fixture-secret'}));
  assert.deepEqual(sanitizedScanSummary({blocked:true,blockingVulnerabilities:1,secrets:0,results:[{secret:'TOKEN=fixture-secret'}]}),{blocked:true,blockingVulnerabilities:1,secrets:0});
  assert.throws(()=>sanitizedScanSummary({blocked:true,blockingVulnerabilities:'TOKEN=fixture-secret',secrets:0}));
});
test('combined qualification scans verified derived archives with pinned fresh intelligence and sanitized diagnostics',{skip:!existsSync('.github/workflows/release.yml')&&'Workflow contracts execute on the source checkout, not inside Docker'},()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle');
  const doc=yaml.parse(readFileSync('.github/workflows/release.yml','utf8')),job=doc.jobs.qualify;
  const script=job.steps.map(s=>s.run??'').join('\n');
  for(const text of ['prepare-scan','scan-runtime','scan-builder','$RUNNER_TEMP/runtime-scan.tar','ci-security.mjs toolchain','"$trivy_sha256"','ci-security.mjs scanner-version','--download-db-only'])assert(script.includes(text),text);
  assert(!/trivy" image --input .*archive\.oci\.tar/.test(script));
  for(const step of job.steps)assert(!step['continue-on-error']);
  const builder=job.steps.find(s=>s.id==='builder_scan'),gate=job.steps.find(s=>s.id==='security');
  assert.match(builder.if,/!cancelled\(\)/);assert.doesNotMatch(builder.if,/runtime_scan/);
  for(const id of ['runtime_scan','builder_scan'])assert(gate.run.includes('steps.'+id+'.outcome'));
  assert.match(gate.run,/ci-security\.mjs trivy/);
  const summary=job.steps.find(s=>s.name==='Sanitized security summary');assert.equal(summary.if,'always()');
  const upload=job.steps.find(s=>s.with?.name?.startsWith('release-security-'));assert.equal(upload.if,'always()');
  assert.equal(upload.with['retention-days'],14);assert.doesNotMatch(upload.with.path,/raw\.json|\.tar|assets\//);
  assert.deepEqual(job.permissions,{contents:'read',actions:'read'});assert(!job.environment);
  assert.equal(doc.jobs.publish.environment,'zevyrn-ghcr-publication');
});

test('security stages collect independent sanitized evidence and require every acceptance prerequisite',{skip:!existsSync('.github/workflows/quality-security.yml')&&'Workflow contracts execute on the source checkout'},()=>{
  const require=createRequire(import.meta.url),{yaml}=require('playwright-core/lib/utilsBundle');
  for(const [file,job] of [['quality-security','quality-image']]) {
    const steps=yaml.parse(readFileSync(`.github/workflows/${file}.yml`,'utf8')).jobs[job].steps;
    for(const id of ['runtime_scan','builder_scan','sbom','security'])assert(steps.some(s=>s.id===id));
    const builder=steps.find(s=>s.id==='builder_scan'),gate=steps.find(s=>s.id==='security'),sbom=steps.find(s=>s.id==='sbom');
    assert.match(builder.if,/!cancelled\(\)/);assert.doesNotMatch(builder.if,/runtime_scan/);
    for(const id of ['runtime_scan','builder_scan','sbom'])assert(gate.run.includes(`steps.${id}.outcome`));
    assert.match(gate.run,/ci-security\.mjs trivy/);
    assert.match(sbom.run,/ci-security\.mjs sbom "\$RUNNER_TEMP\/runtime-sbom\.cdx\.json"/);
    const summary=steps.find(s=>s.name==='Actionable sanitized security summary');assert.equal(summary.if,'always()');
    assert(steps.some(s=>s.if==='always()'&&s.uses?.startsWith('actions/upload-artifact@')));
    assert(steps.every(s=>!s['continue-on-error']));
  }
});
test('candidate quality validation checks pinned base, patched packages and hardened execution without publication',sourceCheckoutOnly,()=>{
  const require=createRequire(import.meta.url),{yaml}=require('playwright-core/lib/utilsBundle');
  const quality=yaml.parse(readFileSync('.github/workflows/quality-security.yml','utf8'));
  assert(Object.hasOwn(quality.on,'pull_request'));assert.deepEqual(quality.permissions,{contents:'read'});
  const steps=quality.jobs['quality-image'].steps,base=steps.find(s=>s.id==='base'),health=steps.find(s=>s.id==='hardening');
  assert.match(base.run,/imagetools inspect/);assert.match(base.run,/\.digest == \$digest/);
  assert(base.run.includes('node scripts/sync-dependencies.mjs runtime-platform'));assert(base.run.includes('--arg platform "$platform_digest"'));
  assert.match(health.run,/release-integrity\.mjs container/);assert.match(health.run,/State.Health.Status/);
  assert.match(health.run,/stat -c %u:%g/);assert.match(health.run,/! test -w \/usr\/share\/nginx\/html/);
  assert.match(health.run,/touch \/tmp\/zevyrn-write-probe/);
  assert(health.run.includes('node scripts/sync-dependencies.mjs runtime-floors'));assert(health.run.includes('for spec in $floor_specs; do'));
  assert(steps.findIndex(s=>s.name==='Actionable sanitized security summary')>steps.indexOf(health));
  for(const job of Object.values(quality.jobs)) {
    assert(!job.environment);assert(!JSON.stringify(job).includes('secrets.'));
    if(job.permissions)assert([JSON.stringify({contents:'read',actions:'read'}),JSON.stringify({contents:'read'})].includes(JSON.stringify(job.permissions)));
    for(const step of job.steps){
      assert(!/docker (?:push|login)|--push|skopeo login|gh (?:workflow run|release)|ssh\s/.test(step.run??''));
      for(const line of (step.run??'').split('\n').filter(line=>line.includes('skopeo copy')))assert.match(line,/(?:oci-archive:artifacts\/security\/archive\.oci\.tar docker-daemon:zevyrn-ci-runtime:latest|"oci-archive:\$RUNNER_TEMP\/retained-builder\/builder\.oci\.tar" docker-daemon:zevyrn-ci-builder:latest)$/);
    }
  }
  for(const path of ['.github/workflows/publish-qualified-image.yml','.github/workflows/ghcr-readonly-diagnostic.yml'])assert(!existsSync(path),'Historical dispatch endpoint must remain retired');
  const combined=yaml.parse(readFileSync('.github/workflows/release.yml','utf8'));
  assert.deepEqual(combined.permissions,{});
  for(const name of ['resolve','qualify']){assert.deepEqual(combined.jobs[name].permissions,{contents:'read',actions:'read'});assert(!combined.jobs[name].environment);}
});
test('container checks reject any loss of hardened execution settings',()=>{const c={Config:{User:'10001:10001'},State:{Running:true},HostConfig:{ReadonlyRootfs:true,Privileged:false,NetworkMode:'none',PidsLimit:128,Memory:134217728,CapDrop:['ALL'],CapAdd:null,SecurityOpt:['no-new-privileges'],Tmpfs:{'/tmp':'rw,noexec,nosuid,size=16m,mode=1777'}}};verifyContainer(c);for(const change of [x=>x.HostConfig.ReadonlyRootfs=false,x=>x.HostConfig.Privileged=true,x=>x.HostConfig.NetworkMode='default',x=>x.HostConfig.CapAdd=['SYS_ADMIN'],x=>x.HostConfig.SecurityOpt=[],x=>x.HostConfig.Tmpfs['/tmp']='rw',x=>x.Config.User='0']){const x=clone(c);change(x);assert.throws(()=>verifyContainer(x));}});
test('documented Skopeo Repository/Tags response accepts an absent destination and existing historical tags',()=>{
  validateTags({Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:['1.2.1','1.1.0']});
  validateTags({Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:[]});
});
test('Skopeo tag validation fails closed on wrong identity, missing fields, malformed tags or existing destination',()=>{
  for(const response of [null,{},[],{name:'thestateofwhere/zevyrn',Tags:[]},{Tags:[]},{Repository:'ghcr.io/thestateofwhere/zevyrn'},
    {Repository:'docker.io/thestateofwhere/zevyrn',Tags:[]},{Repository:'ghcr.io/other/zevyrn',Tags:[]},
    {Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:null},{Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:[null]},
    {Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:['']},{Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:['bad/tag']},
    {Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:['1.2.1','1.2.1']},{Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:['1.2.4']},
    {Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:[],unexpected:true}])assert.throws(()=>validateTags(response));
});

test('only the exact lightweight or peeled v1.2.4 release tag can authorize promotion',()=>{validateReleaseRef(source+'\trefs/tags/v1.2.4\n',source);validateReleaseRef(tree+'\trefs/tags/v1.2.4\n'+source+'\trefs/tags/v1.2.4^{}\n',source);for(const text of ['',source+'\trefs/tags/v1.2.1\n',tree+'\trefs/tags/v1.2.4\n',source+'\trefs/tags/v1.2.4\n'+source+'\trefs/tags/v1.2.4\n'])assert.throws(()=>validateReleaseRef(text,source));});
test('v1.2.4 guards reject previous-version tags, image metadata and qualification artifacts',()=>{
  for(const version of ['1.2.2','1.2.3']){
    assert.throws(()=>validateReleaseRef(source+'\trefs/tags/v'+version+'\n',source));
    const c=config();c.config.Labels['org.opencontainers.image.version']=version;assert.throws(()=>validateConfig(c,source));
    const prior=runFixture();prior.artifacts.artifacts[0].name='zevyrn-v'+version+'-qualified-42-2';assert.throws(()=>assess(prior));
    const oldEvidence=evidenceFixture();oldEvidence.identity.version=version;assert.throws(()=>evidenceCheck(oldEvidence));
  }
  validateTags({Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:['1.2.1','1.2.2','1.2.3']});
});
test('existing source CI cannot be replaced by a skipped, failed, unrelated or prior-attempt job',()=>{const f=runFixture();f.run.path='.github/workflows/quality-security.yml';f.run.event='push';f.jobs.total_count=2;f.jobs.jobs=f.jobs.jobs.slice(0,2);f.jobs.jobs[0].name='quality-image';validateQuality(f.run,f.jobs,source);for(const change of [x=>x.run.head_sha=tree,x=>x.run.conclusion='failure',x=>x.jobs.jobs[1].conclusion='skipped',x=>x.jobs.jobs[1].run_attempt=1,x=>x.run.path='.github/workflows/other.yml']){const x=clone(f);change(x);assert.throws(()=>validateQuality(x.run,x.jobs,source));}});

function prFixture(){return {env:{GITHUB_REPOSITORY:repository,GITHUB_EVENT_NAME:'pull_request',GITHUB_REF:'refs/pull/2/merge',GITHUB_SHA:tree},event:{repository:{id:repositoryId},number:2,pull_request:{number:2,head:{sha:source,ref:'codex/v1.2.4-security-maintenance',repo:{id:repositoryId}},base:{ref:'main',repo:{id:repositoryId}}}}};}
test('automatic PR qualification binds actual checked-out head, never the synthetic merge SHA',()=>{
  const f=prFixture(),identity=qualificationIdentity(f.env,f.event,source);
  assert.equal(identity.sourceCommit,source);assert.notEqual(identity.sourceCommit,f.env.GITHUB_SHA);
  assert.equal(identity.purpose,'pr');assert.equal(identity.pullRequest,2);assert.equal(identity.qualityEvent,'pull_request');
  assert.throws(()=>qualificationIdentity(f.env,f.event,tree));
});
test('PR qualification rejects wrong repository, foreign heads, wrong base, ref, number and unsafe branch',()=>{
  for(const change of [f=>f.env.GITHUB_REPOSITORY='other/repo',f=>f.event.repository.id++,f=>f.event.pull_request.head.repo.id++,
    f=>f.event.pull_request.base.repo.id++,f=>f.event.pull_request.base.ref='other',f=>f.env.GITHUB_REF='refs/heads/main',
    f=>f.event.number=3,f=>f.event.pull_request.head.sha=tree,f=>f.event.pull_request.head.ref='bad\nbranch']){
    const f=prFixture();change(f);assert.throws(()=>qualificationIdentity(f.env,f.event,source));
  }
});
test('release qualification still requires a fresh dispatch on exact main source',()=>{
  const env={GITHUB_REPOSITORY:repository,GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_REF:'refs/heads/main',GITHUB_SHA:source};
  const event={repository:{id:repositoryId},inputs:{source_commit:source}};
  assert.equal(qualificationIdentity(env,event,source).purpose,'release');
  assert.throws(()=>qualificationIdentity({...env,GITHUB_REF:'refs/heads/codex/test'},event,source));
  assert.throws(()=>qualificationIdentity(env,{...event,inputs:{source_commit:tree}},source));
  assert.throws(()=>qualificationIdentity(env,event,tree));
});
test('PR source CI requires the exact head and corresponding same-repository PR',()=>{
  const f=runFixture(),q=qualificationIdentity(prFixture().env,prFixture().event,source);
  f.run.path='.github/workflows/quality-security.yml';f.run.event='pull_request';f.run.head_branch=q.qualityBranch;
  f.run.pull_requests=[{number:2,head:{sha:source,ref:q.qualityBranch,repo:{id:repositoryId}},base:{ref:'main',repo:{id:repositoryId}}}];
  f.jobs.total_count=2;f.jobs.jobs=f.jobs.jobs.slice(0,2);f.jobs.jobs[0].name='quality-image';validateQuality(f.run,f.jobs,source,q);
  assert.throws(()=>validateQuality(f.run,f.jobs,source));
  for(const change of [x=>x.run.head_sha=tree,x=>x.run.pull_requests[0].number=3,x=>x.run.pull_requests[0].head.repo.id++,
    x=>x.run.head_branch='other',x=>x.jobs.jobs[1].conclusion='skipped']){const x=clone(f);change(x);assert.throws(()=>validateQuality(x.run,x.jobs,source,q));}
});
test('successful PR runs and PR-named artifacts remain rejected by the promotion run validator',()=>{
  const f=runFixture();f.run.event='pull_request';f.run.head_branch='codex/v1.2.4-security-maintenance';
  f.artifacts.artifacts[0].name='zevyrn-v1.2.4-pr-qualified-42-2';assert.throws(()=>assess(f));
  const other=runFixture();other.artifacts.artifacts[0].name='zevyrn-v1.2.4-pr-qualified-42-2';assert.throws(()=>assess(other));
});
test('PR packets are explicitly non-promotable even if their eligibility flag is tampered',()=>{
  const expected={purpose:'pr',pullRequest:2},packet={purpose:'pr',promotionEligible:false,context:{purpose:'pr',pullRequest:2,qualityEvent:'pull_request',qualityBranch:'codex/v1.2.4-security-maintenance'}};
  validatePacketPurpose(packet,expected);
  assert.throws(()=>validatePacketPurpose(packet,{purpose:'release',pullRequest:null}));
  assert.throws(()=>validatePacketPurpose({...packet,promotionEligible:true},expected));
  const disguised={...packet,purpose:'release',promotionEligible:true,context:{...packet.context,purpose:'release',pullRequest:null}};
  assert.throws(()=>validatePacketPurpose(disguised,{purpose:'release',pullRequest:null}));
  validatePacketPurpose({purpose:'release',promotionEligible:true,context:{purpose:'release',pullRequest:null,qualityEvent:'push',qualityBranch:'main'}},{purpose:'release',pullRequest:null});
});

function qualityFixture(){
  const f=prFixture();Object.assign(f.env,{QUALITY_SOURCE:source,GITHUB_WORKFLOW_REF:`${repository}/.github/workflows/quality-security.yml@refs/pull/2/merge`,GITHUB_RUN_ID:'42',GITHUB_RUN_ATTEMPT:'2'});
  const ctx=qualityIdentity(f.env,f.event,source,tree);
  const files=Object.fromEntries(['archive.oci.tar','identity.json','assets.json','health.json','runtime-scan.json','runtime-scan-identity.json','builder-scan.json','scanner-version.json','runtime-sbom.cdx.json','npm-audit.json'].map(name=>[name,'c'.repeat(64)]));
  const record={schemaVersion:1,purpose:'quality',promotionEligible:false,context:ctx,archiveSHA256:files['archive.oci.tar'],indexDigest:sha,files:clone(files)};
  const artifact={id:9,name:'quality-runtime-42-2',digest:sha,expired:false,size_in_bytes:100,workflow_run:{id:42,repository_id:repositoryId,head_repository_id:repositoryId,head_sha:source}};
  return {...f,ctx,files,record,artifact,identity:evidenceFixture().identity};
}

test('quality binds actual PR head, workflow, source tree and attempt without granting release purpose',()=>{
  const f=qualityFixture();assert.equal(f.ctx.purpose,'quality');assert.equal(f.ctx.promotionEligible,false);
  for(const change of [x=>x.env.GITHUB_REPOSITORY='other/repo',x=>x.env.GITHUB_WORKFLOW_REF=x.env.GITHUB_WORKFLOW_REF.replace('quality-security','other'),x=>x.env.GITHUB_RUN_ID='0',x=>x.env.GITHUB_RUN_ATTEMPT='0',x=>x.env.QUALITY_SOURCE=tree,x=>x.event.repository.id++,x=>x.event.pull_request.base.repo.id++,x=>x.event.pull_request.head.sha=tree]){
    const x=qualityFixture();change(x);assert.throws(()=>qualityIdentity(x.env,x.event,source,tree));
  }
  assert.throws(()=>qualityIdentity(f.env,f.event,source,'invalid-tree'));
  // Fork and Dependabot code can run with read-only permissions; neither produces release authority.
  f.event.pull_request.head.repo.id=123;assert.equal(qualityIdentity(f.env,f.event,source,tree).headRepositoryId,123);
  for(const event of ['push','schedule','workflow_dispatch']){
    const env={...f.env,GITHUB_EVENT_NAME:event,GITHUB_REF:'refs/heads/main',GITHUB_SHA:source,GITHUB_WORKFLOW_REF:`${repository}/.github/workflows/quality-security.yml@refs/heads/main`};
    assert.equal(qualityIdentity(env,{repository:{id:repositoryId}},source,tree).promotionEligible,false);
  }
});

test('quality artifact selection rejects foreign, stale-attempt, wrong-source, wrong-ID and wrong-checksum artifacts',()=>{
  const f=qualityFixture();validateQualityArtifact(f.artifact,f.ctx,9,sha);
  for(const change of [a=>a.id++,a=>a.expired=true,a=>a.name='quality-runtime-42-1',a=>a.name='quality-runtime-41-2',a=>a.digest=sha256Other(),a=>a.size_in_bytes=0,a=>a.workflow_run.id++,a=>a.workflow_run.repository_id++,a=>a.workflow_run.head_repository_id++,a=>a.workflow_run.head_sha=tree]){
    const a=clone(f.artifact);change(a);assert.throws(()=>validateQualityArtifact(a,f.ctx,9,sha));
  }
  const fork=clone(f.ctx);fork.headRepositoryId=123;assert.throws(()=>validateQualityArtifact(f.artifact,fork,9,sha));
});

test('quality record rejects wrong workflow, run, source, archive, missing security/SBOM evidence and changed bytes',()=>{
  const f=qualityFixture();validateQualityRecord(f.record,f.ctx,f.files,f.identity);
  for(const key of Object.keys(f.ctx)){
    const r=clone(f.record);r.context[key]=null;assert.throws(()=>validateQualityRecord(r,f.ctx,f.files,f.identity),key);
  }
  for(const name of Object.keys(f.files)){
    const files=clone(f.files);delete files[name];const r={...f.record,files};assert.throws(()=>validateQualityRecord(r,f.ctx,files,f.identity),name);
    const changed=clone(f.files);changed[name]='e'.repeat(64);assert.throws(()=>validateQualityRecord(f.record,f.ctx,changed,f.identity),name);
  }
  for(const change of [r=>r.promotionEligible=true,r=>r.purpose='release',r=>r.archiveSHA256='e'.repeat(64),r=>r.indexDigest='bad',r=>r.indexDigest=sha256Other()]){
    const r=clone(f.record);change(r);assert.throws(()=>validateQualityRecord(r,f.ctx,f.files,f.identity));
  }
});

test('quality security acceptance requires complete bound scans, SBOM, audit and hardened runtime evidence',()=>{
  const f=evidenceFixture();Object.assign(f.evidence.runtime,{imageID:sha,results:[{type:'alpine',vulnerabilities:[],secrets:[]}]});validateQualitySecurity(f.identity,f.evidence);
  for(const change of [e=>delete e.sbom,e=>delete e.scanIdentity,e=>delete e.scanner,e=>delete e.health,e=>delete e.runtime,e=>delete e.builder,e=>e.runtime.results=[],e=>e.runtime.results[0].vulnerabilities=[{severity:'HIGH'}],e=>e.runtime.results[0].secrets=[{}],e=>e.runtime.imageID=sha256Other(),e=>e.scanIdentity.indexDigest=sha256Other(),e=>e.scanIdentity.archiveSHA256='f'.repeat(64),e=>e.runtime.blocked=true,e=>e.builder.unapprovedHighCount=1,e=>e.builder.secrets=1,e=>e.npm.counts.high=1,e=>e.health.checks.pop()]){
    const e=clone(f.evidence);change(e);assert.throws(()=>validateQualitySecurity(f.identity,e));
  }
});

test('quality browser results require exact archive/assets, source, workflow, run, attempt and all eight suites',()=>{
  const f=qualityFixture(),{identity}=evidenceFixture(),browser={...f.ctx,archiveSHA256:identity.archiveSHA256,indexDigest:identity.indexDigest,assetsSHA256:identity.assetsSHA256,suites:suites.map(name=>({name,conclusion:'success'}))};
  validateQualityBrowser(identity,browser,f.ctx);
  for(const change of [b=>b.sourceCommit=tree,b=>b.sourceTree=source,b=>b.workflow='.github/workflows/other.yml',b=>b.runId++,b=>b.runAttempt++,b=>b.archiveSHA256='f'.repeat(64),b=>b.indexDigest=sha256Other(),b=>b.assetsSHA256='f'.repeat(64),b=>b.suites.pop(),b=>b.suites[0].conclusion='failure',b=>b.suites.push(b.suites[0]),b=>b.promotionEligible=true]){
    const b=clone(browser);change(b);assert.throws(()=>validateQualityBrowser(identity,b,f.ctx));
  }
});

async function artifactZip(input=[{name:'assets/index.html'}],mutate=()=>{},zip64=false,context={},includeManifest=true){
  const {yauzl,yazl}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle');
  const entries=input.map(entry=>({...entry,data:Buffer.from(entry.data??'fixture contents')}));
  const record={...context,schemaVersion:1,purpose:'quality',promotionEligible:false,files:Object.fromEntries(entries.filter(e=>!e.name.endsWith('/')).map(e=>[e.name,hash(e.data)]))};
  if(includeManifest)entries.push({name:'quality.json',data:Buffer.from(JSON.stringify(record))});
  const archive=new yazl.ZipFile(),chunks=[],complete=new Promise((resolve,reject)=>{archive.outputStream.on('data',chunk=>chunks.push(chunk));archive.outputStream.on('end',()=>resolve(Buffer.concat(chunks)));archive.outputStream.on('error',reject);});
  for(const entry of entries){
    const directory=entry.name.endsWith('/'),placeholder='x'.repeat(Buffer.byteLength(entry.name)-(directory?1:0))+(directory?'/':'');
    const options={mode:directory?0o40755:0o100644,forceDosTimestamp:true,forceZip64Format:zip64};
    if(directory)archive.addEmptyDirectory(placeholder,options);
    else archive.addReadStream(Readable.from([entry.data]),placeholder,{...options,size:entry.data.length});
  }
  archive.end({forceZip64Format:zip64});const bytes=await complete;
  const reader=await yauzl.fromBufferPromise(bytes,{lazyEntries:true,decodeStrings:false,autoClose:false});
  const positions=[];let central=reader.readEntryCursor,index=0;
  try{for await(const entry of reader.eachEntry()){
    const wanted=entries[index++],name=Buffer.from(wanted.name),local=entry.relativeOffsetOfLocalHeader;
    name.copy(bytes,central+46);name.copy(bytes,local+30);
    // Match the Unix creator/modes and signed streaming descriptors observed in
    // retained ZIPs produced by the repository's pinned GitHub upload action.
    bytes.writeUInt16LE(813,central+4);
    bytes.writeUInt32LE((((wanted.mode??(wanted.name.endsWith('/')?0o40755:0o100644))<<16)|(wanted.dos??(wanted.name.endsWith('/')?0x10:0x20)))>>>0,central+38);
    for(const offset of [central+8,local+6])bytes.writeUInt16LE(bytes.readUInt16LE(offset)&~0x800,offset);
    positions.push({central,local,name:wanted.name});central=reader.readEntryCursor;
  }}finally{reader.close();}
  mutate(bytes,positions);return bytes;
}

test('flat publication staging feeds the strict authenticated ZIP consumer without changing sealed evidence',async t=>{
  const root=mkdtempSync(join(tmpdir(),'zevyrn-publication-stage-')),packet=join(root,'qualified'),staged=join(root,'publication-evidence');mkdirSync(packet);
  const receipt=JSON.stringify({purpose:'release',promotionEligible:true,version:'1.2.5',indexDigest:sha,entry:{sourceCommit:source,runId:42,runAttempt:1}});
  writeFileSync(join(packet,'release.json'),receipt);writeFileSync(join(packet,'transport.json'),'sealed fixture');writeFileSync(join(packet,'archive.oci.tar'),'synthetic archive; not a registry image');
  writeFileSync(join(root,'published-digest.txt'),sha+'\n');const partial={result:'failure',versionPublication:'verified',latestPublication:'write-attempted'},success={result:'success',versionPublication:'verified',latestPublication:'verified'};writeFileSync(join(root,'publication.json'),JSON.stringify(success));
  writeFileSync(join(root,'registry-auth.json'),'synthetic credential sentinel');writeFileSync(join(packet,'raw.json'),'synthetic raw-secret sentinel');
  try{
    const before=await snapshot(packet),call=(destination=staged)=>spawnSync(process.execPath,['scripts/release-integrity.mjs','stage-publication',packet,destination],{encoding:'utf8'});
    const result=call();assert.equal(result.status,0,result.stderr);const names=['publication.json','published-digest.txt','release.json'];assert.deepEqual(readdirSync(staged).sort(),names);
    assert.deepEqual(await snapshot(packet),before,'Staging must not alter the sealed packet');
    const sources={'release.json':join(packet,'release.json'),'published-digest.txt':join(root,'published-digest.txt'),'publication.json':join(root,'publication.json')};
    for(const name of names)assert.equal(hash(readFileSync(join(staged,name))),hash(readFileSync(sources[name])));
    assert(!existsSync(join(staged,'registry-auth.json'))&&!existsSync(join(staged,'raw.json'))&&!existsSync(join(staged,'archive.oci.tar')));
    const entries=names.map(name=>({name,data:readFileSync(join(staged,name))})),bytes=await artifactZip(entries,()=>{},false,{},false),destination=join(root,'authenticated-download');
    await qualityZip(bytes,'sha256:'+hash(bytes),destination,{files:['release.json','published-digest.txt','publication.json']});
    assert.equal(JSON.parse(readFileSync(join(destination,'release.json'))).indexDigest,sha);assert.equal(readFileSync(join(destination,'published-digest.txt'),'utf8').trim(),sha);assert.deepEqual(JSON.parse(readFileSync(join(destination,'publication.json'))),success,'Successful outcome bytes remain intact');
    const invalid=[entries.map(e=>e.name==='release.json'?{...e,name:'qualified/release.json'}:e),[...entries,{name:'registry-auth.json',data:'synthetic credential sentinel'}],[...entries,entries[1]]];
    for(let i=0;i<invalid.length;i++){const bad=await artifactZip(invalid[i],()=>{},false,{},false),target=join(root,'invalid-'+i);await assert.rejects(qualityZip(bad,'sha256:'+hash(bad),target,{files:['release.json','published-digest.txt','publication.json']}),error=>diagnosticCode(error)==='QUALITY_ZIP_INVALID');assert(!existsSync(target),'Invalid layout rejected before extraction');}
    t.diagnostic('Original reviewed qualified/release.json layout rejected by the unchanged QUALITY_ZIP_INVALID boundary.');
    assert.notEqual(call().status,0,'Existing staging directory must not be merged or overwritten');assert.notEqual(call(join(packet,'staging')).status,0,'Staging inside the sealed packet must fail');assert.deepEqual(await snapshot(packet),before);
    const incomplete=join(root,'partial-run');mkdirSync(incomplete);mkdirSync(join(incomplete,'qualified'));writeFileSync(join(incomplete,'qualified/release.json'),receipt);writeFileSync(join(incomplete,'publication.json'),JSON.stringify(partial));
    const failed=spawnSync(process.execPath,['scripts/release-integrity.mjs','stage-publication',join(incomplete,'qualified'),join(incomplete,'publication-evidence')],{encoding:'utf8'});assert.equal(failed.status,0,failed.stderr);
    assert.deepEqual(readdirSync(join(incomplete,'publication-evidence')).sort(),['publication.json','release.json']);assert.deepEqual(JSON.parse(readFileSync(join(incomplete,'publication-evidence/publication.json'))),partial);assert(!existsSync(join(incomplete,'publication-evidence/published-digest.txt')),'Do not invent a missing observed digest');
    writeFileSync(join(incomplete,'publication.json'),JSON.stringify(success));const invalidSuccess=spawnSync(process.execPath,['scripts/release-integrity.mjs','stage-publication',join(incomplete,'qualified'),join(incomplete,'incomplete-success')],{encoding:'utf8'});assert.notEqual(invalidSuccess.status,0,'Incomplete successful publication must fail staging');
  }finally{await rm(root,{recursive:true,force:true});}
});

function zipCLI(bytes,expectedDigest='sha256:'+hash(bytes)){
  const root=mkdtempSync(join(tmpdir(),'zevyrn-quality-zip-')),file=join(root,'artifact.zip'),destination=join(root,'packet');writeFileSync(file,bytes);
  const result=spawnSync(process.execPath,['scripts/release-integrity.mjs','quality-zip',file,expectedDigest,destination],{encoding:'utf8'});
  return {result,destination};
}

test('workflow ZIP command accepts GitHub streaming/ZIP64 semantics and manifest-derived directories',async()=>{
  for(const zip64 of [false,true]){
    const {result,destination}=zipCLI(await artifactZip([{name:'assets/'},{name:'assets/index.html'}],undefined,zip64));
    assert.equal(result.status,0,result.stderr);assert.equal(readFileSync(join(destination,'assets/index.html'),'utf8'),'fixture contents');
  }
  const data=Buffer.alloc(256*1024,0x61),large=zipCLI(await artifactZip([{name:'archive.oci.tar',data}]));
  assert.equal(large.result.status,0,large.result.stderr);assert.equal(hash(readFileSync(join(large.destination,'archive.oci.tar'))),hash(data));
});

test('workflow ZIP command rejects symlinks, special types, unexpected directories and conflicts before creating destination',async()=>{
  const cases=[
    [{name:'assets/index.html',mode:0o120777}],
    ...[0o010644,0o020644,0o060644,0o140644].map(mode=>[{name:'assets/index.html',mode}]),
    [{name:'assets/index.html',dos:0x420}],
    [{name:'assets/index.html'},{name:'unexpected-empty/'}],
    [{name:'assets/index.html'},{name:'assets/index.html'}],
    [{name:'assets'},{name:'assets/index.html'}],
    [{name:'assets/index.html'},{name:'ASSETS/INDEX.HTML'}],
    [{name:'assets/index.html'},{name:'ASSETS/other.html'}]
  ];
  for(const entries of cases){const {result,destination}=zipCLI(await artifactZip(entries));assert.equal(result.status,1,JSON.stringify(entries));assert.equal(result.stderr.trim(),'QUALITY_ZIP_INVALID');assert(!existsSync(destination));}
});

test('workflow ZIP command rejects traversal, absolute paths and Windows path aliases before extraction',async()=>{
  for(const name of ['../escaped.txt','/absolute.txt','C:/drive.txt','C:relative.txt','//server/share','assets\\file.txt','assets/../file.txt','assets//file.txt','assets/./file.txt','NUL.txt','COM1.txt','trailing.','trailing ','file:stream','bad\0name','bad\nname']){
    const {result,destination}=zipCLI(await artifactZip([{name}]));assert.equal(result.status,1,name);assert.equal(result.stderr.trim(),'QUALITY_ZIP_INVALID');assert(!existsSync(destination));
  }
});

test('workflow ZIP command rejects malformed, ambiguous, encrypted or unsupported metadata before extraction',async()=>{
  const mutations=[
    (b,p)=>b.writeUInt32LE(0,p[0].local),
    (b,p)=>b.writeUInt16LE(0x0809,p[0].central+8),
    (b,p)=>b.writeUInt16LE(99,p[0].central+10),
    (b,p)=>b.writeUInt16LE(0x0b2d,p[0].central+4),
    (b,p)=>b.writeUInt32LE(0,p[0].central+38),
    (b,p)=>b.writeUInt16LE(1,p[0].central+36),
    (b,p)=>b.writeUInt16LE(b.readUInt16LE(p[0].central+30)+1,p[0].central+30),
    (b,p)=>b[p[0].local+30]=0x79,
    (b,p)=>b.writeUInt16LE(0,p[0].local+6),
    (b,p)=>b.writeUInt32LE(42,p[0].local+14),
    (b,p)=>b[p[0].local+30+b.readUInt16LE(p[0].local+26)+b.readUInt16LE(p[0].local+28)]^=0xff
  ];
  for(const mutate of mutations){const {result,destination}=zipCLI(await artifactZip(undefined,mutate));assert.equal(result.status,1);assert.equal(result.stderr.trim(),'QUALITY_ZIP_INVALID');assert(!existsSync(destination));}
});

test('workflow ZIP command preserves checksum rejection and does not accept plain bytes as an archive',async()=>{
  for(const [bytes,digest,code] of [[await artifactZip(),sha,'QUALITY_ZIP_CHECKSUM_MISMATCH'],[Buffer.from('not a ZIP'),null,'QUALITY_ZIP_INVALID']]){
    const {result,destination}=zipCLI(bytes,digest??'sha256:'+hash(bytes));assert.equal(result.status,1);assert.equal(result.stderr.trim(),code);assert(!existsSync(destination));
  }
});

test('quality evidence cannot enter the existing release promotion path even with a modified eligibility flag',()=>{
  const f=qualityFixture();for(const promotionEligible of [false,true])assert.throws(()=>validatePacketPurpose({...f.record,promotionEligible},{purpose:'release',pullRequest:null}));
  const run=runFixture();run.run.path='.github/workflows/quality-security.yml';run.run.event='push';run.artifacts.artifacts[0].name='quality-runtime-42-2';assert.throws(()=>assess(run));
});

test('quality CLI authenticates an actual retained OCI packet and rejects changed archive, identity, assets, evidence and attempt',{skip:!existsSync('.github/workflows/quality-security.yml')&&'Requires a Git source checkout'},async()=>{
  const sourceCommit=spawnSync('git',['rev-parse','HEAD'],{encoding:'utf8'}),sourceTree=spawnSync('git',['rev-parse','HEAD^{tree}'],{encoding:'utf8'});
  assert.equal(sourceCommit.status,0);assert.equal(sourceTree.status,0);
  const f=assetFixture(),packet=f.root,oci=join(packet,'oci-fixture'),archive=join(packet,'archive.oci.tar');mkdirSync(oci);
  const members=graph(model=>model.config.config.Labels['org.opencontainers.image.revision']=sourceCommit.stdout.trim()).members;
  for(const [name,bytes] of members){const path=join(oci,name);mkdirSync(join(path,'..'),{recursive:true});writeFileSync(path,bytes);}
  assert.equal(spawnSync('tar',['-cf',archive,'-C',oci,...members.keys()],{encoding:'utf8'}).status,0);
  const identity=await inspectArchive(archive,sourceCommit.stdout.trim());identity.sourceTree=sourceTree.stdout.trim();
  const assets=JSON.stringify((await assetSnapshot(f.runtime)).files);writeFileSync(join(packet,'assets.json'),assets);identity.assetsSHA256=hash(Buffer.from(assets));
  const identityBytes=JSON.stringify(identity);writeFileSync(join(packet,'identity.json'),identityBytes);
  const {evidence}=evidenceFixture();Object.assign(evidence.runtime,{imageID:identity.configDigest,results:[{type:'alpine',vulnerabilities:[],secrets:[]}]});
  evidence.health.archiveSHA256=identity.archiveSHA256;evidence.health.indexDigest=identity.indexDigest;
  Object.assign(evidence.scanIdentity,identity,{runtimeImageID:identity.configDigest,sbomImageID:identity.configDigest});
  evidence.sbom.metadata.component.properties[0].value=identity.configDigest;
  for(const [name,file] of Object.entries({health:'health.json',runtime:'runtime-scan.json',builder:'builder-scan.json',scanIdentity:'runtime-scan-identity.json',sbom:'runtime-sbom.cdx.json',scanner:'scanner-version.json',npm:'npm-audit.json'}))writeFileSync(join(packet,file),JSON.stringify(evidence[name]));
  const event=join(packet,'event.json');writeFileSync(event,JSON.stringify({repository:{id:repositoryId}}));
  const env={...process.env,QUALITY_SOURCE:identity.sourceCommit,GITHUB_SHA:identity.sourceCommit,GITHUB_REPOSITORY:repository,GITHUB_EVENT_NAME:'push',GITHUB_REF:'refs/heads/main',GITHUB_WORKFLOW_REF:`${repository}/.github/workflows/quality-security.yml@refs/heads/main`,GITHUB_RUN_ID:'42',GITHUB_RUN_ATTEMPT:'2',GITHUB_EVENT_PATH:event};
  const cli=(mode,overrides={})=>spawnSync(process.execPath,['scripts/release-integrity.mjs',mode,packet],{env:{...env,...overrides},encoding:'utf8'});
  const record=cli('quality-record');assert.equal(record.status,0,record.stderr);assert.equal(cli('quality-verify').status,0);
  const manifest=JSON.parse(readFileSync(join(packet,'quality.json')));
  const transported=zipCLI(await artifactZip(Object.keys(manifest.files).map(name=>({name,data:readFileSync(join(packet,name))})),undefined,false,manifest));
  assert.equal(transported.result.status,0,transported.result.stderr);
  const consumed=spawnSync(process.execPath,['scripts/release-integrity.mjs','quality-verify',transported.destination],{env,encoding:'utf8'});
  assert.equal(consumed.status,0,consumed.stderr);
  assert.equal(JSON.parse(readFileSync(join(packet,'quality.json'))).promotionEligible,false);
  // Exercise the actual cross-run packet validator used by combined-fetch/seal,
  // including real tar bytes, retained inventories and independent browser record.
  const releaseRoot=mkdtempSync(join(tmpdir(),'zevyrn-cross-run-')),builderDir=join(releaseRoot,'builder'),builderOCI=join(builderDir,'builder.oci.tar'),builderFiles=join(releaseRoot,'builder-fixture');mkdirSync(builderDir);mkdirSync(builderFiles);
  const builderModel=builderGraphFixture();for(const [name,bytes] of builderModel.members){const path=join(builderFiles,name);mkdirSync(join(path,'..'),{recursive:true});writeFileSync(path,bytes);}
  assert.equal(spawnSync('tar',['-cf',builderOCI,'-C',builderFiles,...builderModel.members.keys()],{encoding:'utf8'}).status,0);
  const selected={...mainReleaseFixture().check(),sourceCommit:identity.sourceCommit,sourceTree:identity.sourceTree,createdAt:new Date(Date.now()-600000).toISOString(),startedAt:new Date(Date.now()-600000).toISOString()};
  const builderIdentity={...await inspectBuilderArchive(builderOCI),scanArchiveSHA256:'a'.repeat(64),sourceCommit:identity.sourceCommit,sourceTree:identity.sourceTree,runId:42,runAttempt:2};
  writeFileSync(join(builderDir,'builder-identity.json'),JSON.stringify(builderIdentity));
  writeFileSync(join(builderDir,'quality.json'),JSON.stringify({schemaVersion:1,purpose:'quality',promotionEligible:false,files:await snapshot(builderDir)}));
  writeFileSync(join(packet,'builder-reference.json'),JSON.stringify({identity:builderIdentity,artifact:selected.artifacts.builder}));
  const currentScanner={Version:'0.76.0',VulnerabilityDB:{Version:2,UpdatedAt:new Date(Date.now()-600000).toISOString(),DownloadedAt:new Date().toISOString(),NextUpdate:new Date(Date.now()+86400000).toISOString()}};
  writeFileSync(join(packet,'scanner-version.json'),JSON.stringify(currentScanner));
  const builderSummary={...evidence.builder,imageID:builderIdentity.configDigest};writeFileSync(join(packet,'builder-scan.json'),JSON.stringify(builderSummary));
  assert.equal(cli('quality-record').status,0);cpSync(packet,join(releaseRoot,'runtime'),{recursive:true});mkdirSync(join(releaseRoot,'browser'));
  const ctx=JSON.parse(readFileSync(join(packet,'quality.json'))).context,browserRecord={...ctx,archiveSHA256:identity.archiveSHA256,indexDigest:identity.indexDigest,assetsSHA256:identity.assetsSHA256,suites:suites.map(name=>({name,conclusion:'success'}))};
  const browserPath=join(releaseRoot,'browser/browser-results.json');writeFileSync(browserPath,JSON.stringify(browserRecord));
  await authenticatePackets(releaseRoot,selected);
  for(const change of [s=>s.sourceTree=source,s=>s.sourceCommit=tree,s=>s.runAttempt++,s=>s.artifacts.builder.id++]){const s=clone(selected);change(s);await assert.rejects(authenticatePackets(releaseRoot,s));}
  for(const change of [b=>b.suites.pop(),b=>b.assetsSHA256='a'.repeat(64),b=>b.promotionEligible=true]){const b=clone(browserRecord);change(b);writeFileSync(browserPath,JSON.stringify(b));await assert.rejects(authenticatePackets(releaseRoot,selected));}writeFileSync(browserPath,JSON.stringify(browserRecord));
  for(const name of ['builder/builder.oci.tar','runtime/runtime-sbom.cdx.json','runtime/health.json']){const file=join(releaseRoot,name);renameSync(file,file+'.missing');await assert.rejects(authenticatePackets(releaseRoot,selected));renameSync(file+'.missing',file);}
  writeFileSync(builderOCI,Buffer.from('substituted OCI archive'));await assert.rejects(authenticatePackets(releaseRoot,selected));
  assert.equal(cli('quality-verify',{GITHUB_RUN_ATTEMPT:'3'}).status,1);
  const original=readFileSync(archive);writeFileSync(archive,Buffer.concat([original,Buffer.from('changed')]));assert.equal(cli('quality-verify').status,1);writeFileSync(archive,original);
  writeFileSync(join(packet,'identity.json'),JSON.stringify({...identity,indexDigest:sha256Other()}));assert.equal(cli('quality-verify').status,1);writeFileSync(join(packet,'identity.json'),identityBytes);
  renameSync(join(packet,'runtime-sbom.cdx.json'),join(packet,'missing-sbom.json'));assert.equal(cli('quality-verify').status,1);renameSync(join(packet,'missing-sbom.json'),join(packet,'runtime-sbom.cdx.json'));
  writeFileSync(join(f.runtime,'index.html'),'modified application asset');assert.equal(cli('quality-verify').status,1);
});

function versionFixture(expected=version){
  return {'package.json':JSON.stringify({name:'zevyrn',version:expected}),'package-lock.json':JSON.stringify({name:'zevyrn',version:expected,packages:{'':{name:'zevyrn',version:expected}}}),Dockerfile:'LABEL org.opencontainers.image.version="'+expected+'"','public/index.html':'<span class="version">v'+expected+'</span>','compose.zevyrn.yaml':'services:\n  zevyrn:\n    image: zevyrn:'+expected+'-local\n','compose.ghcr.yaml':'services:\n  zevyrn:\n    image: "'+ '\x24{ZEVYRN_IMAGE:-ghcr.io/thestateofwhere/zevyrn:'+expected+'}"\n'};
}
test('stable source version is exact, canonical and coordinated for current and synthetic future versions',()=>{
  for(const value of [version,'1.2.5','2.0.0','12.34.567','0.0.0']){assert.equal(stableVersion(value),value);const files=versionFixture(value);assert.equal(coordinatedVersion(file=>files[file]),value);}
  for(const value of [undefined,null,1,{},'', 'v1.2.4','01.2.4','1.02.4','1.2.04','1.2','1.2.4.0','1.2.4-rc1','1.2.4+build',' 1.2.4','1.2.4\n','1.2.4/latest','1.2.9007199254740992'])assert.throws(()=>stableVersion(value),/Unsupported stable source version/);
});
test('missing, duplicate, escaped and inconsistent metadata fails at actual coordination boundary',()=>{
  for(const name of versionMetadataFiles){const files=versionFixture();delete files[name];assert.throws(()=>coordinatedVersion(file=>files[file]),name);}
  for(const name of versionMetadataFiles){const files=versionFixture();files[name]=files[name].replaceAll(version,'9.8.7');assert.throws(()=>coordinatedVersion(file=>files[file]),name);}
  for(const bad of ['{"name":"zevyrn","version":"1.2.4","version":"1.2.4"}','{"name":"zevyrn","version":"1.2.4","version":"9.8.7"}','{"name":"zevyrn","ver\\u0073ion":"1.2.4"}']){const files=versionFixture();files['package.json']=bad;assert.throws(()=>coordinatedVersion(file=>files[file]),/Ambiguous|mismatch/);}
  for(const name of ['Dockerfile','public/index.html','compose.zevyrn.yaml','compose.ghcr.yaml']){const files=versionFixture();files[name]+='\n'+files[name];assert.throws(()=>coordinatedVersion(file=>files[file]),/metadata mismatch/);}
});
test('generic release source tags and entries never trust inputs, overrides or mutable references',()=>{
  for(const expected of [version,'2.3.4']){
    const tag='refs/tags/v'+expected,env={...releaseEntryFixture(),GITHUB_EVENT_NAME:'push',GITHUB_REF:tag,GITHUB_WORKFLOW_REF:repository+'/.github/workflows/release.yml@'+tag,LIVE_PUBLICATION_ENABLED:'true'};
    assert.equal(combinedEntry(env,source,tree,true,expected).publish,true);
    validateSourceTag(source+'\t'+tag,source,expected);validateSourceTag(tree+'\t'+tag+'\n'+source+'\t'+tag+'^{}',source,expected);
    for(const text of [source+'\trefs/tags/latest',source+'\trefs/tags/v0.0.1',tree+'\t'+tag,source+'\t'+tag+' extra',source+'\t'+tag+'\n'+source+'\t'+tag])assert.throws(()=>validateSourceTag(text,source,expected));
    for(const ref of ['refs/tags/latest','refs/tags/v'+expected+'-rc1','refs/tags/v01.2.4','refs/heads/main','refs/tags/v9.9.9'])assert.throws(()=>combinedEntry({...env,GITHUB_REF:ref,GITHUB_WORKFLOW_REF:repository+'/.github/workflows/release.yml@'+ref,VERSION:'9.9.9',RELEASE_VERSION:'9.9.9',INPUT_VERSION:'9.9.9'},source,tree,true,expected));
    for(const event of ['pull_request','pull_request_target','schedule'])assert.throws(()=>combinedEntry({...env,GITHUB_EVENT_NAME:event},source,tree,true,expected));
    assert.throws(()=>combinedEntry({...env,GITHUB_EVENT_NAME:'workflow_dispatch',RELEASE_OPERATION:'verify'},source,tree,true,expected));
    assert.throws(()=>combinedEntry(env,tree,tree,true,expected));assert.throws(()=>combinedEntry(env,source,tree,false,expected));
  }
});
function sourceVersionFixture(){
  const root=mkdtempSync(join(tmpdir(),'zevyrn-source-version-'));
  cpSync(new URL('../scripts/',import.meta.url),join(root,'scripts'),{recursive:true});
  for(const name of versionMetadataFiles){mkdirSync(join(root,name,'..'),{recursive:true});writeFileSync(join(root,name),readFileSync(new URL('../'+name,import.meta.url)));}
  const git=(args,input)=>{const r=spawnSync('git',args,{cwd:root,input,encoding:'utf8',env:{...process.env,GIT_AUTHOR_NAME:'Zevyrn test fixture',GIT_AUTHOR_EMAIL:'fixture@example.invalid',GIT_COMMITTER_NAME:'Zevyrn test fixture',GIT_COMMITTER_EMAIL:'fixture@example.invalid'}});assert.equal(r.status,0,r.stderr);return r.stdout.trim();};
  git(['init','--quiet']);
  const entries={};
  for(const name of versionMetadataFiles){const parts=name.split('/');let node=entries;for(const part of parts.slice(0,-1))node=node[part]??={};node[parts.at(-1)]=git(['hash-object','-w','--stdin'],readFileSync(join(root,name)));}
  const treeOf=node=>git(['mktree'],Object.entries(node).sort(([a],[b])=>a.localeCompare(b)).map(([name,value])=>typeof value==='string'?'100644 blob '+value+'\t'+name+'\n':'040000 tree '+treeOf(value)+'\t'+name+'\n').join(''));
  const revision=git(['commit-tree',treeOf(entries),'-m','Independent current source-version fixture']);git(['update-ref','HEAD',revision]);
  return {root,revision,script:join(root,'scripts/release-integrity.mjs')};
}

test('source version reader ignores cwd and environment and rechecks exact Git source',sourceCheckoutOnly,async t=>{
  const fixture=sourceVersionFixture();t.after(()=>rm(fixture.root,{recursive:true,force:true}));
  const root=new URL('..',import.meta.url),actual=spawnSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8'});assert.equal(actual.status,0,actual.stderr);const revision=actual.stdout.trim();
  const committed=JSON.parse(spawnSync('git',['show',revision+':package.json'],{cwd:root,encoding:'utf8'}).stdout).version;
  if(committed===version)assert.equal(reviewedVersion(revision),version);
  else assert.throws(()=>reviewedVersion(revision),/Loaded source version differs from authenticated source/);
  assert.throws(()=>reviewedVersion(source),/Wrong checked-out/);
  const result=spawnSync(process.execPath,[fixture.script,'source-version'],{cwd:tmpdir(),env:{...process.env,VERSION:'9.9.9',RELEASE_VERSION:'9.9.9',INPUT_VERSION:'9.9.9'},encoding:'utf8'});assert.equal(result.status,0,result.stderr);assert.equal(result.stdout.trim(),version);
});

test('source version CLI authenticates its own repository from four caller directories and fails closed on unavailable identity',sourceCheckoutOnly,t=>{
  const fixture=sourceVersionFixture(),root=fixture.root,script=fixture.script;t.after(()=>rm(root,{recursive:true,force:true}));
  const temporary=mkdtempSync(join(tmpdir(),'zevyrn-version-cwd-')),unrelated=join(temporary,'unrelated'),foreign=join(temporary,'foreign.git');mkdirSync(unrelated);
  const git=(args,cwd=root,env=process.env)=>{const result=spawnSync('git',args,{cwd,env,encoding:'utf8'});assert.equal(result.status,0,result.stderr);return result.stdout.trim();};
  const intended=git(['rev-parse','HEAD']);
  // Independent fixture objects work even when the source checkout has no parent.
  git(['init','--bare',foreign]);const foreignTree=git(['--git-dir='+foreign,'mktree']);
  const other=git(['--git-dir='+foreign,'commit-tree',foreignTree,'-m','Independent foreign repository fixture'],root,{...process.env,GIT_AUTHOR_NAME:'Zevyrn test fixture',GIT_AUTHOR_EMAIL:'fixture@example.invalid',GIT_COMMITTER_NAME:'Zevyrn test fixture',GIT_COMMITTER_EMAIL:'fixture@example.invalid'});
  assert.notEqual(other,intended);git(['--git-dir='+foreign,'update-ref','HEAD',other]);
  assert.equal(git(['rev-parse','HEAD'],foreign),other);
  assert.equal(git(['rev-list','--count','HEAD'],foreign),'1');
  t.diagnostic('Independent foreign HEAD='+other+'; intended HEAD='+intended);
  for(const [label,cwd] of [['repository root',root],['nested directory',join(root,'scripts')],['non-Git directory',unrelated],['different Git repository',foreign]]){
    const result=spawnSync(process.execPath,[script,'source-version'],{cwd,env:{...process.env,VERSION:'9.9.9',RELEASE_VERSION:'9.9.9',INPUT_VERSION:'9.9.9'},encoding:'utf8'});
    assert.equal(result.status,0,label+': '+result.stderr);assert.equal(result.stdout.trim(),version,label);t.diagnostic(label+': intended source version '+version);
  }
  assert.throws(()=>reviewedVersion('invalid'),/Invalid commit/);assert.throws(()=>reviewedVersion('0'.repeat(40)),/Wrong checked-out version source/);
  const unavailable=spawnSync(process.execPath,[script,'source-version'],{cwd:unrelated,env:{...process.env,GIT_DIR:join(temporary,'missing.git')},encoding:'utf8'});
  assert.notEqual(unavailable.status,0);assert.equal(unavailable.stdout,'');t.diagnostic('Unavailable Git identity: rejected without metadata fallback');
});
test('future release receipt, image, destination and freshness use independent expected source version',()=>{
  const expected='2.3.4',base=evidenceFixture(),identity={...base.identity,version:expected},selection=mainReleaseFixture().check(),files={'runtime/quality.json':'a'.repeat(64)},scanner=base.evidence.scanner;
  const tag='refs/tags/v'+expected,env={...releaseEntryFixture(),GITHUB_EVENT_NAME:'push',GITHUB_REF:tag,GITHUB_WORKFLOW_REF:repository+'/.github/workflows/release.yml@'+tag,LIVE_PUBLICATION_ENABLED:'true'},entry={...combinedEntry(env,source,tree,true,expected),startedAt:new Date(now-100000).toISOString()};
  const receipt={schemaVersion:1,version:expected,purpose:'release',promotionEligible:true,entry,upstream:selection,qualifiedAt:now,archiveSHA256:identity.archiveSHA256,indexDigest:identity.indexDigest,files};
  const check=(r=receipt,i=identity,clock=now)=>validateReleaseReceipt(r,entry,selection,i,files,scanner,clock,true,expected);check();
  for(const change of [r=>r.version=version,r=>r.promotionEligible=false,r=>r.purpose='verification',r=>r.purpose='published-monitoring',r=>r.indexDigest=sha256Other(),r=>r.entry.sourceCommit=tree]){const r=clone(receipt);change(r);assert.throws(()=>check(r));}
  assert.throws(()=>check(receipt,{...identity,version}));assert.throws(()=>check(receipt,identity,now+3600001),/freshness/);assert.throws(()=>check(receipt,identity,now+86400001),/expired/);
  validateVersionCollision({Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:[version]},expected);assert.throws(()=>validateVersionCollision({Repository:'ghcr.io/thestateofwhere/zevyrn',Tags:[expected]},expected),/already exists/);
  const c=config();c.config.Labels['org.opencontainers.image.version']=expected;validateConfig(c,source,expected);assert.throws(()=>validateConfig(c,source,version));
  // Retired entry point remains a fixed historical contract, not future authority.
  validateReleaseRef(source+'\trefs/tags/v1.2.4',source);assert.throws(()=>validateReleaseRef(source+'\t'+tag,source));
});

test('published monitoring target remains independent of a future development version',sourceCheckoutOnly,()=>{
  const published=JSON.parse(readFileSync(new URL('../.github/published-image.json',import.meta.url),'utf8'));
  assert.equal(published.version,'1.2.7');assert.notEqual(published.version,'2.3.4');
});

test('quality and release accept advisory builder HIGH but still reject independent integrity failures',async()=>{
  const f=evidenceFixture();Object.assign(f.evidence.runtime,{imageID:sha,results:[{type:'alpine',vulnerabilities:[],secrets:[]}]});
  Object.assign(f.evidence.builder,{imageID:sha,advisoryHighCount:1,unapprovedHighCount:1,rawBlockingVulnerabilities:1});
  f.evidence.builder.results[0].vulnerabilities=[{id:'CVE-2099-12345',package:'fixture',installed:'1',fixed:'2',severity:'HIGH'}];
  evidenceCheck(f);validateQualitySecurity(f.identity,f.evidence);
  const dir=mkdtempSync(join(tmpdir(),'zevyrn-advisory-release-'));mkdirSync(join(dir,'builder'));
  try {
    for(const [name,value] of Object.entries({'runtime-scan.json':f.evidence.runtime,'builder-scan.json':f.evidence.builder,'release-scan-identity.json':f.evidence.scanIdentity,'builder/builder-identity.json':{configDigest:sha}}))writeFileSync(join(dir,name),JSON.stringify(value));
    await combinedSecurity(dir,f.identity);
  } finally {await rm(dir,{recursive:true,force:true});}
  for(const change of [e=>e.health.passed=false,e=>e.browser.suites[0].conclusion='failure',e=>e.scanIdentity.imageConfigScanners=[],e=>e.builder.secrets=1,e=>e.builder.results[0].vulnerabilities[0].severity='CRITICAL',e=>delete e.builder.advisoryHighCount]){
    const bad=clone(f);change(bad.evidence);assert.throws(()=>evidenceCheck(bad));
  }
});
