import { test } from 'node:test';
import {version,coordinatedVersion,versionMetadataFiles} from '../scripts/release-integrity.mjs';
import assert from 'node:assert/strict';
import { readFile, readdir, mkdtemp, writeFile, rm, mkdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { screenshotDirectory } from './browser-artifacts.mjs';
const read = name => readFile(new URL('../'+name, import.meta.url), 'utf8');
// The Dockerfile deliberately omits all three source-checkout markers. If any
// remains, a missing required source file must fail rather than become a skip.
const sourceCheckoutOnly={skip:!['.git','.github','compose.ghcr.yaml'].some(name=>existsSync(new URL('../'+name,import.meta.url)))&&'Requires full source checkout; Docker builder omits .git, .github and compose.ghcr.yaml'};

test('daily published monitoring is isolated from weekly, PR, main and manual quality with no publication authority',{skip:!existsSync('.github/workflows/quality-security.yml')&&'Workflow contracts run on source checkout'},async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(await read('.github/workflows/quality-security.yml'));
  assert.deepEqual(w.on.schedule,[{cron:'23 7 * * 1'},{cron:'41 6 * * *'}]);assert(!w.on.workflow_dispatch?.inputs);
  const monitor=w.jobs['published-image'],core=w.jobs['quality-image'];
  const eligible=(job,event,schedule,ref='refs/heads/main')=>Function('github','return ('+job.if.replace(/^\$\{\{|\}\}$/g,'')+')')({event_name:event,event:{schedule},ref});
  for(const [event,schedule,ref,expected] of [['schedule','41 6 * * *','refs/heads/main','monitor'],['schedule','23 7 * * 1','refs/heads/main','quality'],['pull_request',undefined,'refs/pull/1/merge','quality'],['push',undefined,'refs/heads/main','quality'],['workflow_dispatch',undefined,'refs/heads/main','quality'],['schedule','other','refs/heads/main','none'],['schedule','41 6 * * *','refs/tags/v1.2.4','none'],['push','41 6 * * *','refs/heads/main','none'],['pull_request_target',undefined,'refs/heads/main','none']]){assert.equal(!!eligible(monitor,event,schedule,ref),expected==='monitor');assert.equal(!!eligible(core,event,schedule,ref),expected==='quality');}
  assert.equal(w.jobs.browser.needs,'quality-image');assert(!monitor.needs&&!monitor.environment&&!monitor.secrets);assert.deepEqual(monitor.permissions,{contents:'read'});assert(w.concurrency.group.includes('published-monitor'));
  const script=monitor.steps.map(s=>s.run??'').join('\n');
  for(const text of ['monitor-init','monitor-retrieve','monitor-scanner','monitor-scan','monitor-finalize','ci-security.mjs toolchain','ci-security.mjs scanner-version','sha256sum --check --strict','--download-db-only',"printf '{}\\n'",'$DOCKER_CONFIG/config.json'])assert(script.includes(text),text);
  assert(!/docker (?:run|build|push|login)|npm (?:test|ci|run)|--retry|skopeo|workflow run|release\.json|quality-record/.test(script));
  const retention=monitor.steps.find(s=>s.with?.name?.startsWith('published-monitoring-'));assert.equal(retention.if,'always()');assert.equal(retention.with['retention-days'],core.steps.find(s=>s.with?.name==='security-evidence').with['retention-days']);assert(!/RUNNER_TEMP|raw|\.tar|config\.json|assets\//.test(retention.with.path));assert.equal(monitor.steps.find(s=>s.name==='Retain sanitized non-promotable monitoring outcome').if,'always()');
});

test('maintained scanner downloads use one source identity and verify bytes and executed version before DB access', {skip:!existsSync('.github/workflows/quality-security.yml')&&'Workflow contracts run on the source checkout'},async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle');
  for(const [file,job] of [['quality-security','quality-image'],['release','qualify'],['quality-security','published-image']]){
    const workflow=yaml.parse(await read('.github/workflows/'+file+'.yml')),scanner=workflow.jobs[job].steps.find(s=>s.id==='scanner'),script=scanner.run;
    assert.equal(scanner.shell,'bash');assert(!scanner['continue-on-error']);
    assert(script.includes('toolchain="$(node scripts/ci-security.mjs toolchain)"'));
    assert(script.includes('read -r trivy_version trivy_sha256 <<< "$toolchain"'));
    assert(script.includes('https://github.com/aquasecurity/trivy/releases/download/v${trivy_version}/trivy_${trivy_version}_Linux-64bit.tar.gz'));
    assert(script.includes('"$trivy_sha256"')&&script.includes('sha256sum --check --strict'));
    assert(script.indexOf('sha256sum --check --strict')<script.indexOf('tar -xzf'));
    assert(script.indexOf('tar -xzf')<script.indexOf(' version --format json'));
    assert(script.indexOf('ci-security.mjs scanner-version')<script.indexOf('--download-db-only'));
    assert(!/0\.76\.0|e24b1c51293c1b15/.test(JSON.stringify(workflow)),'No duplicate active scanner authority');
  }
  const helper=await read('scripts/ci-security.mjs'),integrity=await read('scripts/release-integrity.mjs');
  assert(helper.includes("new URL('./ci-toolchain.json',import.meta.url)"));
  assert(integrity.includes('approvedTrivy.version'));assert(!/0\.76\.0|e24b1c51293c1b15/.test(helper+integrity));
});

test('bootstrap archive is authenticated before load and reaches security acceptance (actual shell controls)',sourceCheckoutOnly,async t=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(await read('.github/workflows/release.yml'));
  const load=w.jobs.qualify.steps.find(s=>s.name==='Load exact retained images for scanning without building').run;
  const scan=w.jobs.qualify.steps.find(s=>s.id==='runtime_scan').run,security=w.jobs.qualify.steps.find(s=>s.id==='security').run.replace(/\$\{\{[\s\S]*?\}\}/g,'success');
  const line='skopeo copy --override-os linux --override-arch amd64 oci-archive:qualified/runtime/archive.oci.tar docker-daemon:zevyrn-release-runtime:scan';
  assert.equal(load.split(line).length,2);
  const original=load.replace(line+'\n','').replace('if [ "$RELEASE_OPERATION" = bootstrap-latest ]; then',line+'\nif [ "$RELEASE_OPERATION" = bootstrap-latest ]; then');
  const controls=String.raw`
set -euo pipefail
event() { printf '%s\n' "$1" >> events.txt; }
sudo() { event tools; }
skopeo() {
  case "$*" in
    *docker://*)
      event archive-download
      [ "$CASE" != download-failure ] || return 31
      [ -f source-authenticated ] || { printf 'SOURCE_NOT_AUTHENTICATED\n' >&2; return 40; }
      printf 'synthetic OCI; never sent to a registry\n' > qualified/runtime/archive.oci.tar ;;
    *docker-daemon:zevyrn-release-runtime:scan*)
      event load-attempt
      [ -f qualified/runtime/archive.oci.tar ] || { printf 'MISSING_ARCHIVE\n' >&2; return 41; }
      [ -f archive-authenticated ] || { printf 'ARCHIVE_NOT_AUTHENTICATED\n' >&2; return 42; }
      event runtime-load; touch runtime-loaded ;;
    *docker-daemon:zevyrn-release-builder:scan*) event builder-load ;;
    *) printf 'UNEXPECTED_SKOPEO_OPERATION\n' >&2; return 43 ;;
  esac
}
docker() { event builder-save; }
jq() { printf 'synthetic-builder-id\n'; }
node() {
  if [ "$1" = --input-type=module ]; then event security-acceptance; "$NODE_BIN" "$@"; return; fi
  case "$2" in
    bootstrap-resolve)
      event source-authentication
      [ "$CASE" != source-failure ] || return 21
      cp selection/selection.json "$3"; touch source-authenticated ;;
    bootstrap-reference) printf 'fixture.invalid/approved@sha256:fixture\n' ;;
    bootstrap-prepare)
      event archive-authentication
      [ -f qualified/runtime/archive.oci.tar ] || return 22
      [ "$CASE" != archive-failure ] || return 23
      printf '{}\n' > qualified/runtime/identity.json; touch archive-authenticated ;;
    prepare-scan) [ -f runtime-loaded ] || return 24; event prepare-scan; touch scan-prepared ;;
    scan-runtime) [ -f scan-prepared ] || return 25; event runtime-scan ;;
    report) event runtime-report; printf '{"blocked":false,"blockingVulnerabilities":0,"secrets":0}\n' > qualified/runtime-scan.json ;;
    trivy) event security-acceptance ;;
    *) printf 'UNEXPECTED_NODE_OPERATION\n' >&2; return 26 ;;
  esac
}
`;
  const directory=await mkdtemp(join(tmpdir(),'zevyrn-bootstrap-order-')),shell=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
  try{
    for(const scenario of ['valid','source-failure','download-failure','archive-failure','original-defect','normal']){
      const cwd=join(directory,scenario);await mkdir(join(cwd,'selection'),{recursive:true});await writeFile(join(cwd,'selection/selection.json'),'{}\n');await writeFile(join(cwd,'events.txt'),'');
      assert(!existsSync(join(cwd,'qualified/runtime/archive.oci.tar')),'Bootstrap starts without an archive');
      if(scenario==='normal'){await mkdir(join(cwd,'qualified/runtime'),{recursive:true});await mkdir(join(cwd,'qualified/builder'));await writeFile(join(cwd,'qualified/runtime/archive.oci.tar'),'authenticated upstream fixture');await writeFile(join(cwd,'archive-authenticated'),'upstream authentication');}
      const result=spawnSync(shell,['-c',controls+'\n'+(scenario==='original-defect'?original:load)+'\n'+scan+'\n'+security],{cwd,encoding:'utf8',env:{...process.env,CASE:scenario,RELEASE_OPERATION:scenario==='normal'?'release':'bootstrap-latest',RUNNER_TEMP:cwd.replaceAll('\\','/'),NODE_BIN:process.execPath.replaceAll('\\','/')}});
      const events=(await readFile(join(cwd,'events.txt'),'utf8')).trim().split('\n');
      if(['valid','normal'].includes(scenario)){assert.equal(result.status,0,result.stderr);assert(events.indexOf('runtime-load')<events.indexOf('prepare-scan'));assert(events.indexOf('prepare-scan')<events.indexOf('runtime-scan'));assert(events.indexOf('runtime-scan')<events.indexOf('security-acceptance'));
        if(scenario==='valid'){assert(events.indexOf('source-authentication')<events.indexOf('archive-download'));assert(events.indexOf('archive-download')<events.indexOf('archive-authentication'));assert(events.indexOf('archive-authentication')<events.indexOf('runtime-load'));}}
      else{assert.notEqual(result.status,0);assert(!events.includes('runtime-load'));assert(!events.includes('runtime-scan'));assert(!events.includes('security-acceptance'));
        if(scenario==='original-defect'){assert.match(result.stderr,/MISSING_ARCHIVE/);assert(!events.includes('archive-download'));t.diagnostic('Original reviewed order reproduced: MISSING_ARCHIVE before download; no runtime load/security acceptance.');}
        else if(scenario==='source-failure'){assert(events.includes('source-authentication'));assert(!events.includes('archive-download'));}
        else if(scenario==='download-failure'){assert(events.includes('archive-download'));assert(!events.includes('archive-authentication'));}
        else assert(events.includes('archive-authentication'));
      }
    }
    const stage=w.jobs.publish.steps.find(s=>s.name==='Stage flat publication evidence outside the sealed packet');assert.equal(stage.if,'always()');assert.equal(stage.run,'node scripts/release-integrity.mjs stage-publication qualified publication-evidence');
    const upload=w.jobs.publish.steps.find(s=>s.with?.name?.startsWith('release-publication-'));assert.equal(upload.if,'always()');assert.equal(upload.with.path,'publication-evidence/');
  }finally{await rm(directory,{recursive:true,force:true});}
});

test('actual scanner shell blocks reject bad bytes and executed versions before database access (local recording controls)', {skip:!existsSync('.github/workflows/quality-security.yml')&&'Workflow contracts run on the source checkout'},async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),identity=JSON.parse(await read('scripts/ci-toolchain.json')).trivy;
  const directory=await mkdtemp(join(tmpdir(),'zevyrn-scanner-control-'));
  const shell=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
  const posix=path=>path.replaceAll('\\','/');
  const fixture=Buffer.from('synthetic archive; not an executable scanner'),digest=createHash('sha256').update(fixture).digest('hex');
  const executable='#!/bin/bash\nset -eu\nif [[ " $* " == *" version "* ]]; then printf "execute-version\\n" >> "$CALLS_FILE"; printf \'{"Version":"%s"}\\n\' "$EXECUTED_VERSION"; else printf "database\\n" >> "$CALLS_FILE"; fi\n';
  // Synthetic transport and executable only. Real sha256sum and the production
  // source-relative version validator execute; no network or real Trivy is used.
  const controls='curl() { printf "download\\n" >> "$CALLS_FILE"; cp "$FIXTURE_ARCHIVE" "$RUNNER_TEMP/trivy.tar.gz"; cp "$FIXTURE_ARCHIVE" "$RUNNER_TEMP/monitor-trivy.tar.gz"; }\ntar() { printf "extract\\n" >> "$CALLS_FILE"; }\nnode() { if [[ "$2" == toolchain ]]; then printf "%s %s\\n" "$EXPECTED_VERSION" "$EXPECTED_SHA"; elif [[ "$2" == monitor-scanner ]]; then printf "receipt\\n" >> "$CALLS_FILE"; else "$NODE_BIN" "$SOURCE_CLI" "${@:2}"; fi; }\n';
  try{
    for(const [file,job] of [['quality-security','quality-image'],['release','qualify'],['quality-security','published-image']]){
      const script=yaml.parse(await read('.github/workflows/'+file+'.yml')).jobs[job].steps.find(s=>s.id==='scanner').run;
      for(const scenario of ['valid','checksum','version']){
        const run=join(directory,file+'-'+job+'-'+scenario);await mkdir(join(run,'trivy-bin'),{recursive:true});await mkdir(join(run,'monitor-trivy-bin'));await mkdir(join(run,'artifacts/security'),{recursive:true});await mkdir(join(run,'qualified'));
        await writeFile(join(run,'fixture.tar.gz'),fixture);await writeFile(join(run,'calls.txt'),'');
        for(const path of ['trivy','trivy-bin/trivy','monitor-trivy-bin/trivy'])await writeFile(join(run,path),executable);
        const result=spawnSync(shell,['-e','-u','-o','pipefail','-c','chmod +x "$RUNNER_TEMP/trivy" "$RUNNER_TEMP/trivy-bin/trivy" "$RUNNER_TEMP/monitor-trivy-bin/trivy"\n'+controls+script],{cwd:run,encoding:'utf8',env:{...process.env,RUNNER_TEMP:posix(run),GITHUB_PATH:posix(join(run,'github-path')),FIXTURE_ARCHIVE:posix(join(run,'fixture.tar.gz')),CALLS_FILE:posix(join(run,'calls.txt')),EXPECTED_VERSION:identity.version,EXPECTED_SHA:scenario==='checksum'?'0'.repeat(64):digest,EXECUTED_VERSION:scenario==='version'?'99.0.0':identity.version,NODE_BIN:posix(process.execPath),SOURCE_CLI:posix(fileURLToPath(new URL('../scripts/ci-security.mjs',import.meta.url)))}});
        const calls=await readFile(join(run,'calls.txt'),'utf8');
        if(scenario==='valid'){assert.equal(result.status,0,result.stderr);assert(calls.includes('database'));assert(calls.indexOf('execute-version')<calls.indexOf('database'));}
        else{assert.notEqual(result.status,0);assert(!calls.includes('database'));if(scenario==='checksum')assert(!calls.includes('extract')&&!calls.includes('execute-version'));else assert(calls.includes('execute-version'));}
      }
    }
  }finally{await rm(directory,{recursive:true,force:true});}
});

test('Dependabot keeps three weekly ecosystems, prompt security updates and separately reviewed compiler changes',sourceCheckoutOnly,async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle');
  const config=yaml.parse(await read('.github/dependabot.yml'));
  assert.deepEqual(Object.keys(config).sort(),['updates','version']);assert.equal(config.version,2);
  assert(Array.isArray(config.updates));assert.equal(config.updates.length,3);
  assert.deepEqual(config.updates.map(update=>update['package-ecosystem']).sort(),['docker','github-actions','npm']);
  for(const update of config.updates){
    const keys=['directory','open-pull-requests-limit','package-ecosystem','schedule'];
    if(update['package-ecosystem']!=='docker')keys.push('groups');
    // No ignored dependencies, credentials, custom hooks, cooldown or alternate targets.
    assert.deepEqual(Object.keys(update).sort(),keys.sort());
    assert.equal(update.directory,'/');assert.deepEqual(update.schedule,{interval:'weekly',day:'monday',time:'09:00',timezone:'Etc/UTC'});
  }
  const byEcosystem=Object.fromEntries(config.updates.map(update=>[update['package-ecosystem'],update]));
  assert.equal(byEcosystem.npm['open-pull-requests-limit'],3);
  assert.equal(byEcosystem.docker['open-pull-requests-limit'],2);
  assert.equal(byEcosystem['github-actions']['open-pull-requests-limit'],3);
  assert.deepEqual(byEcosystem.npm.groups,{
    'npm-maintenance':{'applies-to':'version-updates',patterns:['*'],'exclude-patterns':['@typescript/typescript6'],'update-types':['minor','patch']},
    'npm-security':{'applies-to':'security-updates',patterns:['*']}
  });
  assert.deepEqual(byEcosystem['github-actions'].groups,{
    'actions-maintenance':{'applies-to':'version-updates',patterns:['*'],'update-types':['minor','patch']}
  });
  const workflows=(await readdir(new URL('../.github/workflows/',import.meta.url))).filter(file=>/\.ya?ml$/.test(file)).map(file=>'.github/workflows/'+file);
  assert.deepEqual(workflows.sort(),['.github/workflows/quality-security.yml','.github/workflows/release.yml','.github/workflows/security-maintenance.yml']);
  const uses=async path=>{
    const workflow=yaml.parse(await read(path));
    return Object.values(workflow.jobs).flatMap(job=>job.steps.flatMap(step=>step.uses?[step.uses]:[]));
  };
  const maintained=(await Promise.all(workflows.map(uses))).flat();
  assert(maintained.length>0);assert(maintained.every(action=>/^[^@]+@[0-9a-f]{40}$/.test(action)));
});

test('quality retains exact image/browser coverage with read-only fork-safe artifact transport', {skip:!existsSync('.github/workflows/quality-security.yml')&&'Workflow contracts run on the source checkout'},async()=>{
  const require=createRequire(import.meta.url),{yaml}=require('playwright-core/lib/utilsBundle');
  const workflow=yaml.parse(await read('.github/workflows/quality-security.yml'));
  assert.deepEqual(workflow.permissions,{contents:'read'});
  assert(!workflow.on.pull_request_target&&!workflow.on.workflow_run);
  assert(Object.hasOwn(workflow.on,'pull_request'));assert(Object.hasOwn(workflow.on,'push'));
  assert.equal(workflow.env.QUALITY_SOURCE,'${{ github.event.pull_request.head.sha || github.sha }}');
  assert.deepEqual(Object.keys(workflow.jobs).sort(),['browser','published-image','quality-image']);
  const image=workflow.jobs['quality-image'],browser=workflow.jobs.browser;
  assert.equal(browser.needs,'quality-image');assert.deepEqual(browser.permissions,{contents:'read',actions:'read'});
  for(const job of [image,browser]) {
    assert(!job.environment&&!job.secrets);
    const checkout=job.steps.find(step=>step.uses?.startsWith('actions/checkout@'));
    assert.equal(checkout.with.ref,'${{ env.QUALITY_SOURCE }}');assert.equal(checkout.with['persist-credentials'],false);
    for(const step of job.steps)assert(!step['continue-on-error']);
    assert(!JSON.stringify(job).includes('secrets.'));
  }
  const script=image.steps.map(step=>step.run??'').join('\n');
  for(const text of ['type=oci,dest=artifacts/security/archive.oci.tar','--provenance=mode=min','release-integrity.mjs loaded','release-integrity.mjs assets','prepare-scan','scan-runtime','sbom-runtime','quality-record','ci-security.mjs trivy','--target build --load','--driver docker-container'])assert(script.includes(text),text);
  for(const text of ['npm test','tsc6 --noEmit','ZEVYRN_COMPOSE_BIN','compilerPolicy','npm audit','container-hardening','graceful-stop'])assert(script.includes(text),text);
  const packet=image.steps.find(step=>step.id==='packet');assert.equal(packet.with.name,'quality-runtime-${{ github.run_id }}-${{ github.run_attempt }}');
  assert.equal(image.outputs.artifact_digest,'sha256:${{ steps.packet.outputs.artifact-digest }}');
  const diagnostics=image.steps.find(step=>step.with?.name==='security-evidence');assert.equal(diagnostics.if,'always()');
  assert(!/archive\.oci|identity\.json|assets\//.test(diagnostics.with.path));
  const transport=browser.steps.find(step=>step.name==='Authenticate exact same-run artifact before extraction').run;
  assert(transport.indexOf('quality-artifact')<transport.indexOf('quality-zip'));
  assert.match(transport,/quality-zip \$zip \$env:ARTIFACT_DIGEST packet\n\s*if \(\$LASTEXITCODE -ne 0\)/);
  assert(!transport.includes('Expand-Archive'));
  assert(transport.indexOf('quality-verify')>transport.indexOf('quality-zip'));
  const browserScript=browser.steps.map(step=>step.run??'').join('\n');
  assert(!browserScript.includes('npm run build'));
  assert(browserScript.includes('packet/assets'));assert(browserScript.includes('release-integrity.mjs browser packet'));assert(browserScript.includes('quality-browser-result'));
});

test('retired release entry points are absent and active manual recovery contracts remain available',sourceCheckoutOnly,async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle');
  const retired=['qualify-maintenance-image.yml','publish-maintenance-image.yml','publish-qualified-image.yml','ghcr-readonly-diagnostic.yml'];
  for(const file of retired)assert(!existsSync('.github/workflows/'+file),file+' must remain retired');
  const files=(await readdir(new URL('../.github/workflows/',import.meta.url))).filter(f=>/\.ya?ml$/.test(f)).sort();
  assert.deepEqual(files,['quality-security.yml','release.yml','security-maintenance.yml']);
  for(const file of files){const text=await read('.github/workflows/'+file);for(const target of retired)assert(!text.includes(target),'Active workflow references '+target);}
  const guide=await read('docs/RELEASING.md'),security=await read('SECURITY.md');
  const [active,restoration]=guide.split('### Superseded maintenance workflow retirement');
  assert(restoration,'Git restoration guidance must remain available');
  for(const target of retired){assert(!active.includes(target));assert(!security.includes(target));assert(restoration.includes(target));}
  for(const anchor of ['68185dec898da5da50a90f7c1ba3613c429d4493','3cf7506af15e95b0500cd9389d5f33ff6a92209c','34eb64f75a8b6513f15b6501532964f5203b465b'])assert(restoration.includes(anchor),'Missing historical restoration identity');
  const quality=yaml.parse(await read('.github/workflows/quality-security.yml'));
  assert(Object.hasOwn(quality.on,'workflow_dispatch'));assert.deepEqual(quality.on.push,{branches:['main']});
  assert(Object.hasOwn(quality.on,'pull_request'));
  const release=yaml.parse(await read('.github/workflows/release.yml'));
  assert.deepEqual(release.on.workflow_dispatch.inputs.quality_run_id,{description:'Exact successful main quality run; no automatic substitution',required:true,type:'string'});
  const resolve=release.jobs.resolve.steps.find(s=>s.id==='select');
  assert.equal(resolve.env.QUALITY_RUN_ID,'${{ inputs.quality_run_id }}');
  assert(resolve.run.includes('node scripts/release-integrity.mjs combined-resolve selection.json'));assert(resolve.run.includes('bootstrap-resolve selection.json'));
  const seal=release.jobs.qualify.steps.find(s=>s.id==='seal');assert(seal.run.includes('node scripts/release-integrity.mjs combined-seal qualified'));assert(seal.run.includes('bootstrap-seal qualified'));
  const packet=release.jobs.qualify.steps.find(s=>s.id==='packet');
  assert.equal(packet.with.path,'qualified/');assert.equal(packet.with['if-no-files-found'],'error');
  assert.equal(packet.with.name,'release-qualified-${{ github.run_id }}-${{ github.run_attempt }}');
});

async function assertHistoricalToolingRetired(root) {
  for(const path of ['scripts/release-controller','scripts/prepare-qualified-source.py','tests/test_qualified_source_preparation.py'])
    assert(!existsSync(join(root,path)),'Retired historical tooling remains: '+path);
  const pkg=JSON.parse(await readFile(join(root,'package.json'),'utf8'));
  const scripts=(await readdir(join(root,'scripts'))).filter(name=>name.endsWith('.mjs')).map(name=>'scripts/'+name);
  const followups=(await readdir(join(root,'.github/workflows'))).filter(name=>/\.ya?ml$/.test(name)&&!['quality-security.yml','release.yml'].includes(name)).map(name=>'.github/workflows/'+name);
  const active=[['package scripts',JSON.stringify(pkg.scripts)],...await Promise.all([
    '.github/workflows/quality-security.yml','.github/workflows/release.yml',...followups,'Dockerfile',...scripts
  ].map(async path=>[path,await readFile(join(root,path),'utf8')]))];
  for(const [path,text] of active)
    assert(!/release-controller|prepare-qualified-source|test_qualified_source_preparation/.test(text),'Active '+path+' references retired historical tooling');
}

test('historical controller and preparer are retired while archival authority and restoration contracts remain available',sourceCheckoutOnly,async()=>{
  await assertHistoricalToolingRetired(fileURLToPath(new URL('../',import.meta.url)));
  const guide=await read('docs/qualified-source-preparation.md'),release=await read('docs/RELEASING.md');
  for(const text of [guide,release]){
    for(const anchor of ['43d8ecede734e43fbbe896beed474046c563296d','1f2b502f2281be42653801538bb92fcd1ae0921c','separate authorization','private/internal-network','external','restor'])assert(text.includes(anchor),anchor);
  }
  const mappings=['SECURITY.md','package-lock.json','package.json','public/styles.css','public/theme.js','scripts/ci-security.mjs','scripts/compiler-integrity.json','scripts/verify-compiler.mjs','tests/advanced.test.mjs','tests/approved-theme-tokens.json','tests/browser-focus-copy.mjs','tests/browser-profiles.mjs','tests/browser-themes.mjs','tests/browser-ui-corrections.mjs','tests/ci-security.test.mjs','tests/release-config.test.mjs','tests/theme.test.mjs'];
  assert.deepEqual([...guide.matchAll(/^\| `([^`]+)` \| (?:Yes|No) \|$/gm)].map(match=>match[1]),mappings);
  for(const contract of ['EXTERNAL_BOOTSTRAP_REQUIRED','97-file','100-file','CRLF','qualification-dk02-20261019-02/source/','QUALIFIED_PREPARATION_TEST_TEMPLATE'])assert(guide.includes(contract),contract);
});

test('historical tooling retirement rejects reintroduced entries, active consumers and missing required resources',async()=>{
  const root=await mkdtemp(join(tmpdir(),'zevyrn-retirement-'));
  try{
    for(const directory of ['scripts','tests','.github/workflows'])await mkdir(join(root,directory),{recursive:true});
    const initial={'package.json':JSON.stringify({scripts:{build:'node scripts/active.mjs'}}),'Dockerfile':'FROM scratch\n','.github/workflows/quality-security.yml':'name: quality\n','.github/workflows/release.yml':'name: release\n','scripts/active.mjs':'export const active=true;\n'};
    for(const [path,text] of Object.entries(initial))await writeFile(join(root,path),text);
    await assertHistoricalToolingRetired(root);
    for(const path of ['scripts/release-controller','scripts/prepare-qualified-source.py','tests/test_qualified_source_preparation.py']){
      if(path==='scripts/release-controller')await mkdir(join(root,path));else await writeFile(join(root,path),'retired entry fixture\n');
      await assert.rejects(()=>assertHistoricalToolingRetired(root),error=>error instanceof assert.AssertionError&&error.message.includes('Retired historical tooling remains: '+path));
      await rm(join(root,path),{recursive:true});
    }
    for(const [path,text] of [['.github/workflows/quality-security.yml','run: python scripts/release-controller/workflow.py\n'],['.github/workflows/release.yml','run: python scripts/prepare-qualified-source.py\n'],['package.json',JSON.stringify({scripts:{build:'python scripts/prepare-qualified-source.py'}})],['scripts/active.mjs',"import './release-controller/helper.mjs';\n"]]){
      await writeFile(join(root,path),text);
      const label=path==='package.json'?'package scripts':path;
      await assert.rejects(()=>assertHistoricalToolingRetired(root),error=>error instanceof assert.AssertionError&&error.message.includes('Active '+label+' references retired historical tooling'));
      await writeFile(join(root,path),initial[path]);
    }
    for(const path of ['package.json','.github/workflows/quality-security.yml','.github/workflows/release.yml','Dockerfile']){
      await rm(join(root,path));
      await assert.rejects(()=>assertHistoricalToolingRetired(root),error=>error.code==='ENOENT'&&error.path===join(root,path));
      await writeFile(join(root,path),initial[path]);
    }
    await assertHistoricalToolingRetired(root);
  }finally{await rm(root,{recursive:true,force:true});}
});

test('combined release isolates manual verification and requires exact source-version publication', sourceCheckoutOnly,async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle');
  const w=yaml.parse(await read('.github/workflows/release.yml'));
  assert.deepEqual(Object.keys(w.on).sort(),['push','workflow_dispatch']);assert.deepEqual(w.on.push,{tags:['v*']});
  assert.deepEqual(Object.keys(w.on.workflow_dispatch.inputs),['operation','quality_run_id']);
  assert.deepEqual(w.on.workflow_dispatch.inputs.operation.options,['verify','release','bootstrap-latest']);assert.equal(w.on.workflow_dispatch.inputs.operation.default,'verify');
  assert.deepEqual(w.permissions,{});assert.equal(w.env.LIVE_PUBLICATION_ENABLED,'true');
  assert.equal(w.concurrency.group,'zevyrn-ghcr-stable-publication');assert.equal(w.concurrency['cancel-in-progress'],false);
  assert.deepEqual(Object.keys(w.jobs),['resolve','qualify','publish','consumer']);
  const {resolve:resolveJob,qualify,publish,consumer}=w.jobs;
  for(const job of [resolveJob,qualify]){assert.deepEqual(job.permissions,{contents:'read',actions:'read'});assert(!job.environment&&!job.secrets);}
  assert.deepEqual(publish.needs,['resolve','qualify']);assert.deepEqual(publish.permissions,{contents:'read',actions:'read',packages:'write'});
  assert.equal(publish.environment,'zevyrn-ghcr-publication');
  assert(publish.if.includes("github.ref == format('refs/tags/v{0}', needs.resolve.outputs.version)"));assert(publish.if.includes("inputs.operation == 'bootstrap-latest'"));assert(publish.if.includes("needs.resolve.outputs.publish == 'false'"));
  assert.deepEqual(consumer.permissions,{});assert.deepEqual(consumer.needs,['qualify','publish']);assert(!consumer.environment);
  const all=JSON.stringify(w);assert(!all.includes('secrets.')&&!all.includes('vars.')&&!all.includes('pull_request_target'));
  for(const job of Object.values(w.jobs))for(const step of job.steps){assert(!step['continue-on-error']);if(step.uses?.startsWith('actions/checkout@')){assert.equal(step.with['persist-credentials'],false);assert.equal(step.with['fetch-depth'],0);}}
  const script=qualify.steps.map(s=>s.run??'').join('\n');
  for(const required of ['combined-resolve','cmp selection/selection.json','combined-fetch','prepare-scan','scan-runtime','scan-builder','ci-security.mjs trivy','combined-seal','--download-db-only'])assert(script.includes(required),required);
  assert(!/docker (?:build|buildx build)|npm (?:test|run build)|release-integrity\.mjs browser/.test(script));
  const gate=qualify.steps.find(s=>s.id==='security');assert(gate.run.includes('steps.runtime_scan.outcome')&&gate.run.includes('steps.builder_scan.outcome'));
  const diagnostics=qualify.steps.find(s=>s.with?.name?.startsWith('release-security-'));assert.equal(diagnostics.if,'always()');
  assert(!/raw\.json|\.tar|assets\//.test(diagnostics.with.path));
  const promotion=publish.steps.map(s=>s.run??'').join('\n');
  assert(promotion.includes('combined-download'));assert(promotion.indexOf('combined-revalidate')<promotion.indexOf('skopeo login'));
  assert(promotion.includes('publish-stable qualified'));const implementation=await read('scripts/release-integrity.mjs');assert(implementation.includes("'copy','--all','--preserve-digests'"));assert(implementation.indexOf('validateVersionCollision({Repository:')<implementation.indexOf('await io.copy(target.version)'));
  assert(!/docker build|npm test|release-integrity\.mjs browser/.test(promotion));
  const anonymous=consumer.steps.map(s=>s.run??'').join('\n');
  assert(anonymous.includes('mktemp -d')&&anonymous.includes("printf '{}\\n'"));assert(anonymous.includes('unset DOCKER_AUTH_CONFIG REGISTRY_AUTH_FILE GH_TOKEN GITHUB_TOKEN'));
  assert.equal((anonymous.match(/docker pull --platform linux\/amd64/g)||[]).length,6); // two recorded commands plus two actual pulls
  assert(!/login|secrets\.|github\.token|download-artifact|checkout@/.test(JSON.stringify(consumer)));
  assert(anonymous.includes('tagExitCode')&&anonymous.includes('digestExitCode')&&anonymous.includes('docker version'));
});

// Local evaluation of the current condition's Boolean/string subset, using
// canonical strings, plus GitHub's implicit success() dependency requirement.
// This is not a hosted Actions expression engine or a hosted execution test.
function locallyEligible(job,context){
  const dependencies=Array.isArray(job.needs)?job.needs:job.needs?[job.needs]:[];
  if(!dependencies.every(name=>context.needs[name]?.result==='success'))return false;
  if(job.if===undefined)return true;
  const expression=job.if.match(/^\$\{\{\s*([\s\S]*?)\s*\}\}$/)?.[1];assert(expression);
  const evaluate=new Function('github','needs','inputs','vars','env','startsWith','format','return Boolean('+expression+');');
  return evaluate(context.github,context.needs,context.inputs,context.vars,context.env,(value,prefix)=>value.startsWith(prefix),(template,value)=>template.replace('{0}',value));
}
const publicationContext=(event,ref,operation)=>({
  github:{event_name:event,ref},inputs:{operation},vars:{},env:{LIVE_PUBLICATION_ENABLED:'true'},
  needs:{resolve:{result:'success',outputs:{publish:'true',version}},qualify:{result:'success',outputs:{version}}}
});

test('bootstrap latest uses the existing protected owner gate only for explicit successful main dispatch',sourceCheckoutOnly,async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(await read('.github/workflows/release.yml'));
  const c=publicationContext('workflow_dispatch','refs/heads/main','bootstrap-latest');c.needs.resolve.outputs.publish='false';c.needs.resolve.outputs.bootstrap='true';
  assert.equal(locallyEligible(w.jobs.publish,c),true);
  for(const mutate of [c=>c.inputs.operation='verify',c=>c.inputs.operation='release',c=>c.github.event_name='pull_request',c=>c.github.event_name='push',c=>c.github.ref='refs/heads/feature',c=>c.github.ref='refs/tags/v1.2.4',c=>c.needs.resolve.outputs.bootstrap='false',c=>c.needs.resolve.outputs.publish='true',c=>c.needs.qualify.result='failure',c=>c.needs.qualify.result='cancelled',c=>c.needs.qualify.result='skipped',c=>c.needs.qualify.outputs.version='2.0.0']){const bad=structuredClone(c);mutate(bad);assert.equal(locallyEligible(w.jobs.publish,bad),false);}
  assert.equal(w.jobs.publish.environment,'zevyrn-ghcr-publication');assert.deepEqual(w.jobs.publish.permissions,{contents:'read',actions:'read',packages:'write'});
  assert.equal(w.concurrency.group,'zevyrn-ghcr-stable-publication');assert.equal(w.concurrency['cancel-in-progress'],false);
  assert.deepEqual(Object.keys(w.jobs),['resolve','qualify','publish','consumer']);
  const anonymous=w.jobs.consumer.steps.map(s=>s.run??'').join('\n');for(const required of ['LATEST_CONFIG','EXPECTED_LATEST','LATEST_SOURCE','LATEST_VERSION','latestExitCode','latest-image.json'])assert(anonymous.includes(required));
  assert.deepEqual(w.jobs.consumer.permissions,{});assert(!JSON.stringify(w.jobs.consumer).includes('github.token'));
  const impl=await read('scripts/release-integrity.mjs');for(const required of ["'published-alias'","historicalPromotionRenewed:false",'bootstrapTarget()',"'bootstrap-revalidate'",'Latest lacks authenticated protected publication evidence'])assert(impl.includes(required));
});

test('activated publication condition rejects inconsistent resolver outputs outside exact release entry points', sourceCheckoutOnly,async t=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(await read('.github/workflows/release.yml')),job=w.jobs.publish;
  assert.doesNotMatch(job.if,/^\$\{\{\s*false\s*&&/);assert.equal(w.env.LIVE_PUBLICATION_ENABLED,'true');
  const cases=[
    ['version-tag push',publicationContext('push','refs/tags/v'+version),true],
    ['manual release',publicationContext('workflow_dispatch','refs/tags/v'+version,'release'),true],
    ['manual verification',publicationContext('workflow_dispatch','refs/heads/main','verify'),false],
    ['main push',publicationContext('push','refs/heads/main'),false],
    ['pull request',publicationContext('pull_request','refs/pull/4/merge'),false],
    ['verification from tag',publicationContext('workflow_dispatch','refs/tags/v'+version,'verify'),false],
    ['release from main',publicationContext('workflow_dispatch','refs/heads/main','release'),false],
    ['previous tag',publicationContext('push','refs/tags/v1.2.3'),false],
    ['future tag',publicationContext('push','refs/tags/v9.9.9'),false],
    ['lookalike tag',publicationContext('push','refs/tags/v'+version+'-rc1'),false],
    ['PR with tag ref',publicationContext('pull_request','refs/tags/v'+version,'release'),false],
    ['schedule with tag ref',publicationContext('schedule','refs/tags/v'+version,'release'),false],
    ['missing manual operation',publicationContext('workflow_dispatch','refs/tags/v'+version),false]
  ];
  // Evaluate the actual parsed job expression, with GitHub's implicit successful
  // needs requirement. A forged resolver output cannot change event/ref/mode.
  for(const [name,context,eligible] of cases){
    assert.equal(locallyEligible(job,context),eligible,name+' actual condition');
    t.diagnostic(name+': eligible='+eligible+' (local evaluation)');
    for(const override of [
      c=>c.vars.LIVE_PUBLICATION_ENABLED='true',
      c=>c.env.LIVE_PUBLICATION_ENABLED='true',
      c=>Object.assign(c.inputs,{LIVE_PUBLICATION_ENABLED:'true',publish:true}),
      c=>c.needs.resolve.outputs.publish='true',
      c=>{c.vars.LIVE_PUBLICATION_ENABLED='true';c.env.LIVE_PUBLICATION_ENABLED='true';Object.assign(c.inputs,{LIVE_PUBLICATION_ENABLED:'true',publish:true});c.needs.resolve.outputs.publish='true';}
    ]){const changed=structuredClone(context);override(changed);assert.equal(locallyEligible(job,changed),eligible,name+' runtime override');}
    for(const dependency of ['resolve','qualify'])for(const outcome of ['failure','cancelled','skipped','in_progress',undefined]){const changed=structuredClone(context);changed.needs[dependency].result=outcome;assert.equal(locallyEligible(job,changed),false,name+' incomplete '+dependency);}
  }
  for(const output of ['',false,true,'false','TRUE',"true' || true"]){const c=publicationContext('push','refs/tags/v'+version);c.needs.resolve.outputs.publish=output;assert.equal(locallyEligible(job,c),false);}
  const noOutput=publicationContext('push','refs/tags/v'+version);delete noOutput.needs.resolve.outputs.publish;assert.equal(locallyEligible(job,noOutput),false);
  const noDependency=publicationContext('push','refs/tags/v'+version);delete noDependency.needs.qualify;assert.equal(locallyEligible(job,noDependency),false);
});

test('consumer success dependencies remain enforced and manual read-only qualification remains available', {skip:!existsSync('.github/workflows/release.yml')&&'Workflow contracts run on the source checkout'},async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(await read('.github/workflows/release.yml'));
  assert.deepEqual(w.jobs.consumer.needs,['qualify','publish']);assert.equal(w.jobs.consumer.if,undefined);
  const context=publicationContext('workflow_dispatch','refs/heads/main','verify');context.needs.publish={result:'success'};
  assert.equal(locallyEligible(w.jobs.consumer,context),true);
  for(const name of ['qualify','publish'])for(const outcome of ['failure','cancelled','skipped']){const c=structuredClone(context);c.needs[name].result=outcome;assert.equal(locallyEligible(w.jobs.consumer,c),false,name+' '+outcome);}
  assert.equal(w.jobs.qualify.needs,'resolve');assert.equal(w.jobs.qualify.if,undefined);
  assert.equal(locallyEligible(w.jobs.resolve,context),true);assert.equal(locallyEligible(w.jobs.qualify,context),true);
  assert.equal(locallyEligible(w.jobs.publish,context),false);
  for(const name of ['resolve','qualify']){assert.deepEqual(w.jobs[name].permissions,{contents:'read',actions:'read'});assert(!w.jobs[name].environment);}
});

test('main-only builder retention is separate, scan-bound, success-only and absent from PR/Windows transfers', {skip:!existsSync('.github/workflows/quality-security.yml')&&'Workflow contracts run on the source checkout'},async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(await read('.github/workflows/quality-security.yml'));
  const steps=w.jobs['quality-image'].steps,retain=steps.find(s=>s.name==='Retain exact main builder OCI without rebuilding'),upload=steps.find(s=>s.id==='retained_builder'),reference=steps.find(s=>s.name==='Bind main builder artifact to quality evidence');
  const mainOnly="${{ github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch') }}";
  assert.equal(retain.if,mainOnly);assert.equal(upload.if,mainOnly);assert.equal(reference.if,"${{ steps.retained_builder.outcome == 'success' }}");
  assert(retain.run.includes('retain-builder')&&retain.run.includes('$RUNNER_TEMP/builder.tar'));assert(!/buildx|docker build|skopeo copy/.test(retain.run));
  const build=steps.find(s=>s.id==='images').run;
  assert(build.includes('--target build --provenance=false --output "type=oci,dest=$RUNNER_TEMP/retained-builder/builder.oci.tar"'));
  assert(build.includes('"oci-archive:$RUNNER_TEMP/retained-builder/builder.oci.tar" docker-daemon:zevyrn-ci-builder:latest'));
  for(const [before,after] of [['inspect-builder','skopeo copy'],['skopeo copy','builder-loaded'],['builder-loaded','docker save -o "$RUNNER_TEMP/builder.tar"']])assert(build.indexOf(before)<build.indexOf(after));
  const diagnostics=steps.find(s=>s.with?.name==='security-evidence');assert(diagnostics.with.path.includes('artifacts/security/builder-inspection.json'));
  assert.equal(upload.with.name,'quality-builder-${{ github.run_id }}-${{ github.run_attempt }}');assert.equal(upload.with.path,'${{ runner.temp }}/retained-builder/');assert.equal(upload.with['retention-days'],7);
  assert(steps.indexOf(upload)>steps.findIndex(s=>s.id==='hardening'));assert(steps.indexOf(upload)>steps.findIndex(s=>s.id==='security'));assert(steps.indexOf(upload)>steps.findIndex(s=>s.id==='quality_record'));
  assert(reference.run.includes('builder-reference.json'));assert(reference.run.includes('quality-record'));assert(steps.indexOf(reference)<steps.findIndex(s=>s.id==='packet'));
  assert(!JSON.stringify(w.jobs.browser).includes('quality-builder-'));assert.equal(steps.find(s=>s.id==='packet').with.path,'artifacts/security/');
});

test('builder export shell selects one build per role and preserves the PR path (recording stubs, no Engine)', {skip:!existsSync('.github/workflows/quality-security.yml')&&'Workflow contracts run on the source checkout'},async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(await read('.github/workflows/quality-security.yml')),script=w.jobs['quality-image'].steps.find(s=>s.id==='images').run;
  const conditional=script.match(/if \[\[ "\$GITHUB_REF"[\s\S]*?\nfi\n/)?.[0];assert(conditional);
  const runtime=script.split('\n').find(line=>line.startsWith('docker buildx build --platform linux/amd64 --provenance=mode=min'));assert(runtime);
  const directory=await mkdtemp(join(tmpdir(),'zevyrn-builder-control-')),calls=join(directory,'calls.txt');
  const shell=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
  const functions='record() { printf "%s" "$1" >> "$CALLS_FILE"; shift; printf " <%s>" "$@" >> "$CALLS_FILE"; printf "\\n" >> "$CALLS_FILE"; }\ndocker() { record docker "$@"; }\nskopeo() { record skopeo "$@"; }\nnode() { record node "$@"; }\nmkdir() { record mkdir "$@"; }\n';
  try{
    for(const [ref,event,canonical] of [['refs/heads/main','push',true],['refs/heads/main','workflow_dispatch',true],['refs/pull/5/merge','pull_request',false],['refs/heads/main','schedule',false],['refs/heads/feature','workflow_dispatch',false]]){
      await writeFile(calls,'');
      const r=spawnSync(shell,['-e','-u','-o','pipefail','-c',functions+conditional+runtime],{encoding:'utf8',env:{...process.env,GITHUB_REF:ref,GITHUB_EVENT_NAME:event,RUNNER_TEMP:directory.replaceAll('\\','/'),CALLS_FILE:calls.replaceAll('\\','/'),QUALITY_SOURCE:'a'.repeat(40)}});assert.equal(r.status,0,r.stderr);
      const recorded=await readFile(calls,'utf8'),builds=recorded.split('\n').filter(line=>line.startsWith('docker <buildx> <build>'));assert.equal(builds.length,2,ref+' '+event);
      assert.equal(builds[0].includes('<--output>'),canonical);assert.equal(builds[0].includes('<--load>'),!canonical);
      assert.equal(recorded.includes('<inspect-builder>'),canonical);assert.equal(recorded.includes('<builder-loaded>'),canonical);
      assert(!recorded.includes('docker-daemon:zevyrn-ci-builder:latest> <oci-archive:'));
    }
  }finally{await rm(directory,{recursive:true,force:true});}
});

test('standalone is loopback-only; HTTPS alternatives do not publish the backend', async () => {
  const local = await read('compose.yaml');
  assert.match(local, /127\.0\.0\.1:\$\{KEYSMITH_PORT:-18080\}:8080/);
  for (const name of ['compose.yaml','compose.traefik.yaml','compose.caddy.yaml']) {
    const config = await read(name);
    const app = config.split(/\n  (?:traefik|caddy):/)[0];
    assert.match(app, /build:\n\s+context: \./);
    for (const value of ['platform: linux/amd64','pull_policy: never','user: "10001:10001"','read_only: true','cap_drop: [ALL]','no-new-privileges:true','pids_limit: 128','mem_limit: 128m','/tmp:rw,noexec,nosuid,size=16m,mode=1777','http://127.0.0.1:8080/healthz']) assert.ok(app.includes(value), name+': '+value);
    assert.doesNotMatch(config, /container_name:|privileged:\s*true|docker\.sock|network_mode:\s*host/);
    if (name !== 'compose.yaml') {
      assert.doesNotMatch(app, /^\s+ports:/m);
      assert.match(config, /:443:8443\/tcp/);
      assert.match(config, /user: "65532:65532"/);
      assert.match(config, /driver: bridge/);
      assert.doesNotMatch(config, /internal:\s*true/);
      assert.match(config, /create_host_path: false/);
    }
  }
});

test('Docker build retains regression inputs and bundles application and data licenses', async () => {
  const [build,runtime] = (await read('Dockerfile')).split(/\nFROM nginx:/);
  assert.match(build,/RUN npm ci --no-audit --no-fund/);
  assert.match(build,/RUN npm test/);
  assert.match(build,/COPY compose\.yaml compose\.traefik\.yaml compose\.caddy\.yaml \.gitignore \.dockerignore Dockerfile LICENSE \.\//);
  assert.match(build,/COPY examples \.\/examples/);
  assert.doesNotMatch(runtime,/COPY (?:compose|tests|scripts|examples)/);
  assert.match(runtime,/USER 10001:10001/);
  assert.equal(await read('dist/licenses/LICENSE.txt'),await read('LICENSE'));
  assert.equal(await read('dist/licenses/ESDB-Copyright.txt'),await read('data/ESDB-Copyright.txt'));
  assert.equal(await read('dist/licenses/CC-BY-4.0.txt'),await read('data/CC-BY-4.0.txt'));
});

test('builder pins supported npm maintenance before lockfile installation without runtime changes', async () => {
  const dockerfile = await read('Dockerfile');
  const [builder, runtime] = dockerfile.split(/\nFROM nginx:/);
  const install = 'npm install --global /tmp/zevyrn-npm-tool/npm-11.21.1.tgz --ignore-scripts --no-audit --no-fund';
  assert.ok(builder.includes(install));
  assert.match(builder, /test "\$\(npm --version\)" = "11\.21\.1"/);
  assert.ok(builder.indexOf(install) < builder.indexOf('COPY package.json package-lock.json ./'));
  assert.match(builder, /RUN npm ci --no-audit --no-fund/);
  assert.doesNotMatch(builder, /npm (?:update|audit fix)|--force|--legacy-peer-deps/);
  assert.doesNotMatch(runtime, /npm install|npm@11\.21\.1/);
  assert.equal(JSON.parse(await read('package.json')).devDependencies['@typescript/typescript6'], '6.0.2');
  assert.equal(JSON.parse(await read('package.json')).devDependencies.typescript, undefined);
  const lock = JSON.parse(await read('package-lock.json'));
  assert.equal(lock.packages['node_modules/@typescript/typescript6'].version, '6.0.2');
  assert.equal(lock.packages['node_modules/@typescript/old'].name, 'typescript');
  assert.equal(lock.packages['node_modules/@typescript/old'].version, '6.0.3');
  assert.equal(lock.packages['node_modules/@typescript/typescript6'].dependencies['@typescript/old'], 'npm:typescript@^6');
  assert.equal(lock.packages['node_modules/typescript'], undefined);
  assert.ok(!Object.keys(lock.packages).some(p=>p.startsWith('node_modules/@typescript/typescript-')));
});

test('builder verifies frozen artifact bytes and identity before npm installation', async () => {
  const builder = (await read('Dockerfile')).split(/\nFROM nginx:/)[0];
  const code = builder.match(/&& node -e '([^']+)'/)[1];
  const expected = 'sha512-YTzL6QBEJXyHcTu0JiUc7RKMp+mzlJtl7rGLmERaXUQeFHIMc9atdr6G9M9C8vDWbv40epoTQAzNL2/PtZVDhQ==';
  assert.ok(code.includes(expected));
  assert.ok(builder.indexOf('&& node -e') < builder.indexOf('&& npm install --global'));
  assert.match(builder, /npm pack npm@11\.21\.1 --registry=https:\/\/registry\.npmjs\.org --ignore-scripts --json --pack-destination/);
  const directory = await mkdtemp(join(tmpdir(),'zevyrn-npm-integrity-'));
  try {
    const root = directory.replaceAll('\\','/')+'/';
    const isolated = code.replace('root="/tmp/zevyrn-npm-tool/"','root='+JSON.stringify(root));
    const artifact = Buffer.from('synthetic npm artifact, not a distributable package');
    const digest = 'sha512-'+createHash('sha512').update(artifact).digest('base64');
    const metadata = {name:'npm',version:'11.21.1',filename:'npm-11.21.1.tgz',integrity:expected};
    await writeFile(join(directory,metadata.filename),artifact);
    await writeFile(join(directory,'pack.json'),JSON.stringify([metadata]));
    // Only this isolated control replaces the frozen digest to test the hash algorithm.
    const synthetic = isolated.replaceAll(expected,digest);
    await writeFile(join(directory,'pack.json'),JSON.stringify([{...metadata,integrity:digest}]));
    assert.equal(spawnSync(process.execPath,['-e',synthetic]).status,0);
    await writeFile(join(directory,metadata.filename),Buffer.concat([artifact,Buffer.from('tampered')]));
    assert.notEqual(spawnSync(process.execPath,['-e',synthetic]).status,0);
    await writeFile(join(directory,metadata.filename),artifact);
    for (const change of [{integrity:undefined},{integrity:'sha512-invalid'},{name:'substitute'},{version:'11.21.2'},{filename:'../escape.tgz'}]) {
      await writeFile(join(directory,'pack.json'),JSON.stringify([{...metadata,integrity:digest,...change}]));
      assert.notEqual(spawnSync(process.execPath,['-e',synthetic]).status,0);
    }
    for (const rows of [[],[metadata,metadata],{},null,{0:{...metadata,integrity:digest},length:1}]) {
      await writeFile(join(directory,'pack.json'),JSON.stringify(rows));
      assert.notEqual(spawnSync(process.execPath,['-e',isolated]).status,0);
    }
  } finally { await rm(directory,{recursive:true,force:true}); }
});

test('runtime port reset uses the complete patched pinned filesystem without ownership overrides', async () => {
  const dockerfile = await read('Dockerfile');
  assert.match(dockerfile, /^FROM nginx:1\.30\.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce AS runtime-rootfs$/m);
  const [before, final] = dockerfile.split(/^FROM scratch AS runtime$/m);
  assert.ok(final, 'a fresh final configuration must not inherit the base ExposedPorts');
  assert.match(before, /RUN apk add --no-cache --upgrade \\\n\s+'libexpat>=2\.10\.0-r0' 'zlib>=1\.4-r0'/);
  assert.match(before, /COPY nginx\.conf \/etc\/nginx\/nginx\.conf/);
  assert.match(before, /COPY --from=build --chown=10001:10001 \/app\/dist \/usr\/share\/nginx\/html/);
  assert.deepEqual(final.match(/^COPY .+$/gm), ['COPY --from=runtime-rootfs / /']);
  assert.doesNotMatch(final, /^(?:RUN|ADD|FROM|VOLUME|ONBUILD)\s/m);
  assert.deepEqual(final.match(/^EXPOSE .+$/gm), ['EXPOSE 8080']);
});

test('runtime HIGH fixes retain minimum security versions without removing dependencies or expanding APK upgrades', async () => {
  const dockerfile = await read('Dockerfile');
  const expected = [
    'RUN apk add --no-cache --upgrade \\',
    "    'libexpat>=2.10.0-r0' 'zlib>=1.4-r0' \\",
    "    'libx11>=1.8.14-r0' 'brotli-libs>=1.2.1-r0' \\",
    "    'curl>=8.23.0-r0' 'libcurl>=8.23.0-r0' \\",
    "    'libxslt>=1.1.43-r4' 'musl-utils>=1.2.6-r3' \\",
    "    'libxml2>=2.13.9-r3' \\",
    "    'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0' 'openssl>=3.5.10-r0' \\",
    "    'busybox>=1.37.0-r35' 'busybox-binsh>=1.37.0-r35' 'ssl_client>=1.37.0-r35'",
  ].join('\n');
  const verify = text => {
    const stage = text.split(/^FROM nginx:[^\n]+ AS runtime-rootfs$/m)[1]?.split(/^FROM scratch AS runtime$/m)[0];
    assert.ok(stage, 'the existing pinned runtime stages must remain');
    assert.deepEqual(stage.match(/^RUN [^\n]*(?:\n[ \t]+[^\n]*)*/gm), [expected]);
    assert.doesNotMatch(stage, /apk del|--allow-untrusted|--repository|--repositories-file|\/edge\/|\/testing\//);
  };
  verify(dockerfile);
  for (const changed of [
    ...[
      ['libexpat','2.10.0-r0','2.9.0-r0'],
      ['zlib','1.4-r0','1.3.2-r1'],
      ['libx11','1.8.14-r0','1.8.13-r0'],
      ['brotli-libs','1.2.1-r0','1.2.0-r1'],
      ['curl','8.23.0-r0','8.22.0-r0'],
      ['libcurl','8.23.0-r0','8.22.0-r0'],
      ['libxslt','1.1.43-r4','1.1.43-r3'],
      ['musl-utils','1.2.6-r3','1.2.6-r2'],
      ['libxml2','2.13.9-r3','2.13.9-r2'],
      ["libcrypto3","3.5.10-r0","3.5.9-r2"],
      ["libssl3","3.5.10-r0","3.5.9-r2"],
      ["openssl","3.5.10-r0","3.5.9-r2"],
      ["busybox","1.37.0-r35","1.37.0-r34"],
      ["busybox-binsh","1.37.0-r35","1.37.0-r34"],
      ["ssl_client","1.37.0-r35","1.37.0-r34"],
    ].flatMap(([name,minimum,older]) => {
      const constraint = "'"+name+'>='+minimum+"'";
      return ['',name,"'"+name+'>='+older+"'"].map(replacement => dockerfile.replace(constraint,replacement));
    }),
    dockerfile.replace("'libx11>=1.8.14-r0'", "'libx11>=1.8.14-r0' libxpm"),
    dockerfile.replace(expected, expected+'\nRUN apk upgrade'),
    dockerfile.replace(expected, expected+'\nRUN apk del libx11'),
    dockerfile.replace('--no-cache --upgrade', '--no-cache --upgrade --allow-untrusted'),
    dockerfile.replace('--no-cache --upgrade', '--no-cache --upgrade --repository https://dl-cdn.alpinelinux.org/alpine/edge/main'),
    dockerfile.replace('--no-cache --upgrade', '--no-cache --upgrade --repositories-file /tmp/repositories'),
  ]) assert.throws(() => verify(changed));
});

test('hosted package checks retain Alpine-aware minimum comparison for every targeted package', sourceCheckoutOnly, async () => {
  const workflow = await read('.github/workflows/quality-security.yml');
  const floors = [["libexpat","2.10.0-r0"],["zlib","1.4-r0"],["libx11","1.8.14-r0"],["brotli-libs","1.2.1-r0"],["curl","8.23.0-r0"],["libcurl","8.23.0-r0"],["libxslt","1.1.43-r4"],["musl-utils","1.2.6-r3"],["libxml2","2.13.9-r3"],["libcrypto3","3.5.10-r0"],["libssl3","3.5.10-r0"],["openssl","3.5.10-r0"],["busybox","1.37.0-r35"],["busybox-binsh","1.37.0-r35"],["ssl_client","1.37.0-r35"]];
  const result=spawnSync(process.execPath,['scripts/sync-dependencies.mjs','runtime-floors'],{encoding:'utf8'});assert.equal(result.status,0,result.stderr);
  const actual=result.stdout.trim().split(/\s+/);
  const verify = (text,loop=actual) => {
    assert(text.includes('floor_specs="$(node scripts/sync-dependencies.mjs runtime-floors)"'));
    assert(text.includes('for spec in $floor_specs; do'));
    const inventory = text.split('apk info -v ')[1]?.split(' > ')[0].split(/\s+/);
    for (const [name, minimum] of floors) assert(loop.includes(name+'='+minimum), name+' hosted floor');
    for (const [name] of floors.slice(9)) assert(inventory.includes(name), name+' actual inventory');
    assert(text.includes('apk version -t "$installed" "${spec#*=}"'));
    assert(text.includes("[[ \"$comparison\" == '=' || \"$comparison\" == '>' ]]"));
  };
  verify(workflow);
  for (const [name, minimum] of floors) {
    for (const replacement of ['',name,name+'=0.0.0-r0']) assert.throws(() => verify(workflow,actual.map(v=>v===name+'='+minimum?replacement:v)), name);
  }
  assert.throws(()=>verify(workflow.replace('runtime-floors','unreviewed-floors')));
  for (const [name] of floors.slice(9)) assert.throws(() => verify(workflow.replace(' '+name+' ', ' ')), name+' missing inventory');
});

test('fresh runtime configuration preserves pinned base environment and graceful stop semantics', async () => {
  const final = (await read('Dockerfile')).split(/^FROM scratch AS runtime$/m)[1];
  assert.ok(final);
  const env = final.match(/^ENV (?:.*\\\n)*.*$/m)?.[0].replace(/\\\n\s*/g, ' ').slice(4).trim().split(/\s+/);
  assert.deepEqual(env, [
    'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    'NGINX_VERSION=1.30.9', 'PKG_RELEASE=1', 'DYNPKG_RELEASE=1',
    'NJS_VERSION=1.0.2', 'NJS_RELEASE=1', 'ACME_VERSION=0.4.2',
  ]);
  assert.match(final, /^WORKDIR \/$/m);
  assert.match(final, /^STOPSIGNAL SIGQUIT$/m);
  assert.match(final, /maintainer="NGINX Docker Maintainers <docker-maint@nginx\.com>"/);
});

test('final runtime keeps the approved non-root user, exact healthcheck and direct nginx startup', async () => {
  const final = (await read('Dockerfile')).split(/^FROM scratch AS runtime$/m)[1];
  assert.ok(final);
  assert.deepEqual(final.match(/^USER .+$/gm), ['USER 10001:10001']);
  assert.deepEqual(final.match(/^HEALTHCHECK .+$/gm), ['HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1']);
  assert.deepEqual(final.match(/^ENTRYPOINT .+$/gm), ['ENTRYPOINT ["nginx"]']);
  assert.deepEqual(final.match(/^CMD .+$/gm), ['CMD ["-g", "daemon off;"]']);
});

test('proxy routes use existing certificates without Docker discovery', async () => {
  const staticConfig=await read('examples/traefik/traefik.yaml');
  const dynamic=await read('examples/traefik/dynamic/keysmith.yaml');
  const caddy=await read('examples/caddy/Caddyfile');
  assert.doesNotMatch(staticConfig,/docker:|dashboard:|insecure:/);
  assert.match(dynamic,/http:\/\/keysmith:8080/);
  assert.match(dynamic,/\/certs\/fullchain\.pem/);
  assert.match(dynamic,/\/certs\/privkey\.pem/);
  assert.match(dynamic,/minVersion: VersionTLS12/);
  assert.match(dynamic,/sniStrict: true/);
  assert.match(caddy,/admin off/);
  assert.match(caddy,/auto_https disable_redirects/);
  assert.match(caddy,/https_port 8443/);
  assert.match(caddy,/reverse_proxy keysmith:8080/);
  assert.doesNotMatch(caddy,/tls internal/);
});

test('browser screenshots stay in separate ignored per-run directories', async () => {
  const first=await screenshotDirectory('fixture'),second=await screenshotDirectory('fixture');
  assert.notEqual(first('one.png'),second('one.png'));
  assert.throws(()=>first('../escape.png'));
  assert.match(await read('.gitignore'),/artifacts\//);
  assert.doesNotMatch(await read('scripts/build.mjs'),/browser-artifacts|tests\//);
});

test('release metadata agrees and historical dictionary provenance stays unchanged', async () => {
  const pkg=JSON.parse(await read('package.json')),lock=JSON.parse(await read('package-lock.json'));
  assert.equal(pkg.name,'zevyrn');
  assert.equal(lock.name,pkg.name);
  assert.equal(lock.packages[''].name,pkg.name);
  assert.equal(pkg.version,version);
  assert.equal(lock.version,pkg.version);
  assert.equal(lock.packages[''].version,pkg.version);
  assert.match(await read('Dockerfile'),/org.opencontainers.image.title="Zevyrn"/);
  assert((await read('Dockerfile')).includes(`org.opencontainers.image.version="${version}"`));
  assert((await read('public/index.html')).includes(`class="version">v${version}`));
  assert.equal(JSON.parse(await read('data/readability-overrides.json')).version,'0.4.0');
});

test('complete reviewed source metadata coordinates the release version',sourceCheckoutOnly,async()=>{
  const metadata=Object.fromEntries(await Promise.all(versionMetadataFiles.map(async file=>[file,await read(file)])));
  assert.equal(coordinatedVersion(file=>metadata[file]),version);
});

// Fixed v1.1.0 compatibility contracts. Normalize line endings only for portable
// checkout verification; configuration values and every other byte are pinned.
test('all legacy installation and proxy entry points retain their v1.1.0 contents', async () => {
  const expected = {
  "compose.caddy.yaml": "86de62d004bab84fbb5f91a4ef2373caca26936e6076ae370989593520f57eef",
  "compose.traefik.yaml": "5ffba9f3873413e35b2df5a59efbf30b245c69ae0792694066468dbaf15a6138",
  "compose.yaml": "dd7a6426ff1c813df7ff9349e5ad1eb78c28d3c8cd336c75c3919478c4f218f5",
  "examples/caddy/Caddyfile": "d67d24f69fbd5872b973091ed52fa481460fdbc3813b0a302eaabec0fa295449",
  "examples/traefik/dynamic/keysmith.yaml": "d91e871d1e86b89dbee87a93265b6776cd84db14027d11117802a268321a645a",
  "examples/traefik/traefik.yaml": "f6af2655317abc56d3abf02eb612443d7a57e9923694defc6da20cf944b89f19"
};
  for (const [path,hash] of Object.entries(expected)) {
    assert.equal(createHash('sha256').update((await read(path)).replace(/\r\n/g,'\n')).digest('hex'),hash,path);
  }
});

function legacyEquivalent(config, expectedVersion=version) {
  return config
    .replaceAll(`zevyrn:${expectedVersion}-local`,'keysmith:1.0.0-local')
    .replaceAll('${ZEVYRN_PORT:-${KEYSMITH_PORT:-18080}}','${KEYSMITH_PORT:-18080}')
    .replaceAll('${ZEVYRN_DOMAIN:-${KEYSMITH_DOMAIN:?Set ZEVYRN_DOMAIN or KEYSMITH_DOMAIN in .env}}','${KEYSMITH_DOMAIN:?Set KEYSMITH_DOMAIN in .env}')
    .replaceAll('${ZEVYRN_BIND_IP:-${KEYSMITH_BIND_IP:?Set ZEVYRN_BIND_IP or KEYSMITH_BIND_IP in .env}}','${KEYSMITH_BIND_IP:?Set KEYSMITH_BIND_IP in .env}')
    .replaceAll('${ZEVYRN_TLS_DIR:-${KEYSMITH_TLS_DIR:?Set an absolute external ZEVYRN_TLS_DIR or KEYSMITH_TLS_DIR}}','${KEYSMITH_TLS_DIR:?Set an absolute external TLS directory}')
    .replaceAll('      ZEVYRN_DOMAIN:','      KEYSMITH_DOMAIN:')
    .replaceAll('./examples/traefik/zevyrn-dynamic','./examples/traefik/dynamic')
    .replaceAll('./examples/caddy/Caddyfile.zevyrn','./examples/caddy/Caddyfile')
    .replaceAll('zevyrn','keysmith');
}

test('native configurations preserve the complete legacy security and networking contract', async () => {
  for (const suffix of ['','.traefik','.caddy']) {
    const native=await read('compose.zevyrn'+suffix+'.yaml');
    // Proxy examples retain their approved historical local tag in this bounded candidate.
    const expectedVersion=suffix?'1.2.4':version;
    assert.equal(legacyEquivalent(native,expectedVersion),await read('compose'+suffix+'.yaml'));
    assert.match(native,/^  zevyrn:$/m);
    assert.ok(native.includes('image: zevyrn:'+expectedVersion+'-local'));
    assert.match(native,new RegExp('^name: zevyrn'+suffix.replace('.','-')+'$','m'));
    const app=native.split(/\n  (?:traefik|caddy):/)[0];
    assert.doesNotMatch(app,/cap_add:/);
    if(suffix) assert.doesNotMatch(app,/^\s+ports:/m);
    else assert.match(app,/127\.0\.0\.1:\$\{ZEVYRN_PORT:-\$\{KEYSMITH_PORT:-18080\}\}:8080/);
  }
});

test('native proxy routes, TLS, and independent watched directory are consistent', async () => {
  const dynamic=await read('examples/traefik/zevyrn-dynamic/zevyrn.yaml');
  assert.equal(dynamic.replaceAll('zevyrn','keysmith').replaceAll('ZEVYRN_DOMAIN','KEYSMITH_DOMAIN'),await read('examples/traefik/dynamic/keysmith.yaml'));
  const caddy=await read('examples/caddy/Caddyfile.zevyrn');
  assert.equal(caddy.replaceAll('zevyrn','keysmith').replaceAll('ZEVYRN_DOMAIN','KEYSMITH_DOMAIN'),await read('examples/caddy/Caddyfile'));
  assert.deepEqual(await readdir(new URL('../examples/traefik/dynamic',import.meta.url)),['keysmith.yaml']);
  assert.deepEqual(await readdir(new URL('../examples/traefik/zevyrn-dynamic',import.meta.url)),['zevyrn.yaml']);
  const compose=await read('compose.zevyrn.traefik.yaml');
  assert.match(compose,/source: \.\/examples\/traefik\/zevyrn-dynamic\n/);
  assert.doesNotMatch(compose,/source: \.\/examples\/traefik\/dynamic\n/);
  assert.match(await read('compose.zevyrn.caddy.yaml'),/source: \.\/examples\/caddy\/Caddyfile\.zevyrn\n/);
});

// Execute only the trusted expressions extracted from these source files.
// POSIX shell parameter expansion is an operator-contract check, not a
// substitute for Docker Compose's YAML loading or .env-file precedence.
const shell=process.platform==='win32'
  ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/sh';
for (const suffix of ['PORT','DOMAIN','BIND_IP','TLS_DIR']) {
  test('native '+suffix+' fallback handles unset, empty and conflicting values', {skip:!existsSync(shell)&&'POSIX shell unavailable'}, async () => {
    const name=suffix==='PORT'?'compose.zevyrn.yaml':'compose.zevyrn.traefik.yaml';
    const config=await read(name);
    const expression=config.match(new RegExp('\\$\\{ZEVYRN_'+suffix+':-\\$\\{KEYSMITH_'+suffix+':[?\\-][^}]+\\}\\}'))?.[0];
    assert.ok(expression,name+': '+suffix);
    if(suffix!=='PORT') assert.ok((await read('compose.zevyrn.caddy.yaml')).includes(expression));
    const native='ZEVYRN_'+suffix,legacy='KEYSMITH_'+suffix;
    const cases=[
      [{},suffix==='PORT'?'18080':null],
      [{[native]:'',[legacy]:''},suffix==='PORT'?'18080':null],
      [{[native]:'new-value'},'new-value'],
      [{[legacy]:'old-value'},'old-value'],
      [{[native]:'',[legacy]:'old-value'},'old-value'],
      [{[native]:'new-value',[legacy]:''},'new-value'],
      [{[native]:'new-value',[legacy]:'old-value'},'new-value'],
      [{[native]:''},suffix==='PORT'?'18080':null],
      [{[legacy]:''},suffix==='PORT'?'18080':null],
    ];
    for(const [values,expected] of cases) {
      const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^ZEVYRN_|^KEYSMITH_/.test(k)));
      const result=spawnSync(shell,['-c',`printf '%s' "${expression}"`],{env:{...env,...values},encoding:'utf8'});
      assert.ifError(result.error);
      if(expected===null) {
        assert.notEqual(result.status,0,JSON.stringify(values));
        assert.match(result.stderr,new RegExp('KEYSMITH_'+suffix));
      } else {
        assert.equal(result.status,0,result.stderr);
        assert.equal(result.stdout,expected,JSON.stringify(values));
      }
    }
  });
}

test('native example uses canonical settings and Docker build includes regression inputs', async () => {
  const example=await read('zevyrn.env.example');
  assert.deepEqual(example.split('\n').filter(l=>l&&!l.startsWith('#')).map(l=>l.split('=')[0]),['ZEVYRN_PORT','ZEVYRN_DOMAIN','ZEVYRN_BIND_IP','ZEVYRN_TLS_DIR']);
  assert.match(example,/ZEVYRN_BIND_IP=127\.0\.0\.1/);
  assert.match(example,/ZEVYRN_TLS_DIR=\/etc\/zevyrn\/tls/);
  assert.match(await read('Dockerfile'),/COPY compose\.zevyrn\.yaml compose\.zevyrn\.traefik\.yaml compose\.zevyrn\.caddy\.yaml zevyrn\.env\.example \.\//);
});

// No daemon, containers, networks or ports are used: this calls only the real
// Compose configuration loader. Optional because the source build has no Docker.
// A standalone official Compose binary supports daemon-free local validation.
// CI still uses the normal Docker CLI plugin unless this test-only override is set.
const composeCommand=process.env.ZEVYRN_COMPOSE_BIN||'docker';
const composePrefix=process.env.ZEVYRN_COMPOSE_BIN?[]:['compose'];
const composeAvailable=spawnSync(composeCommand,[...composePrefix,'version','--short'],{encoding:'utf8'}).status===0;
test('Compose CLI renders both families and enforces .env/shell precedence and required settings',
  {skip:!composeAvailable&&'Docker Compose CLI unavailable; operator checks above are not Compose rendering'}, async () => {
  const root=fileURLToPath(new URL('../',import.meta.url));
  const temporary=await mkdtemp(join(tmpdir(),'zevyrn-config-'));
  const envFile=join(temporary,'settings.env');
  const tls=temporary.replaceAll('\\','/');
  const cleanEnv=Object.fromEntries(Object.entries(process.env).filter(([key])=>! /^(?:ZEVYRN_|KEYSMITH_|COMPOSE_)/.test(key)));
  async function render(file,settings={},shellValues={}) {
    await writeFile(envFile,Object.entries(settings).map(([k,v])=>`${k}=${v}`).join('\n')+'\n');
    return spawnSync(composeCommand,[...composePrefix,'--project-directory',root,'--env-file',envFile,'-p','zevyrn-config-test','-f',join(root,file),'config','--format','json'],
      {env:{...cleanEnv,...shellValues},encoding:'utf8'});
  }
  try {
    for(const family of ['legacy','native']) {
      const service=family==='legacy'?'keysmith':'zevyrn';
      const prefix=family==='legacy'?'KEYSMITH':'ZEVYRN';
      const settings={};
      for(const [key,value] of Object.entries({PORT:'18081',DOMAIN:'keys.example.com',BIND_IP:'127.0.0.1',TLS_DIR:tls})) settings[prefix+'_'+key]=value;
      for(const suffix of ['','.traefik','.caddy']) {
        const file='compose'+(family==='native'?'.zevyrn':'')+suffix+'.yaml';
        const result=await render(file,settings);
        assert.ifError(result.error); assert.equal(result.status,0,result.stderr);
        const config=JSON.parse(result.stdout),app=config.services[service];
        assert.equal(app.image,family==='native'?`zevyrn:${suffix?'1.2.4':version}-local`:'keysmith:1.0.0-local');
        assert.equal(app.user,'10001:10001'); assert.equal(app.read_only,true);
        assert.deepEqual(app.cap_drop,['ALL']); assert.ok(app.security_opt.includes('no-new-privileges:true'));
        if(suffix) {
          assert.ok(!app.ports?.length);
          const proxy=config.services[suffix.slice(1)];
          assert.equal(proxy.ports.length,1); assert.equal(proxy.ports[0].target,8443);
          assert.equal(String(proxy.ports[0].published),'443'); assert.equal(proxy.ports[0].host_ip,'127.0.0.1');
          assert.equal(proxy.environment[prefix+'_DOMAIN'],'keys.example.com');
        } else {
          assert.equal(app.ports.length,1); assert.equal(app.ports[0].target,8080);
          assert.equal(String(app.ports[0].published),'18081'); assert.equal(app.ports[0].host_ip,'127.0.0.1');
        }
      }
    }
    const cases=[
      [{}, {},null],
      [{ZEVYRN_DOMAIN:'',KEYSMITH_DOMAIN:''},{},null],
      [{KEYSMITH_DOMAIN:'legacy.example.com'}, {},'legacy.example.com'],
      [{ZEVYRN_DOMAIN:'',KEYSMITH_DOMAIN:'legacy.example.com'}, {},'legacy.example.com'],
      [{ZEVYRN_DOMAIN:'new.example.com',KEYSMITH_DOMAIN:'legacy.example.com'}, {},'new.example.com'],
      [{ZEVYRN_DOMAIN:'new.example.com'}, {ZEVYRN_DOMAIN:'shell.example.com'},'shell.example.com'],
      [{ZEVYRN_DOMAIN:'new.example.com'}, {KEYSMITH_DOMAIN:'legacy-shell.example.com'},'new.example.com'],
      [{ZEVYRN_DOMAIN:'new.example.com',KEYSMITH_DOMAIN:'legacy.example.com'}, {ZEVYRN_DOMAIN:''},'legacy.example.com'],
    ];
    for(const suffix of ['traefik','caddy']) {
      const file='compose.zevyrn.'+suffix+'.yaml';
      for(const [settings,shellValues,expected] of cases) {
        const result=await render(file,{ZEVYRN_BIND_IP:'127.0.0.1',ZEVYRN_TLS_DIR:tls,...settings},shellValues);
        if(expected===null) assert.notEqual(result.status,0,'Missing domain must fail');
        else { assert.equal(result.status,0,result.stderr); assert.equal(JSON.parse(result.stdout).services[suffix].environment.ZEVYRN_DOMAIN,expected); }
      }
      for(const missing of ['BIND_IP','TLS_DIR']) {
        for(const value of [undefined,'']) {
          const settings={ZEVYRN_DOMAIN:'keys.example.com',ZEVYRN_BIND_IP:'127.0.0.1',ZEVYRN_TLS_DIR:tls};
          delete settings['ZEVYRN_'+missing];
          if(value!==undefined) settings['ZEVYRN_'+missing]=settings['KEYSMITH_'+missing]=value;
          assert.notEqual((await render(file,settings)).status,0,missing+' required');
        }
      }
    }
    for(const [settings,shellValues,expected] of [[{}, {},'18080'],[{ZEVYRN_PORT:'',KEYSMITH_PORT:''},{},'18080'],[{KEYSMITH_PORT:'18082'},{},'18082'],[{ZEVYRN_PORT:'18083',KEYSMITH_PORT:'18082'},{},'18083'],[{ZEVYRN_PORT:'18083'},{ZEVYRN_PORT:'18084'},'18084']]) {
      const result=await render('compose.zevyrn.yaml',settings,shellValues);
      assert.equal(result.status,0,result.stderr); assert.equal(String(JSON.parse(result.stdout).services.zevyrn.ports[0].published),expected);
    }
    const prebuilt=await render('compose.ghcr.yaml');
    assert.equal(prebuilt.status,0,prebuilt.stderr);
    const config=JSON.parse(prebuilt.stdout),app=config.services.zevyrn;
    assert.deepEqual(Object.keys(config.services),['zevyrn']);
    assert.equal(app.image,'ghcr.io/thestateofwhere/zevyrn:latest');assert.equal(app.build,undefined);
    assert.equal(app.user,'10001:10001');assert.equal(app.read_only,true);
    assert.equal(app.pull_policy,'missing');assert.equal(app.restart,'unless-stopped');
    assert.deepEqual(app.cap_drop,['ALL']);assert(app.security_opt.includes('no-new-privileges:true'));
    assert.equal(app.ports.length,1);assert.equal(app.ports[0].target,8080);
    assert.equal(String(app.ports[0].published),'18080');assert.equal(app.ports[0].host_ip,'127.0.0.1');
    assert.deepEqual(Object.keys(config.networks),['app']);assert.deepEqual(Object.keys(app.networks),['app']);
    for(const override of ['ghcr.io/thestateofwhere/zevyrn:1.2.4','ghcr.io/thestateofwhere/zevyrn:1.2.3',
      'ghcr.io/thestateofwhere/zevyrn@sha256:'+'a'.repeat(64),
      'ghcr.io/thestateofwhere/zevyrn:1.2.4@sha256:'+'a'.repeat(64)]) {
      const selected=await render('compose.ghcr.yaml',{ZEVYRN_IMAGE:override});
      assert.equal(selected.status,0,selected.stderr);
      const actual=JSON.parse(selected.stdout);
      assert.equal(actual.services.zevyrn.image,override);
      actual.services.zevyrn.image=app.image;
      assert.deepEqual(actual,config,'Image override must preserve every other rendered setting');
    }
    const customPort=await render('compose.ghcr.yaml',{ZEVYRN_PORT:'18082'});
    assert.equal(customPort.status,0,customPort.stderr);
    assert.equal(String(JSON.parse(customPort.stdout).services.zevyrn.ports[0].published),'18082');
    assert.equal(JSON.parse(customPort.stdout).services.zevyrn.ports[0].host_ip,'127.0.0.1');
  } finally {
    // Only the exact directory allocated by mkdtemp can be removed.
    assert.equal(resolve(temporary),join(resolve(tmpdir()),temporary.split(/[\\/]/).at(-1)));
    assert.ok(temporary.split(/[\\/]/).at(-1).startsWith('zevyrn-config-'));
    await rm(temporary,{recursive:true,force:true});
  }
});

test('generic publication predicate accepts coordinated future outputs but rejects inconsistent identity and preserves protected boundaries',sourceCheckoutOnly,async()=>{
  const {yaml}=createRequire(import.meta.url)('playwright-core/lib/utilsBundle'),w=yaml.parse(await read('.github/workflows/release.yml')),job=w.jobs.publish;
  const future=publicationContext('push','refs/tags/v2.3.4');future.needs.resolve.outputs.version='2.3.4';future.needs.qualify.outputs.version='2.3.4';assert.equal(locallyEligible(job,future),true);
  for(const name of ['resolve','qualify'])for(const value of [undefined,'','9.9.9']){const c=structuredClone(future);c.needs[name].outputs.version=value;assert.equal(locallyEligible(job,c),false);}
  const verify=structuredClone(future);verify.github.event_name='workflow_dispatch';verify.inputs.operation='verify';assert.equal(locallyEligible(job,verify),false);
  assert.equal(job.environment,'zevyrn-ghcr-publication');assert.deepEqual(job.permissions,{contents:'read',actions:'read',packages:'write'});
  assert.equal(w.jobs.resolve.outputs.version,'${{ steps.select.outputs.version }}');assert.equal(w.jobs.qualify.outputs.version,'${{ steps.seal.outputs.version }}');
  const script=job.steps.map(s=>s.run??'').join('\n'),consumer=w.jobs.consumer.steps.map(s=>s.run??'').join('\n');
  assert(script.indexOf('combined-revalidate')<script.indexOf('node scripts/release-integrity.mjs publish-stable'));assert((await read('scripts/release-integrity.mjs')).includes('reviewedVersion(source)'));assert(script.indexOf('combined-revalidate')<script.indexOf('skopeo login'));assert((await read('scripts/release-integrity.mjs')).includes('validateVersionCollision({Repository:'));
  const code=await read('scripts/release-integrity.mjs'),revalidate=code.slice(code.indexOf('async function combinedRevalidate'),code.indexOf('export const monitoringSchedule'));
  for(const guard of ['reviewedVersion(source)','combinedEntry(process.env','validateSourceTag','selectUpstream','validateCombinedPhase','authenticatePackets','combinedSecurity','validateReleaseReceipt'])assert(revalidate.includes(guard),guard);
  assert(consumer.includes('org.opencontainers.image.version')&&consumer.includes('org.opencontainers.image.revision')&&consumer.includes('RepoDigests')&&consumer.includes('EXPECTED_INDEX')&&consumer.includes('EXPECTED_CONFIG'));
  assert(!/docker (?:build|buildx build)|npm (?:test|run build)|release-integrity\.mjs browser/.test(w.jobs.qualify.steps.map(s=>s.run??'').join('\n')+'\n'+script));
  // Local contracts preserve use of the fixed environment. Actual owner and
  // exact-tag enforcement remain GitHub-hosted controls, not simulated here.
});
