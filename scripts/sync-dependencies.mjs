// Offline, allowlisted metadata synchronization. HEAD is the reviewed starting source.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,lstatSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {resolve,dirname} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {isDeepStrictEqual} from 'node:util';

export const metadataFiles=['package.json','package-lock.json','Dockerfile','public/index.html','compose.zevyrn.yaml','docs/REPOSITORY-RENAME.md','scripts/compiler-integrity.json','scripts/verify-compiler.mjs','scripts/release-integrity.mjs','.github/workflows/quality-security.yml','tests/release-config.test.mjs','tests/release-integrity.test.mjs','scripts/dependency-metadata.json'];
const hash=text=>createHash('sha256').update(text).digest('hex');
const same=(a,b,code)=>assert.deepEqual(a,b,code);
const stable=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const floor=/^(\d+)\.(\d+)(?:\.(\d+))?-r(\d+)$/;
const escape=text=>text.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
const replaceValue=(text,old,value)=>text.replaceAll(new RegExp(escape(old)+'(?![A-Za-z0-9_.-])','g'),()=>value);
function json(text){
  const value=JSON.parse(text);
  assert.equal(text.replace(/("(?:\\.|[^"\\])*")|\s+/g,(match,string)=>string??''),JSON.stringify(value),'AMBIGUOUS_JSON');
  return value;
}
function one(text,pattern){const matches=[...text.matchAll(pattern)];assert.equal(matches.length,1,'DERIVED_METADATA_INVALID');return matches[0];}
function nondecreasing(a,b){const x=a.match(floor),y=b.match(floor);assert(x&&y,'UNSUPPORTED_PACKAGE_VERSION');assert([...x.slice(1),...y.slice(1)].every(n=>n===undefined||Number.isSafeInteger(+n)),'UNSUPPORTED_PACKAGE_VERSION');for(let i=1;i<5;i++){if(+(x[i]??0)>+(y[i]??0))return;assert(+(x[i]??0)>=+(y[i]??0),'PACKAGE_FLOOR_DOWNGRADE');}}
export function runtimeMetadata(files){
  if(files['scripts/dependency-metadata.json'])return json(files['scripts/dependency-metadata.json']);
  const docker=files.Dockerfile,workflow=files['.github/workflows/quality-security.yml'];
  return {image:one(docker,/^FROM (nginx:\S+) AS runtime-rootfs$/gm)[1],platformDigest:one(workflow,/digest == "(sha256:[a-f0-9]{64})"/g)[1],environment:json(one(files['scripts/release-integrity.mjs'],/const currentRuntimeEnvironment=(\[[^;]+\]);/g)[1].replaceAll("'",'"')),upgradeFloors:Object.fromEntries([...docker.matchAll(/'([a-z0-9_-]+)>=([^']+)'/g)].map(m=>m.slice(1))),baseFloors:{nginx:one(workflow,/for spec in nginx=([^ ]+)/g)[1],libxpm:one(workflow,/ libxpm=([^ ]+)/g)[1]}};
}
function validateRuntime(value,approved){
  same(Object.keys(value).sort(),['baseFloors','environment','image','platformDigest','upgradeFloors'],'UNSUPPORTED_RUNTIME_METADATA');
  const pattern=/^nginx:(1\.\d+\.\d+)-(alpine(?:-slim)?)@sha256:[a-f0-9]{64}$/;
  const next=value.image.match(pattern),old=approved.image.match(pattern);assert(next&&old,'UNSUPPORTED_RUNTIME_IMAGE');
  assert(stable.test(next[1]),'UNSUPPORTED_RUNTIME_IMAGE');
  assert.equal(next[2],old[2],'RUNTIME_VARIANT_REVIEW_REQUIRED');
  assert.equal(next[1].split('.').slice(0,2).join('.'),old[1].split('.').slice(0,2).join('.'),'RUNTIME_TRACK_REVIEW_REQUIRED');
  nondecreasing(next[1]+'-r0',old[1]+'-r0');
  assert(/^sha256:[a-f0-9]{64}$/.test(value.platformDigest),'INVALID_PLATFORM_DIGEST');
  assert(Array.isArray(value.environment),'INVALID_RUNTIME_ENVIRONMENT');
  same(value.environment.map(e=>e.split('=')[0]),approved.environment.map(e=>e.split('=')[0]),'RUNTIME_ENVIRONMENT_REVIEW_REQUIRED');
  for(const [i,entry] of value.environment.entries()){
    assert(typeof entry==='string'&&/^[A-Z_]+=[A-Za-z0-9_./:+-]+$/.test(entry),'INVALID_RUNTIME_ENVIRONMENT');
    if(i===0)assert.equal(entry,approved.environment[0],'RUNTIME_PATH_REVIEW_REQUIRED');
  }
  assert(value.environment.includes('NGINX_VERSION='+next[1]),'NGINX_ENVIRONMENT_MISMATCH');
  for(const key of ['upgradeFloors','baseFloors']){
    same(Object.keys(value[key]).sort(),Object.keys(approved[key]).sort(),'PACKAGE_SET_REVIEW_REQUIRED');
    for(const [name,version] of Object.entries(value[key])){assert(/^[a-z][a-z0-9_-]*$/.test(name));nondecreasing(version,approved[key][name]);}
  }
  assert.equal(value.baseFloors.nginx,next[1]+'-r'+value.environment.find(e=>e.startsWith('PKG_RELEASE=')).split('=')[1],'NGINX_PACKAGE_MISMATCH');
}

export function planSynchronization(files,baseline){
  const next={...files},approved=runtimeMetadata(baseline),runtime=runtimeMetadata(files);validateRuntime(runtime,approved);
  const pkg=json(files['package.json']),before=json(baseline['package.json']),lock=json(files['package-lock.json']),oldLock=json(baseline['package-lock.json']);
  assert(stable.test(pkg.version)&&pkg.version.split('.').every(v=>Number.isSafeInteger(+v)),'UNSUPPORTED_APPLICATION_VERSION');
  assert(stable.test(pkg.devDependencies?.playwright),'UNSUPPORTED_DEPENDENCY_VERSION');
  const clean=value=>{const copy=structuredClone(value);delete copy.version;delete copy.devDependencies.playwright;return copy;};
  same(clean(pkg),clean(before),'PROJECT_CHANGE_REVIEW_REQUIRED');
  assert.equal(lock.lockfileVersion,3,'UNSUPPORTED_LOCKFILE');
  same(lock.packages[''].devDependencies,pkg.devDependencies,'RUN_NPM_INSTALL_FIRST');
  assert.equal(lock.packages['node_modules/playwright']?.version,pkg.devDependencies.playwright,'RUN_NPM_INSTALL_FIRST');
  assert.equal(lock.packages['node_modules/playwright-core']?.version,lock.packages['node_modules/playwright']?.dependencies?.['playwright-core'],'RUN_NPM_INSTALL_FIRST');
  assert.equal(lock.name,pkg.name);assert.equal(lock.packages[''].name,pkg.name);
  const catalog=json(files['scripts/compiler-integrity.json']),trusted=json(baseline['scripts/compiler-integrity.json']);
  const pin=one(baseline['scripts/verify-compiler.mjs'],/const catalogSHA256='([a-f0-9]{64})';/g)[1];
  assert.equal(hash(baseline['scripts/compiler-integrity.json']),pin,'TRUSTED_CATALOG_INVALID');
  assert.equal(hash(baseline['package.json']),trusted.packageSHA256,'TRUSTED_PROJECT_INVALID');
  assert.equal(hash(baseline['package-lock.json']),trusted.lockSHA256,'TRUSTED_LOCK_INVALID');
  // Recognize only the exact pre-SM-02 assertion during migration, never arbitrary verifier edits.
  const legacy="assert.deepEqual(pkg.devDependencies,{'@typescript/typescript6':'"+before.devDependencies['@typescript/typescript6']+"',playwright:'"+before.devDependencies.playwright+"'});";
  const modern="assert.deepEqual(Object.keys(pkg.devDependencies).sort(),['@typescript/typescript6','playwright']);\n  assert.equal(pkg.devDependencies['@typescript/typescript6'],'"+before.devDependencies['@typescript/typescript6']+"'); // Noncompiler versions remain authenticated by packageSHA256.";
  const verifier=text=>text.replace(/const catalogSHA256='[a-f0-9]{64}';/,"const catalogSHA256='PIN';").replace(legacy,modern);
  assert.equal(verifier(files['scripts/verify-compiler.mjs']),verifier(baseline['scripts/verify-compiler.mjs']),'VERIFIER_CHANGE_REVIEW_REQUIRED');
  const records=value=>Object.fromEntries(Object.entries(value).filter(([key])=>!['packageSHA256','lockSHA256'].includes(key)));
  same(records(catalog),records(trusted),'COMPILER_QUALIFICATION_REQUIRED');
  const compilerPaths=trusted.artifacts.map(a=>a.installPath).sort();
  same(Object.keys(lock.packages).filter(p=>/(?:^|\/)node_modules\/(?:typescript(?:$|\/)|@typescript\/)/.test(p)).sort(),compilerPaths,'COMPILER_QUALIFICATION_REQUIRED');
  for(const artifact of trusted.artifacts)same(lock.packages[artifact.installPath],oldLock.packages[artifact.installPath],'COMPILER_QUALIFICATION_REQUIRED');
  lock.version=pkg.version;lock.packages[''].version=pkg.version;
  next['package-lock.json']=JSON.stringify(lock,null,2)+'\n';
  const replace=(file,pattern,value)=>{one(next[file],pattern);next[file]=next[file].replace(pattern,value);};
  replace('Dockerfile',/^FROM nginx:\S+ AS runtime-rootfs$/gm,'FROM '+runtime.image+' AS runtime-rootfs');
  replace('Dockerfile',/org\.opencontainers\.image\.version="[^"]*"/g,'org.opencontainers.image.version="'+pkg.version+'"');
  replace('public/index.html',/class="version">[^<]*</g,'class="version">v'+pkg.version+'<');
  replace('compose.zevyrn.yaml',/image: zevyrn:[0-9.]+-local/g,'image: zevyrn:'+pkg.version+'-local');
  next['docs/REPOSITORY-RENAME.md']=next['docs/REPOSITORY-RENAME.md'].replaceAll('zevyrn:'+before.version+'-local','zevyrn:'+pkg.version+'-local');
  replace('docs/REPOSITORY-RENAME.md',/and OCI version metadata is [0-9.]+ when built/g,'and OCI version metadata is '+pkg.version+' when built');
  replace('docs/REPOSITORY-RENAME.md',/The application version in this source is [0-9.]+\./g,'The application version in this source is '+pkg.version+'.');
  for(const [name,minimum] of Object.entries(runtime.upgradeFloors)){
    const pattern=new RegExp("'"+escape(name)+">=[^']+'",'g');
    replace('Dockerfile',pattern,"'"+name+'>='+minimum+"'");
  }
  // Only named current-candidate snapshots are derived. Never rewrite historical fixtures.
  const transform=text=>{
    for(const [i,old] of approved.environment.entries())text=replaceValue(text,old,runtime.environment[i]);
    text=text.replaceAll(approved.platformDigest.slice(7),runtime.platformDigest.slice(7));
    text=text.replaceAll(escape(approved.image),escape(runtime.image));
    for(const [name,old] of Object.entries(approved.upgradeFloors)){
      const value=runtime.upgradeFloors[name];text=replaceValue(text,name+'>='+old,name+'>='+value);
      for(const q of ["'",'"'])text=text.replaceAll(q+name+q+','+q+old+q,q+name+q+','+q+value+q);
    }
    for(const [name,old] of Object.entries({...approved.upgradeFloors,...approved.baseFloors}))text=replaceValue(text,name+'='+old,name+'='+({...runtime.upgradeFloors,...runtime.baseFloors})[name]);
    return text;
  };
  replace('scripts/release-integrity.mjs',/const currentRuntimeEnvironment=\[[^;]+\];/g,"const currentRuntimeEnvironment=['"+runtime.environment.join("','")+"'];");
  const config=one(next['tests/release-integrity.test.mjs'],/^function config\(expectedVersion=version\)[^\n]+/gm)[0];
  next['tests/release-integrity.test.mjs']=next['tests/release-integrity.test.mjs'].replace(config,transform(config));
  for(const [file,names] of [
    ['tests/release-config.test.mjs',['runtime port reset uses the complete patched pinned filesystem without ownership overrides','runtime HIGH fixes retain minimum security versions without removing dependencies or expanding APK upgrades','hosted package checks retain Alpine-aware minimum comparison for every targeted package','fresh runtime configuration preserves pinned base environment and graceful stop semantics']],
    ['tests/release-integrity.test.mjs',['candidate quality validation checks pinned base, patched packages and hardened execution without publication']]
  ])for(const name of names){
    const marker="test('"+name+"'",text=next[file],start=text.indexOf(marker);assert(start>=0&&text.indexOf(marker,start+1)===-1,'DERIVED_TEST_CONTRACT_INVALID');
    const following=text.indexOf('\ntest(',start),end=following<0?text.length:following;
    next[file]=text.slice(0,start)+transform(text.slice(start,end))+text.slice(end);
  }
  const workflow='.github/workflows/quality-security.yml';
  const livePlatform=next[workflow].includes('node scripts/sync-dependencies.mjs runtime-platform'),liveFloors=next[workflow].includes('node scripts/sync-dependencies.mjs runtime-floors');
  assert(livePlatform===liveFloors,'HOSTED_METADATA_READER_INVALID');
  if(!livePlatform){ // Original SM-02 snapshots remain a valid historical migration input.
    const platform=one(next[workflow],/digest == "sha256:[a-f0-9]{64}"/g)[0];
    next[workflow]=next[workflow].replace(platform,'digest == "'+runtime.platformDigest+'"');
    const loop=one(next[workflow],/for spec in ([^;]+); do/g),entries=loop[1].split(' '),floors={...runtime.upgradeFloors,...runtime.baseFloors};
    same(entries.map(e=>e.split('=')[0]).sort(),Object.keys(floors).sort(),'HOSTED_PACKAGE_COVERAGE_INVALID');
    next[workflow]=next[workflow].replace(loop[0],'for spec in '+entries.map(e=>e.split('=')[0]+'='+floors[e.split('=')[0]]).join(' ')+'; do');
  }
  const envPattern=/^ENV (?:.*\\\n)*.*$/gm;
  const env=one(files.Dockerfile.split('FROM scratch AS runtime')[1],envPattern)[0];
  let changedEnv=env;for(const [i,old] of approved.environment.entries())changedEnv=replaceValue(changedEnv,old,runtime.environment[i]);
  next.Dockerfile=next.Dockerfile.replace(env,changedEnv);
  // Fail on drift, rather than claiming unknown derived input was repaired.
  const expectedEnv=one(next['scripts/release-integrity.mjs'],/const currentRuntimeEnvironment=(\[[^;]+\]);/g)[1];
  same(json(expectedEnv.replaceAll("'",'"')),runtime.environment,'DERIVED_ENVIRONMENT_INVALID');
  for(const value of Object.values({...runtime.upgradeFloors,...runtime.baseFloors}))assert(floor.test(value));
  catalog.packageSHA256=hash(next['package.json']);catalog.lockSHA256=hash(next['package-lock.json']);
  next['scripts/compiler-integrity.json']=JSON.stringify(catalog,null,2)+'\n';
  replace('scripts/verify-compiler.mjs',/const catalogSHA256='[a-f0-9]{64}';/g,"const catalogSHA256='"+hash(next['scripts/compiler-integrity.json'])+"';");
  return Object.fromEntries(metadataFiles.filter(p=>next[p]!==files[p]).sort().map(p=>[p,next[p]]));
}

export function synchronize(root,mode){
  assert(['check','write'].includes(mode),'USAGE_CHECK_OR_WRITE');
  const revision=spawnSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'});assert.equal(revision.status,0,'REVIEWED_HEAD_REQUIRED');const head=revision.stdout.trim();assert(/^[a-f0-9]{40}$/.test(head),'REVIEWED_HEAD_REQUIRED');
  const git=(path,optional=false)=>{const result=spawnSync('git',['-C',root,'show',head+':'+path],{encoding:'utf8',maxBuffer:8*1024*1024});if(optional&&result.status!==0)return undefined;assert.equal(result.status,0,'REVIEWED_HEAD_REQUIRED');return result.stdout;};
  const files={},baseline={};
  for(const path of metadataFiles){
    let part=resolve(root,path);for(;;){const stat=lstatSync(part);assert(!stat.isSymbolicLink(),'UNSAFE_METADATA_PATH');if(part===resolve(root))break;part=dirname(part);}
    assert(lstatSync(resolve(root,path)).isFile(),'UNSAFE_METADATA_PATH');files[path]=readFileSync(resolve(root,path),'utf8');baseline[path]=git(path,path==='scripts/dependency-metadata.json');
  }
  const plan=planSynchronization(files,baseline),paths=Object.keys(plan);
  if(mode==='write')for(const path of paths)writeFileSync(resolve(root,path),plan[path]);
  const compatibilityValidationRequired=!isDeepStrictEqual(runtimeMetadata(files),runtimeMetadata(baseline))||files['package.json']!==baseline['package.json']||files['package-lock.json']!==baseline['package-lock.json'];
  return {status:paths.length?(mode==='check'?'inconsistent':'updated'):'no-op',files:paths,compatibilityValidationRequired};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try{assert.equal(process.argv.length,3,'USAGE_CHECK_OR_WRITE');const mode=process.argv[2];if(['runtime-platform','runtime-floors'].includes(mode)){const value=JSON.parse(readFileSync(new URL('./dependency-metadata.json',import.meta.url),'utf8'));validateRuntime(value,value);console.log(mode==='runtime-platform'?value.platformDigest:Object.entries({...value.baseFloors,...value.upgradeFloors}).map(([name,floor])=>name+'='+floor).join(' '));}else{const result=synchronize(fileURLToPath(new URL('../',import.meta.url)),mode);console.log(JSON.stringify(result));if(result.status==='inconsistent')process.exitCode=1;}}
  catch(error){const first=error.message?.split('\n')[0];const code=error instanceof assert.AssertionError&&/^[A-Z_]+$/.test(first)?first:'METADATA_INVALID';console.error(JSON.stringify({error:code,action:'Review metadata and the npm lock; compiler changes require explicit qualification. Inspect the working diff before retrying.'}));process.exitCode=1;}
}
