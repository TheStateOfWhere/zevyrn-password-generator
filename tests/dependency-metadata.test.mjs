import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,mkdirSync,writeFileSync,rmSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {metadataFiles,planSynchronization,synchronize} from '../scripts/sync-dependencies.mjs';
const root=new URL('../',import.meta.url);
const sourceOnly={skip:!existsSync(new URL('../.github/',import.meta.url))&&'Full source metadata; source-checkout CI covers synchronization'};
const fixture=()=>Object.fromEntries(metadataFiles.map(p=>[p,readFileSync(new URL(p,root),'utf8')]));
const update=(files,path,fn)=>{const data=JSON.parse(files[path]);fn(data);files[path]=JSON.stringify(data,null,2)+'\n';};
const sha=text=>createHash('sha256').update(text).digest('hex');

test('current reviewed metadata is consistent and synchronization is a no-op',sourceOnly,()=>{
  const files=fixture();assert.deepEqual(planSynchronization(files,files),{});
  assert.equal(synchronize(fileURLToPath(root),'check').status,'no-op');
});
test('application synchronization is deterministic, scoped and idempotent',sourceOnly,()=>{
  const baseline=fixture(),files={...baseline,'unrelated.txt':'preserve exactly'};
  const version=JSON.parse(files['package.json']).version.split('.').map(Number);version[2]++;const expected=version.join('.');
  update(files,'package.json',pkg=>pkg.version=expected);
  const plan=planSynchronization(files,baseline);assert.deepEqual(plan,planSynchronization(files,baseline));
  assert(plan.Dockerfile.includes('image.version="'+expected+'"'));
  assert(plan['public/index.html'].includes('class="version">v'+expected+'<'));
  assert(plan['compose.zevyrn.yaml'].includes('zevyrn:'+expected+'-local'));
  assert(!Object.hasOwn(plan,'unrelated.txt'));assert.equal(files['unrelated.txt'],'preserve exactly');
  const catalog=JSON.parse(plan['scripts/compiler-integrity.json']);assert.deepEqual(catalog.artifacts,JSON.parse(baseline['scripts/compiler-integrity.json']).artifacts);
  assert.equal(catalog.packageSHA256,sha(files['package.json']));assert.equal(catalog.lockSHA256,sha(plan['package-lock.json']));
  assert.deepEqual(planSynchronization({...files,...plan},baseline),{});
});
test('noncompiler npm changes rebind metadata only after lock coordination',sourceOnly,()=>{
  const baseline=fixture(),files={...baseline};update(files,'package.json',pkg=>pkg.devDependencies.playwright='9.8.7');
  assert.throws(()=>planSynchronization(files,baseline),/RUN_NPM_INSTALL_FIRST/);
  update(files,'package-lock.json',lock=>{lock.packages[''].devDependencies.playwright='9.8.7';lock.packages['node_modules/playwright'].version='9.8.7';});
  const plan=planSynchronization(files,baseline);assert.deepEqual(Object.keys(plan).sort(),['scripts/compiler-integrity.json','scripts/verify-compiler.mjs']);
  assert.deepEqual(JSON.parse(plan['scripts/compiler-integrity.json']).artifacts,JSON.parse(baseline['scripts/compiler-integrity.json']).artifacts);
});
test('runtime patch synchronization updates exact snapshots and retains historical fixtures',sourceOnly,()=>{
  const baseline=fixture(),files={...baseline};
  const original=JSON.parse(files['scripts/dependency-metadata.json']),oldVersion=original.image.match(/nginx:([^@-]+)/)[1];
  const historical="\ntest('historical snapshot stays frozen',()=>{ /* NGINX_VERSION="+oldVersion+" busybox>="+original.upgradeFloors.busybox+" */ });\n";
  files['tests/release-integrity.test.mjs']+=historical;
  const parts=oldVersion.split('.').map(Number);parts[2]=parts[2]*10||10;const expected=parts.join('.'),busybox=original.upgradeFloors.busybox.replace(/r(\d+)$/,(_,n)=>'r'+(+n*10||10));
  update(files,'scripts/dependency-metadata.json',m=>{m.image=m.image.replace(oldVersion,expected);m.environment=m.environment.map(e=>e.replace('NGINX_VERSION='+oldVersion,'NGINX_VERSION='+expected));m.baseFloors.nginx=m.baseFloors.nginx.replace(oldVersion,expected);m.upgradeFloors.busybox=busybox;m.platformDigest='sha256:'+'a'.repeat(64);});
  const plan=planSynchronization(files,baseline);
  assert(plan.Dockerfile.includes("'busybox>="+busybox+"'"));assert(plan.Dockerfile.includes('nginx:'+expected+'-alpine-slim@'));
  assert(plan['scripts/release-integrity.mjs'].includes('NGINX_VERSION='+expected));
  assert(plan['tests/release-config.test.mjs'].includes(expected.replaceAll('.','\\.')+'-alpine-slim@'));
  assert(!Object.hasOwn(plan,'.github/workflows/quality-security.yml'),'metadata consumers do not require workflow-write authority');
  assert(plan['tests/release-integrity.test.mjs'].includes('NGINX_VERSION=1.30.8'));
  assert(plan['tests/release-integrity.test.mjs'].endsWith(historical));
  assert.deepEqual(planSynchronization({...files,...plan},baseline),{});
});
test('compiler artifacts, lock graph, catalog and verifier cannot be auto-approved',sourceOnly,()=>{
  const baseline=fixture();
  for(const change of [
    f=>update(f,'package.json',p=>p.devDependencies['@typescript/typescript6']='6.0.4'),
    f=>update(f,'package-lock.json',l=>l.packages['node_modules/@typescript/old'].integrity='unapproved'),
    f=>update(f,'package-lock.json',l=>l.packages['node_modules/typescript']={version:'6.0.3'}),
    f=>update(f,'scripts/compiler-integrity.json',c=>c.artifacts[0].files['lib/tsc.js']='0'.repeat(64)),
    f=>{f['scripts/verify-compiler.mjs']=f['scripts/verify-compiler.mjs'].replace('assert.equal(hash(bytes),catalogSHA256', 'assert.notEqual(hash(bytes),catalogSHA256');}
  ]){const files={...baseline};change(files);assert.throws(()=>planSynchronization(files,baseline),/REVIEW_REQUIRED|QUALIFICATION_REQUIRED/);}
});
test('unsupported runtime inputs, downgrades, ambiguity and project edits fail closed',sourceOnly,()=>{
  const baseline=fixture();
  for(const change of [
    f=>update(f,'scripts/dependency-metadata.json',m=>delete m.upgradeFloors.ssl_client),
    f=>update(f,'scripts/dependency-metadata.json',m=>m.upgradeFloors.busybox='1.37.0-r34'),
    f=>update(f,'scripts/dependency-metadata.json',m=>m.upgradeFloors.busybox='1.37.0-r'+'9'.repeat(40)),
    f=>update(f,'scripts/dependency-metadata.json',m=>m.image=m.image.replace('1.30.9','1.31.0')),
    f=>update(f,'scripts/dependency-metadata.json',m=>m.environment[0]='PATH=/unreviewed'),
    f=>update(f,'scripts/dependency-metadata.json',m=>m.platformDigest='unverified'),
    f=>update(f,'package.json',p=>p.version='1.2.8-rc.1'),
    f=>update(f,'package.json',p=>p.scripts.test='unreviewed-command'),
    f=>{f['package.json']=f['package.json'].replace('"version":','"version":"1.2.7","version":');}
  ]){const files={...baseline};change(files);assert.throws(()=>planSynchronization(files,baseline));}
});
test('actual filesystem check/write path detects drift, is idempotent and never writes invalid updates',sourceOnly,()=>{
  const directory=mkdtempSync(join(tmpdir(),'zevyrn-sync-'));
  try{
    const files=fixture();for(const [p,text] of Object.entries(files)){mkdirSync(dirname(join(directory,p)),{recursive:true});writeFileSync(join(directory,p),text);}
    const git=(...args)=>{const result=spawnSync('git',args,{cwd:directory,encoding:'utf8'});assert.equal(result.status,0,result.stderr);};
    git('init','--quiet');git('add','--',...metadataFiles);git('-c','user.name=Metadata test','-c','user.email=metadata@example.invalid','commit','--quiet','-m','Reviewed fixture');
    const path=join(directory,'public/index.html');writeFileSync(path,files['public/index.html'].replace(/class="version">v[^<]+</,'class="version">v9.9.9<'));
    assert.equal(synchronize(directory,'check').status,'inconsistent');assert.equal(synchronize(directory,'write').status,'updated');assert.equal(synchronize(directory,'write').status,'no-op');
    assert.equal(readFileSync(path,'utf8'),files['public/index.html']);
    const marker=join(directory,'unrelated.txt');writeFileSync(marker,'untouched');
    update(files,'scripts/compiler-integrity.json',c=>c.artifacts[0].version='99.0.0');writeFileSync(join(directory,'scripts/compiler-integrity.json'),files['scripts/compiler-integrity.json']);
    const before=metadataFiles.map(p=>readFileSync(join(directory,p),'utf8'));
    assert.throws(()=>synchronize(directory,'write'),/COMPILER_QUALIFICATION_REQUIRED/);
    assert.deepEqual(metadataFiles.map(p=>readFileSync(join(directory,p),'utf8')),before);assert.equal(readFileSync(marker,'utf8'),'untouched');
  }finally{rmSync(directory,{recursive:true,force:true});}
});
test('CLI rejects unsupported arguments without leaking them or changing metadata',sourceOnly,()=>{
  const secret='sensitive-argument-not-to-be-printed';const result=spawnSync(process.execPath,[fileURLToPath(new URL('../scripts/sync-dependencies.mjs',import.meta.url)),'write',secret],{encoding:'utf8'});
  assert.equal(result.status,1);assert(!result.stderr.includes(secret));assert.equal(JSON.parse(result.stderr).error,'USAGE_CHECK_OR_WRITE');
});

test('routine metadata updates cannot switch full/slim variants or remove installed-profile floors',sourceOnly,()=>{
  const baseline=fixture(),files={...baseline};
  update(files,'scripts/dependency-metadata.json',m=>m.image=m.image.replace('-alpine-slim@','-alpine@'));
  assert.throws(()=>planSynchronization(files,baseline),/RUNTIME_VARIANT_REVIEW_REQUIRED/);
  const drop={...baseline};update(drop,'scripts/dependency-metadata.json',m=>delete m.upgradeFloors.ssl_client);
  assert.throws(()=>planSynchronization(drop,baseline),/PACKAGE_SET_REVIEW_REQUIRED/);
});