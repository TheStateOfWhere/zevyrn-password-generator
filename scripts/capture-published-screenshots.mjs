// UNAPPLIED PROPOSAL. Presentation capture only; never build or serve source assets.
import {readFileSync, writeFileSync, mkdirSync, readdirSync, existsSync, lstatSync, mkdtempSync} from 'node:fs';
import {join, resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash, randomUUID} from 'node:crypto';
import {createServer} from 'node:net';
import {createRequire} from 'node:module';
import assert from 'node:assert/strict';

const base='a3859af9c620126a7c39df5af8af47643cb1190c';
const image='ghcr.io/thestateofwhere/zevyrn';
const digest='sha256:936ad9a0f9221475fb7864823ad349319a05b2f166024b5a36f7ec23f729ff76';
const publishedSource='7459eb85141be8f8ac7745fd180ec3a9b71e0e34';
const ref=image+'@'+digest, label='org.zevyrn.screenshot-owner';
const root=resolve(process.env.SHOT_ROOT||'.');
assert(process.env.RUNNER_TEMP && root===resolve(process.env.RUNNER_TEMP,'zevyrn-published-screenshots'));
mkdirSync(root,{recursive:true});
const sha=b=>createHash('sha256').update(b).digest('hex');
const save=(name,value)=>writeFileSync(join(root,name),JSON.stringify(value,null,2)+'\n');
const read=name=>JSON.parse(readFileSync(join(root,name),'utf8'));
const command=(name,args,options={})=>execFileSync(name,args,{encoding:'utf8',timeout:120000,maxBuffer:8*1024*1024,...options});
const state=()=>read('RESOURCE-STATE.json');
const docker=(args)=>command('docker',args,{env:{PATH:process.env.PATH,HOME:process.env.HOME,DOCKER_HOST:'unix:///var/run/docker.sock',DOCKER_CONFIG:state().dockerConfig}});
const dockerJSON=args=>JSON.parse(docker(args));
const optionalJSON=args=>{try{return dockerJSON(args);}catch(error){if(error.status===1)return null;throw error;}};
let browser, stage='initialization';

async function preflight(){
  stage='hosted-preflight';
  assert(process.env.GITHUB_ACTIONS==='true'&&process.env.RUNNER_ENVIRONMENT==='github-hosted');
  assert(process.platform==='linux'&&process.arch==='x64');
  assert(process.env.GITHUB_REPOSITORY==='TheStateOfWhere/zevyrn-password-generator');
  assert(process.env.GITHUB_REF==='refs/heads/screenshots/published-v1.2.4-recovery-20261201');
  assert(process.env.GITHUB_EVENT_NAME==='push'&&process.env.GITHUB_RUN_ATTEMPT==='1');
  assert(!process.env.DOCKER_HOST||process.env.DOCKER_HOST==='unix:///var/run/docker.sock');
  assert(!process.env.DOCKER_CONTEXT||process.env.DOCKER_CONTEXT==='default');
  assert(lstatSync('/var/run/docker.sock').isSocket());
  const head=command('git',['rev-parse','HEAD']).trim();
  assert.equal(head,process.env.GITHUB_SHA);
  assert.equal(command('git',['rev-parse','HEAD^']).trim(),'25f5cee9e7fdaeeb6361e052ab47b89ee9665aee');
  assert.equal(command('git',['rev-parse','HEAD^^']).trim(),base);
  assert.equal(command('git',['rev-parse','HEAD~2^{tree}']).trim(),'400525ffccb9bf1a25bb86f84e34d9f4f3e6b770');
  assert.deepEqual(command('git',['diff','--name-only',base,head]).trim().split('\n').sort(),[
    '.github/workflows/capture-published-screenshots.yml','scripts/capture-published-screenshots.mjs']);
  assert.deepEqual(command('git',['diff','--name-status',base,head]).trim().split('\n').sort(),[
    'A\t.github/workflows/capture-published-screenshots.yml','A\tscripts/capture-published-screenshots.mjs']);
  const chrome=command('which',['google-chrome']).trim();assert(chrome.startsWith('/'));
  const owner=randomUUID(),name='zevyrn-shots-'+process.env.GITHUB_RUN_ID+'-'+owner.slice(0,8);
  const config=mkdtempSync(join(process.env.RUNNER_TEMP,'zevyrn-empty-docker-'));
  writeFileSync(join(config,'config.json'),'{}\n'); // No registry credentials or helpers.
  save('RESOURCE-STATE.json',{owner,name,network:name+'-net',dockerConfig:config,chrome,containerId:null,networkId:null,port:null});
  const info=dockerJSON(['info','--format','{{json .}}']);
  assert.equal(info.OSType,'linux');assert(['x86_64','amd64'].includes(info.Architecture));
  const version=dockerJSON(['version','--format','{{json .}}']);
  assert(version.Server&&version.Client);
  assert(!optionalJSON(['container','inspect',name]));
  assert(!optionalJSON(['network','inspect',name+'-net']));
  save('ENVIRONMENT.json',{purpose:'presentation-screenshots',promotionEligible:false,
    workflow:process.env.GITHUB_WORKFLOW,workflowRef:process.env.GITHUB_WORKFLOW_REF,workflowSHA:process.env.GITHUB_WORKFLOW_SHA,repository:process.env.GITHUB_REPOSITORY,
    head,tree:command('git',['rev-parse','HEAD^{tree}']).trim(),base,
    runId:process.env.GITHUB_RUN_ID,runAttempt:1,runner:'github-hosted ubuntu-24.04 x64',
    runnerImageVersion:process.env.ImageVersion||null,node:process.version,
    dockerEndpoint:'unix:///var/run/docker.sock',dockerClient:version.Client.Version,dockerEngine:version.Server.Version,
    engineOS:info.OSType,engineArchitecture:info.Architecture,daemonIdSHA256:sha(info.ID||''),
    chrome:command(chrome,['--version']).trim(),registryAccess:'isolated empty Docker configuration; anonymous only'});
}

async function publishedMetadata(){
  const get=async(url,headers={})=>{const r=await fetch(url,{headers,signal:AbortSignal.timeout(20000)});assert(r.ok);return Buffer.from(await r.arrayBuffer());};
  const token=JSON.parse(await get('https://ghcr.io/token?service=ghcr.io&scope=repository:thestateofwhere/zevyrn:pull')).token;
  const headers={Authorization:'Bearer '+token,Accept:'application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json'};
  let index;
  for(const tag of ['1.2.4','latest',digest]){const b=await get('https://ghcr.io/v2/thestateofwhere/zevyrn/manifests/'+tag,headers);assert.equal('sha256:'+sha(b),digest);index=JSON.parse(b);}
  const descriptors=index.manifests.filter(m=>m.platform?.os==='linux'&&m.platform?.architecture==='amd64');assert.equal(descriptors.length,1);
  const descriptor=descriptors[0],mb=await get('https://ghcr.io/v2/thestateofwhere/zevyrn/manifests/'+descriptor.digest,headers);assert.equal('sha256:'+sha(mb),descriptor.digest);
  const manifest=JSON.parse(mb),cb=await get('https://ghcr.io/v2/thestateofwhere/zevyrn/blobs/'+manifest.config.digest,headers);assert.equal('sha256:'+sha(cb),manifest.config.digest);
  const config=JSON.parse(cb);assert.equal(config.os,'linux');assert.equal(config.architecture,'amd64');
  assert.equal(config.config.Labels['org.opencontainers.image.version'],'1.2.4');
  assert.equal(config.config.Labels['org.opencontainers.image.revision'],publishedSource);
  save('PUBLISHED-IDENTITY.json',{image,reference:ref,indexDigest:digest,platformDigest:descriptor.digest,configDigest:manifest.config.digest,version:'1.2.4',source:publishedSource,platform:'linux/amd64',title:config.config.Labels['org.opencontainers.image.title']});
  return manifest.config.digest;
}

async function cleanup(){
  if(!existsSync(join(root,'RESOURCE-STATE.json'))){save('CLEANUP.json',{noResourcesCreated:true,verified:true});return;}
  const s=state(),result={containerRemoved:false,networkRemoved:false,imageCacheRetained:true};
  const containers=optionalJSON(['container','inspect',s.name]);
  if(containers){assert.equal(containers.length,1);assert.equal(containers[0].Config.Labels?.[label],s.owner);assert.equal(containers[0].Config.Image,ref);docker(['container','rm','--force',s.name]);}
  result.containerRemoved=optionalJSON(['container','inspect',s.name])===null;
  const networks=optionalJSON(['network','inspect',s.network]);
  if(networks){assert.equal(networks[0].Labels?.[label],s.owner);docker(['network','rm',s.network]);}
  result.networkRemoved=optionalJSON(['network','inspect',s.network])===null;
  if(s.port){const check=createServer();await new Promise((resolve,reject)=>{check.once('error',reject);check.listen(s.port,'127.0.0.1',()=>check.close(resolve));});result.loopbackPortReleased=true;}
  result.verified=result.containerRemoved&&result.networkRemoved;save('CLEANUP.json',result);assert(result.verified);
}

async function capture(){
  stage='published-identity';const configDigest=await publishedMetadata(),s=state();
  const {chromium}=createRequire(import.meta.url)('playwright');
  const playwright=createRequire(import.meta.url)('playwright/package.json').version;assert.equal(playwright,'1.62.1');
  // Browser capability checked before pulling or creating application resources.
  browser=await chromium.launch({headless:true,executablePath:s.chrome,chromiumSandbox:true});
  const environment=read('ENVIRONMENT.json');save('ENVIRONMENT.json',{...environment,executedBrowser:browser.version(),playwright,deviceScaleFactor:1,viewportEmulationOnly:true,physicalMobileQualified:false});
  stage='anonymous-pull';docker(['pull','--platform','linux/amd64',ref]);
  const images=dockerJSON(['image','inspect',ref]);assert.equal(images.length,1);const imageInfo=images[0];
  assert.equal(imageInfo.Id,configDigest);assert.equal(imageInfo.Os,'linux');assert.equal(imageInfo.Architecture,'amd64');assert(imageInfo.RepoDigests.includes(ref));
  stage='owned-container';const portServer=createServer();await new Promise((resolve,reject)=>{portServer.once('error',reject);portServer.listen(0,'127.0.0.1',resolve);});s.port=portServer.address().port;await new Promise(resolve=>portServer.close(resolve));save('RESOURCE-STATE.json',s);
  s.networkId=docker(['network','create','--internal','--driver','bridge','--label',label+'='+s.owner,s.network]).trim();save('RESOURCE-STATE.json',s);
  s.containerId=docker(['create','--name',s.name,'--label',label+'='+s.owner,'--platform','linux/amd64','--pull=never','--network',s.network,
    '--publish','127.0.0.1:'+s.port+':8080','--user','10001:10001','--read-only','--tmpfs','/tmp:rw,noexec,nosuid,size=16m,mode=1777',
    '--cap-drop','ALL','--security-opt','no-new-privileges:true','--memory','128m','--cpus','1','--pids-limit','128','--restart','no',ref]).trim();save('RESOURCE-STATE.json',s);
  docker(['start',s.containerId]);const started=Date.now(),url='http://127.0.0.1:'+s.port;
  let inspected;while(Date.now()-started<60000){inspected=dockerJSON(['container','inspect',s.containerId])[0];assert.equal(inspected.Image,configDigest);if(!inspected.State.Running)throw Error('CONTAINER_STOPPED');if(inspected.State.Health?.Status==='healthy')break;await new Promise(resolve=>setTimeout(resolve,500));}
  assert.equal(inspected.State.Health?.Status,'healthy');assert(inspected.HostConfig.ReadonlyRootfs);assert.equal(inspected.Config.User,'10001:10001');assert(!inspected.HostConfig.Privileged);
  assert.deepEqual(inspected.NetworkSettings.Ports['8080/tcp'],[{HostIp:'127.0.0.1',HostPort:String(s.port)}]);
  const health=await fetch(url+'/healthz',{signal:AbortSignal.timeout(5000)});assert.equal(health.status,200);
  save('STARTUP-HEALTH.json',{container:s.name,containerId:s.containerId,imageId:configDigest,publishedReference:ref,platform:'linux/amd64',running:true,healthStatus:inspected.State.Health.Status,healthHTTPStatus:health.status,loopbackOnly:true,startupMS:Date.now()-started,readOnly:true,nonroot:true,privileged:false,mounts:inspected.Mounts.map(m=>({type:m.Type,destination:m.Destination})),observedAtUTC:new Date().toISOString()});
  stage='genuine-ui';const context=await browser.newContext({viewport:{width:1280,height:900},deviceScaleFactor:1,locale:'en-US',timezoneId:'UTC',colorScheme:'light',reducedMotion:'reduce'}),page=await context.newPage();
  const browserErrors=[];page.on('pageerror',()=>browserErrors.push('page-error'));
  await page.goto(url,{waitUntil:'load'});await page.waitForFunction(()=>document.getElementById('status')?.textContent?.startsWith('Ready.')&&!document.getElementById('generate')?.disabled&&!document.getElementById('theme')?.disabled);
  assert.equal(await page.title(),'Zevyrn');assert.equal((await page.locator('.brand .version').textContent()).trim(),'v1.2.4');
  const profiles=await page.locator('[data-profile]').evaluateAll(elements=>elements.map(e=>({value:e.dataset.profile,label:e.textContent.trim()}))),themes=await page.locator('#theme option').evaluateAll(elements=>elements.map(e=>({value:e.value,label:e.textContent.trim()}))),defaultTheme=await page.locator('#theme').inputValue();
  assert.deepEqual(profiles.map(p=>p.label),['Readable','Strong Random','Custom Policy']);assert.deepEqual(themes.map(t=>t.label),['Zevyrn','Midnight','Aurora','Dusk','Slate']);assert.equal(defaultTheme,'zevyrn');
  save('APPLICATION-INVENTORY.json',{version:'1.2.4',branding:'Zevyrn',profiles,themes,defaultTheme,clipboardDemonstration:false,passwords:'Newly generated through normal UI/Web Crypto; public demonstration only; never credentials'});
  const screenshots=[],observations=[];let activeProfile='readable',settings={profile:'Readable',suffixLength:6,minWordLength:4,maxWordLength:12,batch:1};
  async function closeDialog(){if(await page.locator('#settings-disclosure').evaluate(e=>e.open))await page.locator('#settings-close').click();}
  async function generate(count){await closeDialog();await page.locator('#count').selectOption(String(count));const before=await page.locator('.password').allTextContents();let button=page.locator('#generate');if(!await button.isVisible())button=page.locator('#batch-generate');assert(await button.isEnabled());await button.click();await page.waitForFunction(({count,before})=>{const values=[...document.querySelectorAll('.password')].map(e=>e.textContent);return values.length===count&&values.every(v=>v.length>0)&&JSON.stringify(values)!==JSON.stringify(before);},{count,before});assert.equal(await page.locator('.password-row').count(),count);settings={...settings,batch:count};}
  async function actualSettings(){return page.evaluate(()=>{
    const value=id=>document.getElementById(id).value,checked=id=>document.getElementById(id).checked;
    const profile=value('profile'),result={profile,batch:Number(value('count'))};
    if(profile==='readable')return {...result,suffixLength:Number(value('suffix')),minWordLength:Number(value('min-word')),maxWordLength:Number(value('max-word'))};
    const prefix=profile==='strong-random'?'strong':'custom';
    return {...result,length:Number(value(prefix+'-length')),categories:Object.fromEntries(['uppercase','lowercase','digits','symbols'].map(c=>[c,checked(prefix+'-'+c)])),excludeAmbiguous:checked(prefix+'-ambiguous'),additionalExclusions:value(prefix+'-exclusions'),...(prefix==='custom'?{allowedSymbols:value('custom-symbol-list'),minimumCounts:Object.fromEntries(['uppercase','lowercase','digits','symbols'].map(c=>[c,Number(value('custom-min-'+c))]))}:{})};
  });}
  async function layout(){return page.evaluate(()=>({viewport:{width:innerWidth,height:innerHeight},document:{width:document.documentElement.scrollWidth,height:document.documentElement.scrollHeight},horizontalOverflow:document.documentElement.scrollWidth>innerWidth+1,clippedControls:[...document.querySelectorAll('button,input,select,textarea')].filter(e=>e.getClientRects().length).filter(e=>{const r=e.getBoundingClientRect();return r.left< -1||r.right>innerWidth+1;}).map(e=>e.id||e.tagName)}));}
  async function screen(name,viewport,requestedFullPage,group){await closeDialog();await page.setViewportSize(viewport);await page.mouse.move(1,1);await page.mouse.wheel(0,-100000);await page.waitForFunction(()=>scrollY===0);await page.evaluate(()=>document.fonts.ready);await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));const metrics=await layout();
    const completeControlsFit=await page.locator('button:visible, input:visible, select:visible, textarea:visible, summary:visible, footer:visible').evaluateAll(es=>es.every(e=>e.getBoundingClientRect().bottom<=innerHeight));
    const fullPage=requestedFullPage||!completeControlsFit,file=name+'.png';await page.screenshot({path:join(root,file),fullPage});const bytes=readFileSync(join(root,file));assert(bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])));
    const observedSettings=await actualSettings();assert.equal(observedSettings.profile,activeProfile);assert.equal(observedSettings.batch,settings.batch);
    const item={file,group,profile:activeProfile,theme:await page.locator('#theme').inputValue(),settings:observedSettings,viewport,deviceScaleFactor:1,fullPage,width:bytes.readUInt32BE(16),height:bytes.readUInt32BE(20),sha256:sha(bytes),generatedValuesPublicDemonstrations:true,generatedValueHashes:(await page.locator('.password').allTextContents()).map(sha),metrics,capturedAtUTC:new Date().toISOString()};screenshots.push(item);observations.push({file,...metrics,visualApproval:'PENDING actual PNG review, not automated acceptance'});save('SCREENSHOT-INVENTORY.json',{purpose:'presentation-screenshots',promotionEligible:false,screenshots});save('VISUAL-OBSERVATIONS.json',{observations,browserErrors,operatorApproval:'PENDING'});}
  async function narrow(name){await page.setViewportSize({width:320,height:844});await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));const metrics=await layout();observations.push({state:name,narrow320:true,...metrics});if(metrics.horizontalOverflow||metrics.clippedControls.length)await screen('issue-'+name+'-320',{width:320,height:844},true,'narrow-or-issue');}
  await generate(1);await screen('readable-desktop',{width:1280,height:900},false,'primary');await screen('readable-mobile',{width:390,height:844},true,'primary');await screen('readable-320',{width:320,height:844},true,'narrow-or-issue');
  const originalValues=await page.locator('.password').allTextContents();for(const theme of themes.filter(t=>t.value!==defaultTheme)){await page.locator('#theme').selectOption(theme.value);assert.deepEqual(await page.locator('.password').allTextContents(),originalValues);await screen('theme-'+theme.value,{width:1280,height:900},true,'themes');}await page.locator('#theme').selectOption(defaultTheme);
  activeProfile='strong-random';await page.locator('[data-profile="strong-random"]').click();await page.locator('#settings-summary').click();await page.locator('#strong-length').fill('20');for(const category of ['uppercase','lowercase','digits','symbols'])await page.locator('#strong-'+category).check();await page.locator('#strong-ambiguous').check();await page.locator('#strong-exclusions').fill('');await page.locator('#settings-done').click();settings={profile:'Strong Random',length:20,categories:['uppercase','lowercase','digits','symbols'],excludeAmbiguous:true,batch:1};await generate(1);await screen('strong-random-desktop',{width:1280,height:900},false,'profiles');await screen('strong-random-mobile',{width:390,height:844},true,'profiles');await narrow('strong-random');
  activeProfile='custom-policy';await closeDialog();await page.locator('[data-profile="custom-policy"]').click();await page.locator('#custom-length').fill('24');for(const category of ['uppercase','lowercase','digits','symbols']){await page.locator('#custom-'+category).check();await page.locator('#custom-min-'+category).fill('2');}await page.locator('#custom-symbol-list').fill('-_@#%*+');await page.locator('#custom-ambiguous').check();await page.locator('#custom-exclusions').fill('');settings={profile:'Custom Policy',length:24,minimumEachCategory:2,categories:['uppercase','lowercase','digits','symbols'],allowedSymbols:'-_@#%*+',excludeAmbiguous:true,additionalExclusions:'',batch:1};await generate(1);await screen('custom-policy-desktop',{width:1280,height:900},true,'profiles');await screen('custom-policy-mobile',{width:390,height:844},true,'profiles');await narrow('custom-policy');
  activeProfile='strong-random';await page.locator('[data-profile="strong-random"]').click();settings={profile:'Strong Random',length:20,categories:['uppercase','lowercase','digits','symbols'],excludeAmbiguous:true,batch:5};await generate(5);await screen('batch-five-desktop',{width:1280,height:900},true,'batch');await screen('batch-five-mobile',{width:390,height:844},true,'batch');await narrow('batch-five');
  save('VISUAL-OBSERVATIONS.json',{observations,browserErrors,operatorApproval:'PENDING actual review of every PNG',physicalMobileQualified:false});assert.equal(browserErrors.length,0);assert(!observations.some(o=>o.horizontalOverflow||o.clippedControls?.length),'Preserved visual issue needs review; no application correction');
  save('CAPTURE-RESULT.json',{status:'CAPTURED — operator visual approval pending',purpose:'presentation-screenshots',promotionEligible:false,screenshotCount:screenshots.length,actualPublishedRuntime:true,noMocksOrAssetModification:true});await context.close();
}

function finalize(){
  const inventory=existsSync(join(root,'SCREENSHOT-INVENTORY.json'))?read('SCREENSHOT-INVENTORY.json'):{screenshots:[]};
  const escape=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const sections=[['primary','Primary desktop and mobile'],['profiles','Password profiles'],['batch','Five-password batch'],['themes','Theme comparison (default uses Readable primary)'],['narrow-or-issue','Narrow mobile / issue evidence']];
  const gallery='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Zevyrn published screenshot review</title><style>body{font:16px system-ui;margin:2rem;max-width:1400px;background:#f3f4f6;color:#111827}section{margin-block:3rem}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:1.5rem}figure{margin:0;padding:1rem;background:white;border:1px solid #cbd5e1;border-radius:.5rem}img{max-width:100%;height:auto}a{color:#1d4ed8}figcaption{margin-block:.5rem}</style><h1>Genuine published Zevyrn screenshot candidates</h1><p>All visible values are newly generated, publicly disclosed demonstrations and must never be used as credentials. Mobile is viewport emulation, not physical-device qualification. Visual approval is pending; no repository integration authorized.</p>'+sections.map(([group,title])=>'<section><h2>'+escape(title)+'</h2><div class="grid">'+inventory.screenshots.filter(s=>s.group===group).map(s=>'<figure><a href="'+escape(s.file)+'"><img loading="lazy" src="'+escape(s.file)+'" alt="Zevyrn '+escape(s.profile)+' in '+escape(s.theme)+' theme"></a><figcaption>'+escape(s.file)+' — '+s.width+'×'+s.height+' PNG; CSS '+s.viewport.width+'×'+s.viewport.height+'; '+(s.fullPage?'full page':'viewport')+'. <a href="'+escape(s.file)+'">Original resolution</a></figcaption></figure>').join('')+'</div></section>').join('')+'</html>';
  writeFileSync(join(root,'GALLERY.html'),gallery);const files={};for(const name of readdirSync(root).sort()){if(name==='SHA256-MANIFEST.json')continue;assert(!lstatSync(join(root,name)).isSymbolicLink());assert(lstatSync(join(root,name)).isFile());files[name]=sha(readFileSync(join(root,name)));}save('SHA256-MANIFEST.json',{schemaVersion:1,purpose:'presentation-screenshots',promotionEligible:false,image:ref,files});
}

try{const mode=process.argv[2];if(mode==='preflight')await preflight();else if(mode==='capture'){try{await capture();}finally{await browser?.close();await cleanup();}}else if(mode==='cleanup')await cleanup();else if(mode==='finalize')finalize();else throw Error('UNSUPPORTED_MODE');}
catch(error){save('FAILURE.json',{stage,errorClass:error.name,purpose:'presentation-screenshots',promotionEligible:false,operatorReviewRequired:true});console.error('SCREENSHOT_PROPOSAL_EXECUTION_FAILED stage='+stage+' class='+error.name);process.exitCode=1;}
