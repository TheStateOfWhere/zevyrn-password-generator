import {openSettings,closeSettings,selectProfile} from './browser-dialog.mjs';
import {auditContrast} from './browser-contrast.mjs';
// Local-only Edge verification. Passwords are deterministic public fixtures.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {writeFile} from 'node:fs/promises';
import {screenshotDirectory} from './browser-artifacts.mjs';
const {chromium}=createRequire(import.meta.url)(process.env.KEYSMITH_PLAYWRIGHT_MODULE||'playwright');
// BEGIN THEMES OBSERVATION DIAGNOSTICS — temporary, no synchronization correction.
import {createHash as themesDiagnosticHash} from 'node:crypto';
const themesDiagnostic = (() => {
  const started = process.hrtime.bigint(), records = [], requestIds = new WeakMap();
  let phase = 'module-start', sequence = 0, pageSequence = 0, emitted = 0, dropped = 0;
  const hash = value => themesDiagnosticHash('sha256').update(String(value)).digest('hex');
  const staticPaths = new Set(['/', '/index.html', '/theme.js', '/startup.js', '/app.js', '/core.js', '/dictionary.js', '/profiles.js', '/policy.js', '/random-password.js', '/profile-output.js', '/styles.css', '/favicon.ico', '/50x.html']);
  // This controls diagnostic disclosure only. It never filters or accepts requests.
  const url = value => {
    try {
      const parsed = new URL(value), local = parsed.origin === 'http://127.0.0.1:4173';
      return {origin:local ? parsed.origin : '<redacted-origin>', originSHA256:hash(parsed.origin),
        pathname:local && staticPaths.has(parsed.pathname) ? parsed.pathname : '<redacted-path>', pathnameSHA256:hash(parsed.pathname),
        hasQuery:!!parsed.search, hasFragment:!!parsed.hash};
    } catch { return {invalidURL:true, valueSHA256:hash(value)}; }
  };
  const record = (kind, fields = {}) => {
    if (records.length >= 20000) { dropped++; return; }
    records.push({kind, timeMS:Number(process.hrtime.bigint()-started)/1e6, phase, ...fields});
  };
  const mark = (name, fields = {}) => { phase = name; record('milestone', fields); };
  const stack = (value, depth = 0) => value && depth < 3 ? {
    callFrames:(value.callFrames || []).slice(0,12).map(f=>({url:url(f.url),line:f.lineNumber,column:f.columnNumber})),
    parent:stack(value.parent,depth+1)
  } : undefined;
  const errorCode = text => /^net::ERR_[A-Z0-9_]+$/.test(text || '') ? text : '<redacted-error>';
  const attach = async page => {
    const pageId = ++pageSequence;
    page.on('request', request => {
      const id = ++sequence; requestIds.set(request,id);
      record('request-start',{pageId,id,url:url(request.url()),method:request.method(),resourceType:request.resourceType(),navigation:request.isNavigationRequest()});
    });
    page.on('requestfinished',request=>record('request-finish',{pageId,id:requestIds.get(request),url:url(request.url()),timing:request.timing()}));
    page.on('requestfailed',request=>record('request-failure',{pageId,id:requestIds.get(request),url:url(request.url()),error:errorCode(request.failure()?.errorText)}));
    page.on('domcontentloaded',()=>record('dom-content-loaded',{pageId}));
    page.on('load',()=>record('window-load',{pageId}));
    page.on('framenavigated',frame=>{if(frame===page.mainFrame())record('frame-navigation',{pageId,url:url(frame.url())});});
    page.on('pageerror',()=>record('page-error',{pageId}));
    page.on('console',message=>record('console-type',{pageId,type:message.type()}));
    try {
      await page.exposeBinding('__zevyrnThemesDiagnostic',(_,value)=>record('readiness',{
        pageId,name:value.name,browserMS:value.browserMS,timeOrigin:value.timeOrigin,
        state:value.state,generateDisabled:value.generateDisabled,readyState:value.readyState
      }));
      await page.addInitScript(()=>{
        const report = (name, fields = {}) => { void window.__zevyrnThemesDiagnostic({name,browserMS:performance.now(),timeOrigin:performance.timeOrigin,...fields}).catch(()=>{}); };
        report('document-init');
        document.addEventListener('DOMContentLoaded',()=>report('dom-content-loaded'));
        window.addEventListener('load',()=>report('window-load'));
        let last;
        const observe = () => {
          const status = document.getElementById('status'), button = document.getElementById('generate');
          const state = status?.textContent?.startsWith('Ready.') ? 'ready' : status?.textContent?.startsWith('Loading') ? 'loading' : 'other';
          const fields = {state,generateDisabled:button?.disabled,readyState:document.readyState}, key=JSON.stringify(fields);
          if(key!==last){last=key;report('state',fields);}
        };
        new MutationObserver(observe).observe(document,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:['disabled']}); observe();
      });
      const cdp = await page.context().newCDPSession(page);
      await cdp.send('Network.enable');
      cdp.on('Network.requestWillBeSent',event=>record('request-initiator',{
        pageId,id:event.requestId,url:url(event.request.url),method:event.request.method,type:event.type,cdpTime:event.timestamp,
        initiator:{type:event.initiator?.type,url:event.initiator?.url ? url(event.initiator.url) : undefined,line:event.initiator?.lineNumber,stack:stack(event.initiator?.stack)}
      }));
      cdp.on('Network.loadingFinished',event=>record('cdp-request-finish',{pageId,id:event.requestId,cdpTime:event.timestamp}));
      cdp.on('Network.loadingFailed',event=>record('cdp-request-failure',{pageId,id:event.requestId,cdpTime:event.timestamp,type:event.type,error:errorCode(event.errorText)}));
    } catch { record('diagnostic-capability-unavailable',{pageId}); }
  };
  const flush = () => {
    try {
      while(emitted<records.length)process.stdout.write('ZEVYRN_THEMES_DIAG '+JSON.stringify(records[emitted++])+'\n');
      process.stdout.write('ZEVYRN_THEMES_DIAG '+JSON.stringify({kind:'buffer-summary',records:records.length,dropped})+'\n');
    } catch { process.stderr.write('ZEVYRN_THEMES_DIAG_OUTPUT_UNAVAILABLE\n'); }
  };
  let playwrightVersion='unavailable';
  try { playwrightVersion=createRequire(import.meta.url)((process.env.KEYSMITH_PLAYWRIGHT_MODULE||'playwright')+'/package.json').version; } catch { record('playwright-version-unavailable'); }
  return {mark,attach,flush,playwrightVersion};
})();
// END THEMES OBSERVATION DIAGNOSTICS.
const artifact=await screenshotDirectory('themes');
const root=fileURLToPath(new URL('../',import.meta.url));
const server=spawn(process.execPath,['scripts/serve.mjs'],{cwd:root,stdio:['ignore','pipe','pipe']});
let browser;
const themes=['zevyrn','midnight','aurora','dusk','slate'];
const results={cases:[],contrast:[],storage:[],screenshots:[]};
async function setup(options={}){
  const context=await browser.newContext({viewport:{width:1280,height:1000},colorScheme:'light',reducedMotion:'reduce',
    ...(options.saved!==undefined?{storageState:{cookies:[],origins:[{origin:'http://127.0.0.1:4173',localStorage:[{name:'keysmith.theme',value:options.saved}]}]}}:{})});
  await context.route('**/favicon.ico',r=>r.fulfill({status:204}));
  await context.route('**/styles.css',async r=>{await new Promise(resolve=>setTimeout(resolve,150));await r.continue();});
  if(options.scriptFailure)await context.route('**/theme.js',r=>r.abort());
  await context.addInitScript(({readFail,writeFail})=>{
    globalThis.themeFixture={draws:0,copies:[],writes:[],unsafe:0,firstFrame:null};let word=0,rank=0;
    Object.defineProperty(globalThis,'crypto',{configurable:true,value:{getRandomValues(b){themeFixture.draws++;if(b instanceof Uint8Array){b.fill(0);b[b.length-1]=rank++%256;}else b[0]=[0,0,0,0,8,0,8,0,8][word++%9];return b;}}});
    Object.defineProperty(navigator.clipboard,'writeText',{configurable:true,value:async value=>{themeFixture.copies.push(value);}});
    const get=Storage.prototype.getItem,set=Storage.prototype.setItem;
    Storage.prototype.getItem=function(key){if(readFail)throw new DOMException('Denied','SecurityError');return get.call(this,key);};
    Storage.prototype.setItem=function(key,value){
      if(this!==window.localStorage||key!=='keysmith.theme'||!['zevyrn','midnight','aurora','dusk','slate'].includes(value)){themeFixture.unsafe++;throw Error('Forbidden persistence');}
      if(writeFail)throw new DOMException('Denied','QuotaExceededError');
      themeFixture.writes.push([key,value]);return set.call(this,key,value);
    };
    for(const name of ['fetch','XMLHttpRequest','WebSocket'])Object.defineProperty(globalThis,name,{configurable:true,value:()=>{themeFixture.unsafe++;throw Error('Forbidden network use');}});
    requestAnimationFrame(()=>{themeFixture.firstFrame={theme:document.documentElement.dataset.theme,background:getComputedStyle(document.documentElement).backgroundColor};});
  },options);
  const page=await context.newPage();const logs=[],errors=[],requests=[];
  page.on('console',m=>logs.push(m.type()));page.on('pageerror',()=>errors.push('Page error'));
  await themesDiagnostic.attach(page);
  themesDiagnostic.mark('source-39-before');
  await page.goto('http://127.0.0.1:4173/',{waitUntil:'networkidle'});
  themesDiagnostic.mark('source-39-after');
  themesDiagnostic.mark('original-observer-registration');
  page.on('request',r=>requests.push(r.resourceType()));
  return {context,page,logs,errors,requests};
}
const background=page=>page.evaluate(()=>getComputedStyle(document.documentElement).backgroundColor);
const snapshot=page=>page.evaluate(()=>({passwords:[...document.querySelectorAll('.password')].map(e=>e.textContent),
  settings:[...document.querySelector('#settings-form').elements].map(e=>[e.id,e.value,e.checked,e.disabled]),
  show:document.querySelector('#show').checked,manual:document.querySelector('#manual').checked,
  entropy:document.querySelector('#entropy').textContent,status:document.querySelector('#status').textContent,
  copies:themeFixture.copies,draws:themeFixture.draws,copyDisabled:document.querySelector('#copy-all').disabled,
  cards:[...document.querySelectorAll('.password-row')].map(e=>e.outerHTML)}));
async function contrast(page,label){
  const report=await page.evaluate(auditContrast);
  assert.deepEqual(report.failures,[],label+' rendered contrast');results.contrast.push({label,...report});
}
try{
  await new Promise((resolve,reject)=>{server.stdout.once('data',resolve);server.once('error',reject);server.once('exit',()=>reject(Error('Local preview stopped')));});
  browser=await chromium.launch({headless:true,...(process.env.KEYSMITH_BROWSER_PATH?{executablePath:process.env.KEYSMITH_BROWSER_PATH}:{})});results.browser=browser.version();
  themesDiagnostic.mark('executed-tooling',{edge:browser.version(),playwright:themesDiagnostic.playwrightVersion,node:process.version,launch:{headless:true,executableSelection:process.env.KEYSMITH_BROWSER_PATH?'explicit-installed-edge':'playwright-default',viewport:[1280,1000],colorScheme:'light',reducedMotion:'reduce'}});
  const f=await setup();const {page}=f;
  assert.equal(await page.locator('#theme').inputValue(),'zevyrn');
  for(const profile of ['readable','strong-random','custom-policy']){
  themesDiagnostic.mark('source-60-before');
    await openSettings(page);await selectProfile(page,profile);await closeSettings(page);await page.locator('#count').selectOption('5');
  themesDiagnostic.mark('source-60-after');
  themesDiagnostic.mark('source-61-before');
    if(profile==='custom-policy'){await openSettings(page);await page.locator('#custom-length').fill('128');}
  themesDiagnostic.mark('source-61-after');
  themesDiagnostic.mark('source-62-before');
    await closeSettings(page);await page.locator('#generate').click();await closeSettings(page);await (await page.locator('#copy-all').isVisible()?page.locator('#copy-all'):page.locator('.copy-password').first()).click();
  themesDiagnostic.mark('source-62-after');
    for(const hidden of [false,true]){
  themesDiagnostic.mark('source-64-before');
      await closeSettings(page);await page.locator('#show').setChecked(!hidden);await closeSettings(page);await page.locator('#manual').check();
  themesDiagnostic.mark('source-64-after');
      for(const theme of themes){
  themesDiagnostic.mark('source-66-before');
        const before=await snapshot(page);await closeSettings(page);await page.locator('#theme').selectOption(theme);
  themesDiagnostic.mark('source-66-after');
        assert.deepEqual(await snapshot(page),before,'Theme changes preserve password/settings/copy/randomness state');
  themesDiagnostic.mark('source-68-before');
        await closeSettings(page);await page.locator('#theme').focus();await contrast(page,profile+'/'+theme+'/'+hidden);
  themesDiagnostic.mark('source-68-after');
  themesDiagnostic.mark('source-69-before');
        if(!hidden){await closeSettings(page);await page.locator('#generate').hover();await contrast(page,profile+'/'+theme+'/primary-hover');await page.locator('.row-top button').first().hover();await contrast(page,profile+'/'+theme+'/copy-hover');}
  themesDiagnostic.mark('source-69-after');
  themesDiagnostic.mark('source-70-before');
        if(!hidden){await closeSettings(page);await page.locator('#settings-summary').click();assert.equal(await page.locator('#settings-disclosure').evaluate(e=>e.matches(':modal')),true);await page.locator('#profile').focus();await contrast(page,profile+'/'+theme+'/settings-dialog');await closeSettings(page);}
  themesDiagnostic.mark('source-70-after');
        for(const width of [320,390,768,1280]){
  themesDiagnostic.mark('source-72-before');
          await page.setViewportSize({width,height:1000});await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));await closeSettings(page);
  themesDiagnostic.mark('source-72-after');
          assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'No horizontal overflow');
          const box=await page.locator('#theme').boundingBox();assert.ok(box.height>=44);
          results.cases.push({profile,theme,hidden,width});
          if(profile==='custom-policy'&&theme==='dusk'&&!hidden&&width<=390){const path=artifact('amethyst-long-mobile-'+width+'.png');await page.screenshot({path,fullPage:true});results.screenshots.push(path);}
        }
        if(profile==='readable'&&!hidden){const path=artifact(theme+'-desktop.png');await page.screenshot({path,fullPage:true});results.screenshots.push(path);}
      }
    }
  themesDiagnostic.mark('source-81-before');
    await closeSettings(page);await page.locator('#show').check();await closeSettings(page);await page.locator('#manual').uncheck();
  themesDiagnostic.mark('source-81-after');
  themesDiagnostic.mark('source-82-before');
    const before=await page.locator('.password').allTextContents();await page.locator('.regenerate').nth(1).click();
  themesDiagnostic.mark('source-82-after');
    const after=await page.locator('.password').allTextContents();assert.ok(after.every((v,i)=>i===1||v===before[i]));
  themesDiagnostic.mark('source-84-before');
    await page.locator('.row-top button').first().click();assert.ok(await page.evaluate(v=>themeFixture.copies.at(-1)===v,after[0]));
  themesDiagnostic.mark('source-84-after');
  themesDiagnostic.mark('source-85-before');
    if(profile==='readable'){await page.locator('.component-disclosure summary').first().click();await page.locator('.component-copy button').first().click();assert.ok(await page.evaluate(v=>themeFixture.copies.at(-1)===v,after[0].split('.')[0]));}
  themesDiagnostic.mark('source-85-after');
  }
  // Maximum literal-policy batch remains literal in both display modes.
  themesDiagnostic.mark('source-88-before');
  await closeSettings(page);await page.locator('#count').selectOption('20');
  themesDiagnostic.mark('source-88-after');
  themesDiagnostic.mark('source-89-before');
  await closeSettings(page);await page.locator('#generate').click();
  themesDiagnostic.mark('source-89-after');
  const maximumBatch=await page.locator('.password').allTextContents();
  assert.equal(maximumBatch.length,20);
  assert.ok(maximumBatch.every(value=>value.length===128));
  for(const width of [320,390,768,1280]){
  themesDiagnostic.mark('source-94-before');
    await page.setViewportSize({width,height:1000});await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));await closeSettings(page);
  themesDiagnostic.mark('source-94-after');
    for(const manual of [false,true]){
  themesDiagnostic.mark('source-96-before');
      await closeSettings(page);await page.locator('#manual').setChecked(manual);
  themesDiagnostic.mark('source-96-after');
      assert.deepEqual(await page.locator('.password').allTextContents(),maximumBatch);
      assert.equal(await page.locator('.password .segment').count(),0);
      assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    }
  }
  // Visible field errors, hover and keyboard focus must pass actual rendered colors.
  themesDiagnostic.mark('source-103-before');
  await openSettings(page);await page.locator('#custom-exclusions').fill('A'.repeat(257));assert.equal(await page.locator('#generate').isDisabled(),true);
  themesDiagnostic.mark('source-103-after');
  themesDiagnostic.mark('source-104-before');
  for(const theme of themes){const before=await snapshot(page);await closeSettings(page);await page.locator('#theme').selectOption(theme);assert.deepEqual(await snapshot(page),before,'Invalid settings and stale copy state preserved');assert.equal(await page.locator('#copy-all').isDisabled(),true);await closeSettings(page);await page.locator('#theme').hover();await contrast(page,'errors/hover/'+theme);await openSettings(page);await page.locator('#custom-exclusions').focus();await contrast(page,'settings/errors/'+theme);await closeSettings(page);}
  themesDiagnostic.mark('source-104-after');
  themesDiagnostic.mark('source-105-before');
  await openSettings(page);await page.locator('#custom-exclusions').fill('');await closeSettings(page);await page.locator('#theme').focus();
  themesDiagnostic.mark('source-105-after');
  themesDiagnostic.mark('source-106-before');
  await page.keyboard.press('Home');await page.keyboard.press('ArrowDown');await page.keyboard.press('Enter');
  themesDiagnostic.mark('source-106-after');
  assert.equal(await page.locator('#theme').inputValue(),'midnight');assert.equal(await page.evaluate(()=>document.activeElement.id),'theme');
  themesDiagnostic.mark('source-108-before');
  await page.keyboard.press('Escape');await page.keyboard.press('Tab');assert.equal(await page.locator('[data-profile]').first().evaluate(e=>document.activeElement===e),true);
  themesDiagnostic.mark('source-108-after');
  themesDiagnostic.mark('source-109-before', {observedRequestTypes:f.requests.slice()});
  assert.deepEqual(f.requests,[],'No theme/profile interaction requests before reload');
  themesDiagnostic.mark('source-109-after');
  for(const theme of ['zevyrn','midnight','aurora','dusk','slate']){
  themesDiagnostic.mark('source-111-before');
    await closeSettings(page);await page.locator('#theme').selectOption(theme);const b=await background(page);await page.emulateMedia({colorScheme:'dark'});assert.equal(await background(page),b);await page.emulateMedia({colorScheme:'light'});assert.equal(await background(page),b);
  themesDiagnostic.mark('source-111-after');
  themesDiagnostic.mark('source-112-before');
    await page.reload({waitUntil:'networkidle'});assert.equal(await page.locator('#theme').inputValue(),theme);
  themesDiagnostic.mark('source-112-after');
    assert.equal(await page.evaluate(()=>themeFixture.firstFrame.theme),theme);
    assert.equal(await page.evaluate(()=>themeFixture.firstFrame.background),b);results.storage.push({theme,reload:true,firstFrame:true});
  }
  // After the last reload, isolate requests from theme changes.
  themesDiagnostic.mark('source-117-before', {observedRequestTypes:f.requests.slice()});
  f.requests.length=0;await closeSettings(page);await page.locator('#theme').selectOption('aurora');await page.waitForTimeout(100);assert.deepEqual(f.requests,[]);
  themesDiagnostic.mark('source-117-after');
  assert.equal(await page.evaluate(()=>themeFixture.unsafe),0);assert.equal(await page.evaluate(()=>sessionStorage.length),0);
  assert.deepEqual(await page.evaluate(()=>Object.keys(localStorage)),['keysmith.theme']);
  assert.deepEqual(f.errors,[]);assert.deepEqual(f.logs,[]);
  await page.emulateMedia({forcedColors:'active'});await closeSettings(page);await page.locator('#theme').focus();
  assert.equal(await page.evaluate(()=>matchMedia('(forced-colors: active)').matches),true);
  assert.notEqual(await page.locator('#theme').evaluate(e=>getComputedStyle(e).outlineStyle),'none');
  const forced=artifact('forced-colors.png');await page.screenshot({path:forced,fullPage:true});results.screenshots.push(forced);await f.context.close();
  for(const options of [{saved:'bogus'},{saved:'dark',readFail:true},{writeFail:true},{scriptFailure:true}]){
    const t=await setup(options);
    assert.equal(await t.page.locator('#theme').inputValue(),'zevyrn');
    if(options.scriptFailure){assert.equal(await t.page.locator('#theme').isDisabled(),true);await t.page.emulateMedia({colorScheme:'dark'});assert.equal(await background(t.page),'rgb(247, 249, 255)');}
    else{
      await t.page.locator('#theme').selectOption('dusk');assert.equal(await t.page.evaluate(()=>document.documentElement.dataset.theme),'dusk');
      if(options.writeFail){assert.equal(await t.page.locator('#theme-save-status').isVisible(),true);await contrast(t.page,'save-failure');}
      if(options.readFail)assert.equal(await t.page.locator('#theme-save-status').isVisible(),false); // successful save recovers
    }
    assert.equal(await t.page.evaluate(()=>themeFixture.unsafe),0);assert.deepEqual(t.errors,[]);
    results.storage.push({...options,pass:true});await t.context.close();
  }
  results.result='PASS';await writeFile(artifact('results.png').replace(/\.png$/,'.json'),JSON.stringify(results,null,2)+'\n');
  console.log('PASS: '+results.cases.length+' profile/theme/hidden/viewport cases; '+results.contrast.length+' rendered contrast checks; persistence, first frame, OS changes, denied storage, script fallback, keyboard and forced colors.');
}finally{themesDiagnostic.flush();await browser?.close();server.kill();themesDiagnostic.flush();}
