// Optional browser QA: VI_PLAYWRIGHT points to an installed Playwright package.
// Run after npm run build. No browser/package download or external requests.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
const require=createRequire(import.meta.url);
const {chromium}=require(process.env.VI_PLAYWRIGHT||'playwright');
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const output=path.join(root,'.qa','pass02');fs.mkdirSync(output,{recursive:true});
const probe=http.createServer();await new Promise(r=>probe.listen(0,'127.0.0.1',r));
const port=probe.address().port;await new Promise(r=>probe.close(r));
const server=spawn(process.execPath,['scripts/serve-site.mjs'],{cwd:root,env:{...process.env,VI_PORT:String(port)},stdio:['ignore','pipe','pipe']});
let browser;
const results=[],errors=[];
try{
  await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('Server timeout')),5000);server.stdout.once('data',()=>{clearTimeout(timer);resolve();});server.once('error',reject);});
  browser=await chromium.launch({headless:true});
  const page=await browser.newPage({reducedMotion:'reduce'});page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/*',route=>new URL(route.request().url()).hostname==='127.0.0.1'?route.continue():route.abort());
  const go=route=>page.goto(`http://127.0.0.1:${port}${route}`);
  for(const width of [320,375,390,1280]){
    await page.setViewportSize({width,height:900});
    for(const route of ['/','/modules/color.html','/modules/interaction.html','/search.html']){
      await go(route);
      if(route==='/search.html')await page.waitForFunction(()=>document.querySelector('#search-count').textContent.startsWith('Найдено:'));
      const geometry=await page.evaluate(()=>({viewport:innerWidth,document:document.documentElement.scrollWidth,body:document.body.scrollWidth}));
      assert.ok(geometry.document<=width&&geometry.body<=width,JSON.stringify({width,route,...geometry}));
      if(route==='/modules/color.html'){
        const labels=await page.locator('.sequence b').evaluateAll(nodes=>nodes.map(el=>{
          const range=document.createRange();range.selectNodeContents(el);
          const r=range.getBoundingClientRect(),parent=el.getBoundingClientRect();
          return {text:el.textContent,left:r.left,right:r.right,parentLeft:parent.left,parentRight:parent.right};
        }));
        for(const label of labels)assert.ok(label.left>=0&&label.right<=width&&label.right<=label.parentRight+1,JSON.stringify(label));
        assert.ok(labels.some(l=>l.text==='Подтверждение'));
        await page.locator('.sequence-list').screenshot({path:path.join(output,`sequences-${width}.png`),style:'.topbar,.skip{visibility:hidden!important}'});
      }
      if(route==='/modules/interaction.html'){
        const select=page.locator('#select-object'),apply=page.locator('#apply-object'),input=page.locator('#object-input');
        const phase=()=>page.locator('.lab-object').getAttribute('data-phase');
        assert.equal(await input.isDisabled(),true);assert.equal(await apply.isDisabled(),true);
        for(let cycle=0;cycle<2;cycle++){
          await select.click();assert.equal(await phase(),'selected');assert.equal(await apply.isDisabled(),true);
          // Native disabled click and keyboard tab order must not bypass orange.
          await apply.evaluate(el=>el.click());assert.equal(await phase(),'selected');
          await input.focus();await page.keyboard.press('Tab');assert.equal(await page.locator('#reset-object').evaluate(el=>el===document.activeElement),true);
          // Also reject synthetic clicks which can dispatch to disabled controls.
          await apply.dispatchEvent('click');assert.equal(await phase(),'selected');
          await input.fill(' ');assert.equal(await apply.isDisabled(),true);
          await input.fill('Изменённый объект '+cycle);assert.equal(await phase(),'editing');assert.equal(await apply.isEnabled(),true);
          if(cycle===0)await page.locator('.interaction-lab').screenshot({path:path.join(output,`action-editing-${width}.png`),style:'.topbar,.skip{visibility:hidden!important}'});
          await apply.focus();await page.keyboard.press('Enter');assert.equal(await phase(),'applied');assert.equal(await input.isDisabled(),true);assert.equal(await apply.isDisabled(),true);
        }
        await page.locator('#reset-object').click();assert.equal(await phase(),'idle');assert.equal(await input.inputValue(),'Новый объект');assert.equal(await apply.isDisabled(),true);
        await select.click();await input.fill('');await page.locator('#reset-object').click();assert.equal(await phase(),'idle');assert.equal(await input.isDisabled(),true);
        await page.evaluate(()=>scrollTo(0,0));
        await page.screenshot({path:path.join(output,`interaction-${width}.png`),fullPage:true});
      }
      results.push({width,route,...geometry,status:'PASS'});
    }
    await go('/search.html?q='+encodeURIComponent('Ахтырко')+'&status=source-confirmed');
    await page.waitForFunction(()=>document.querySelector('#search-count').textContent.startsWith('Найдено: 2.'));
    const rows=page.locator('.search-result');assert.equal(await rows.count(),2);
    for(const row of await rows.all()){
      assert.equal(await row.locator('.tiny-label').textContent(),'Утверждения');
      assert.equal(await row.locator('small').textContent(),'source-confirmed');
      assert.doesNotMatch(await row.textContent(),/VI-гипотеза|тождество листов/);
    }
    await page.screenshot({path:path.join(output,`search-akhtyrko-${width}.png`),fullPage:true});
    await rows.first().click();assert.ok(new URL(page.url()).hash);assert.equal(await page.locator(':target').count(),1);
    results.push({width,check:'ACTION gating, reset, disabled keyboard/click, Ахтырко + source-confirmed and target',status:'PASS'});
  }
  // Negative attribution: uncertain identity and VI hypotheses cannot become confirmed results.
  for(const query of ['тождество листов','VI-гипотеза']){
    await go('/search.html?q='+encodeURIComponent(query)+'&status=source-confirmed');
    await page.waitForFunction(()=>document.querySelector('#search-count').textContent.startsWith('Найдено: 0.'));
    assert.equal(await page.locator('.search-result').count(),0);
  }
  for(const [query,status] of [['тождество листов','needs-verification'],['Magic item','source-conflict']]){
    await go('/search.html?q='+encodeURIComponent(query)+'&status='+status);
    await page.waitForFunction(()=>document.querySelector('#search-results .search-result'));
    assert.equal(await page.locator('.search-result').count(),1);
  }
  assert.deepEqual(errors,[]);
  const report={status:'PASS',browser:await browser.version(),results,negativeAttribution:'PASS',pageErrors:errors};
  fs.writeFileSync(path.join(output,'browser-results.json'),JSON.stringify(report,null,2)+'\n');
  console.log(JSON.stringify(report,null,2));
}finally{
  await browser?.close();server.kill();await new Promise(resolve=>server.once('exit',resolve));
}
