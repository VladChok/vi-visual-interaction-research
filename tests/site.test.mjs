import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { execFileSync,spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { markdown,resolveLink,documentClaims,escape } from '../site/lib.mjs';
import vm from 'node:vm';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..'),dist=path.join(root,'.site-dist');
const json=p=>JSON.parse(fs.readFileSync(path.join(root,p),'utf8'));
execFileSync(process.execPath,['scripts/build-site.mjs'],{cwd:root,stdio:'pipe'});
const walk=dir=>fs.readdirSync(dir,{withFileTypes:true}).flatMap(f=>f.isDirectory()?walk(path.join(dir,f.name)):[path.join(dir,f.name)]);
const htmlFiles=walk(dist).filter(p=>p.endsWith('.html'));
const unescape=s=>s.replaceAll('&amp;','&').replaceAll('&#39;',"'").replaceAll('&quot;','"');

test('all local page links, fragments and image/script assets resolve',()=>{
  for(const file of htmlFiles){const html=fs.readFileSync(file,'utf8');
    for(const match of html.matchAll(/(?:href|src)="([^"]+)"/g)){
      const href=unescape(match[1]);if(/^[a-z]+:/i.test(href))continue;
      const url=new URL(href,'http://local/'+path.relative(dist,file).replaceAll('\\','/'));
      const target=path.join(dist,decodeURIComponent(url.pathname).replace(/^\//,'')||'index.html');
      assert.ok(fs.existsSync(target),`${file}: missing ${href}`);
      if(url.hash && target.endsWith('.html'))assert.ok(fs.readFileSync(target,'utf8').includes(`id="${decodeURIComponent(url.hash.slice(1))}"`),`${file}: missing fragment ${href}`);
    }
    assert.ok(html.includes('lang="ru"'));assert.ok(html.includes('id="main"'));
    assert.equal(/<(?:img|script)[^>]+src="https?:/i.test(html),false,'No third-party embedded assets');
  }
});

test('owner semantics and historical provenance remain separate from game meanings',()=>{
  const s=json('data/vi-semantics.json');assert.equal(s.status,'owner-approved');assert.equal(s.author,'VladChok');
  assert.deepEqual(s.families.map(f=>f.id),['yellow','blue','red','green']);assert.equal(s.colors.length,15);
  assert.deepEqual(s.sequences.map(q=>q.colors),[['yellow','orange','green'],['blue','indigo'],['white','beige','brown'],['purple','indigo','gold'],['black','pink','white']]);
  const ids=new Set(s.colors.map(c=>c.id));s.sequences.forEach(q=>{assert.equal(q.colors.length,q.steps.length);q.colors.forEach(id=>assert.ok(ids.has(id)));});
  const all=[...json('sources/manifest.json').sources,...json('sources/atlas-history.json').sources];
  assert.equal(new Set(all.map(s=>s.id)).size,all.length);
  for(const s of json('sources/atlas-history.json').sources){for(const key of ['id','title','attribution','url','checked_on','access_status','rights','supports_ru','layer','caveat_ru'])assert.ok(s[key]);assert.equal(s.local_copy,null);assert.equal(s.reuse,'link-only');}
  const ci=new Set(json('data/cases.json').cases.map(c=>c.id)),si=new Set(all.map(s=>s.id));
  for(const t of json('site/timeline.json')){t.case_ids.forEach(id=>assert.ok(ci.has(id)));t.source_ids.forEach(id=>assert.ok(si.has(id)));}
  assert.match(json('data/colors.json').colors.find(c=>c.id==='green').meaning_ru,/DOOM/);
});

test('all 15 exact definitions and five named sequences match the committed VI MASTER',()=>{
  const committed=JSON.parse(execFileSync('git',['show','1914bac4446385267f02dbdd83e7d3ed4061eb9b:data/vi-semantics.json'],{cwd:root,encoding:'utf8'}));
  const current=json('data/vi-semantics.json');
  assert.deepEqual(current,committed,'VI MASTER must remain unchanged, including definitions, steps and families');
  const html=fs.readFileSync(path.join(dist,'modules/color.html'),'utf8');
  for(const c of committed.colors)assert.ok(html.includes(`<h3>${escape(c.name)}</h3><p>${escape(c.meaning)}</p>`),c.id);
  const rendered=[...html.matchAll(/<div class="sequence"><h3>(.*?)<\/h3><div>(.*?)<\/div><\/div>/g)];
  assert.equal(rendered.length,5);
  for(const [i,match] of rendered.entries()){
    assert.equal(match[1],committed.sequences[i].name);
    assert.deepEqual([...match[2].matchAll(/class="swatch swatch-([a-z]+)"/g)].map(m=>m[1]),committed.sequences[i].colors);
    assert.deepEqual([...match[2].matchAll(/<b>(.*?)<\/b>/g)].map(m=>m[1]),committed.sequences[i].steps);
  }
});

test('search indexes exact case/color claims and separates mixed document evidence',()=>{
  const index=json('.site-dist/search-index.json'),claims=index.filter(r=>r.kind==='Утверждения');
  for(const c of json('data/cases.json').cases)for(const f of c.fact_claims){
    const row=claims.find(r=>r.url===`/cases/${c.id}.html#${f.id}`);
    assert.ok(row,f.id);assert.equal(row.text,f.text_ru);assert.equal(row.status,f.status);assert.deepEqual(row.source_ids,f.source_ids);
    assert.equal(index.find(r=>r.url===`/cases/${c.id}.html`).status,'');
  }
  for(const c of json('data/colors.json').colors){
    const row=claims.find(r=>r.url===`/modules/context.html#color-claim-${c.id}`);
    assert.equal(row.text,c.meaning_ru);assert.equal(row.status,c.status);
    assert.ok(!row.text.includes(c.caveat_ru),'Do not promote caveats to confirmed claims');
  }
  const history=claims.filter(r=>r.origin==='docs/09-shape-grammar.md');
  assert.equal(history.filter(r=>r.status==='source-confirmed').length,6);
  assert.equal(history.filter(r=>r.status==='needs-verification').length,3);
  const confirmed=history.filter(r=>r.status==='source-confirmed'&&/ахтырко/i.test(r.title+' '+r.text));
  assert.equal(confirmed.length,2);assert.ok(confirmed.some(r=>r.text.includes('Автор работы — Ахтырко; Родченко — преподаватель')));
  for(const r of history.filter(r=>r.status==='source-confirmed')){
    assert.ok(r.source_urls.length);assert.doesNotMatch(r.text,/VI-гипотеза|тождество листов|точные даты отдельных|даты изготовления и авторы/);
  }
  assert.ok(claims.some(r=>r.status==='source-conflict'&&r.text.includes('Magic item')));
  assert.ok(index.filter(r=>r.kind==='Документы').every(r=>r.status===''));
  assert.ok(!claims.some(r=>r.origin==='docs/provenance.md'),'Status glossary is not evidence');
  assert.ok(!claims.some(r=>r.text.includes('Историческая раскладка ещё не source-confirmed')));
});

test('claim extraction never infers confirmation from mentions, code, glossaries or adjacent hypotheses',()=>{
  const text='# Mixed\n\n[Source](https://example.com/evidence)\n\n**source-confirmed:** Fact. **needs-verification:** Unknown. **VI-гипотеза:** Speculation.\n\nNot source-confirmed.\n\n- **source-confirmed:** glossary.\n\n```\n**source-confirmed:** code.\n```\n\n## Unsourced\n\n**source-confirmed:** no evidence link.';
  const claims=documentClaims(text,'docs/test.md');
  assert.deepEqual(claims.map(c=>[c.status,c.text]),[['source-confirmed','Fact.'],['needs-verification','Unknown.']]);
  assert.ok(claims.every(c=>c.url==='/read/docs/test.html#mixed'));
});

test('ACTION guards confirmation, editing, repeat selection and reset',()=>{
  const elements=new Map();
  for(const id of ['#color-mode','#select-object','#apply-object','#object-input','#object-label','#phase-label','.lab-object','#lab-status','#reset-object']){
    elements.set(id,{disabled:false,value:'Новый объект',dataset:{phase:'idle'},listeners:{},addEventListener(type,fn){this.listeners[type]=fn;},setAttribute(){},focus(){},click(){if(!this.disabled)this.listeners.click?.();}});
  }
  const get=id=>elements.get(id),select=get('#select-object'),apply=get('#apply-object'),input=get('#object-input'),box=get('.lab-object');
  input.disabled=true;apply.disabled=true;
  const document={querySelector:s=>get(s)||null,body:{classList:{toggle(){}}},addEventListener(){}};
  vm.runInNewContext(fs.readFileSync(path.join(root,'site/app.js'),'utf8'),{document,location:{search:'',hash:''},URLSearchParams,localStorage:{getItem(){return null;}},window:{addEventListener(){}}});
  apply.listeners.click();input.listeners.input();assert.equal(box.dataset.phase,'idle');
  for(let cycle=0;cycle<2;cycle++){
    select.click();assert.equal(box.dataset.phase,'selected');assert.equal(apply.disabled,true);assert.equal(input.disabled,false);
    apply.click();apply.listeners.click();assert.equal(box.dataset.phase,'selected','Even a synthetic click cannot bypass editing');
    input.value=' ';input.listeners.input();assert.equal(apply.disabled,true);apply.listeners.click();assert.equal(box.dataset.phase,'editing');
    input.value='Edited '+cycle;input.listeners.input();assert.equal(apply.disabled,false);
    apply.click();assert.equal(box.dataset.phase,'applied');assert.equal(input.disabled,true);assert.equal(apply.disabled,true);
  }
  get('#reset-object').click();assert.equal(box.dataset.phase,'idle');assert.equal(input.value,'Новый объект');assert.equal(input.disabled,true);assert.equal(apply.disabled,true);assert.equal(select.disabled,false);
});

test('Markdown escapes scripts, rejects executable URLs and converts document links',()=>{
  const result=markdown('# Example\n\n<script>alert(1)</script>\n\n[x](javascript:alert)\n\n[x](../docs/theory.md)\n\n![remote](https://example.com/pic.png)','docs/test.md').html;
  assert.ok(!result.includes('<script>'));assert.ok(!result.includes('href="javascript:'));assert.ok(!result.includes('<img'));
  assert.ok(result.includes('/read/docs/theory.html'));
  assert.equal(resolveLink('//example.com/a','docs/test.md'),null);
  assert.equal(resolveLink('../../secret','docs/test.md'),null);
});

test('search covers all cases, symbols and owner-approved definitions with working targets',()=>{
  const index=JSON.parse(fs.readFileSync(path.join(dist,'search-index.json'),'utf8'));
  assert.equal(index.filter(r=>r.kind==='Игровые кейсы').length,15);
  assert.equal(index.filter(r=>r.kind==='Символы').length,55);
  assert.equal(index.filter(r=>r.kind==='Семантика VI').length,20);
  for(const row of index){const url=new URL(row.url,'http://local');const target=path.join(dist,url.pathname);assert.ok(fs.existsSync(target),row.url);if(url.hash)assert.ok(fs.readFileSync(target,'utf8').includes(`id="${decodeURIComponent(url.hash.slice(1))}"`),row.url);}
});

test('loopback server serves pages and 404, denies traversal and writes',async()=>{
  const temp=http.createServer();await new Promise(resolve=>temp.listen(0,'127.0.0.1',resolve));const port=temp.address().port;await new Promise(resolve=>temp.close(resolve));
  const child=spawn(process.execPath,['scripts/serve-site.mjs'],{cwd:root,env:{...process.env,VI_PORT:String(port)},stdio:['ignore','pipe','pipe']});
  try{
    await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('Server timeout')),5000);child.stdout.once('data',()=>{clearTimeout(timer);resolve();});child.once('error',reject);});
    const request=(url,method='GET')=>new Promise((resolve,reject)=>{const req=http.request({host:'127.0.0.1',port,path:url,method},res=>{let text='';res.on('data',b=>text+=b);res.on('end',()=>resolve({status:res.statusCode,text,headers:res.headers}));});req.on('error',reject);req.end();});
    assert.equal((await request('/')).status,200);
    assert.equal((await request('/modules/color.html','HEAD')).text,'');
    assert.equal((await request('/not-here')).status,404);
    assert.equal((await request('/.git/config')).status,403);
    assert.equal((await request('/%2e%2e%5cpackage.json')).status,403);
    assert.equal((await request('/','POST')).status,405);
    assert.match((await request('/')).headers['content-security-policy'],/img-src 'self'/);
  } finally {child.kill();await new Promise(resolve=>child.once('exit',resolve));}
});
