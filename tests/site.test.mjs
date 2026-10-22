import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { execFileSync,spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { markdown,resolveLink } from '../site/lib.mjs';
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
  for(const row of index){const url=new URL(row.url,'http://local');const target=path.join(dist,url.pathname);assert.ok(fs.existsSync(target),row.url);if(url.hash)assert.ok(fs.readFileSync(target,'utf8').includes(`id="${url.hash.slice(1)}"`),row.url);}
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
