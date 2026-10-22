import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const read=p=>JSON.parse(fs.readFileSync(path.join(root,p),'utf8'));
const assert=(c,m)=>{if(!c)throw new Error(m)};
const exists=p=>assert(fs.existsSync(path.join(root,p)),'Missing '+p);
const symbols=read('data/symbols.json').symbols,cases=read('data/cases.json').cases,sources=read('sources/manifest.json').sources,assets=read('assets/manifest.json').assets,media=read('sources/media.json').media,colors=read('data/colors.json').colors;
const index=(a)=>{const ids=a.map(v=>v.id);assert(new Set(ids).size===ids.length,'Duplicate IDs');return new Set(ids)};
const si=index(symbols),ci=index(cases),so=index(sources);index(assets);index(media);index(colors);
for(const s of symbols){for(const k of ['name_ru','image_description_ru','meaning_ru','context_ru','vi_interpretation_ru'])assert(s[k]?.trim(),'Missing '+s.id+'.'+k);exists(s.asset);assert(/^#[0-9a-f]{6}$/i.test(s.hex),'HEX '+s.id);assert(s.evidence_status==='vi-interpretation','Unverified glyph promoted to fact');s.case_ids.forEach(id=>assert(ci.has(id),'Unknown case '+id));s.source_ids.forEach(id=>assert(so.has(id),'Unknown source '+id));}
for(const c of cases){exists(c.layout_asset);exists('cases/'+c.id+'.md');assert(c.fact_claims.length>0,'No facts '+c.id);for(const f of c.fact_claims){assert(f.text_ru&&f.source_ids.length,'Unsourced fact');f.source_ids.forEach(id=>assert(so.has(id),'Unknown fact source'));}for(const r of c.regions){assert(r.x>=0&&r.y>=0&&r.w>0&&r.h>0&&r.x+r.w<=1.00001&&r.y+r.h<=1.00001,'Invalid region '+c.id);r.symbol_ids.forEach(id=>assert(si.has(id),'Unknown symbol '+id));}c.source_ids.forEach(id=>assert(so.has(id),'Unknown source '+id));}
for(const a of assets){exists(a.path);const b=fs.readFileSync(path.join(root,a.path));assert(crypto.createHash('sha256').update(b).digest('hex')===a.sha256,'Changed hash '+a.path);const t=b.toString();assert(t.includes('<title')&&t.includes('<desc'),'Missing SVG descriptions');assert(!/<script|<foreignObject|(?:href|src)=['"]https?:/i.test(t),'Unexpected external SVG content');}
for(const m of media){assert(ci.has(m.case_id)&&so.has(m.source_id),'Broken media relation');assert(m.attribution&&m.rights_status&&m.permission_to_redistribute,'Missing rights');assert(m.local_path===null,'Unreviewed screenshot copy');}
for(const c of colors)c.source_ids.forEach(id=>assert(so.has(id),'Unknown color source'));
for(const s of sources){assert(/^https:\/\//.test(s.url),'Source URL');assert(s.attribution&&s.access_status&&s.checked_on,'Source metadata');}
const walk=d=>fs.readdirSync(d,{withFileTypes:true}).flatMap(e=>['.git','.site-dist','node_modules','.qa'].includes(e.name)?[]:e.isDirectory()?walk(path.join(d,e.name)):[path.join(d,e.name)]);
for(const f of walk(root).filter(f=>f.endsWith('.md'))){const text=fs.readFileSync(f,'utf8');for(const m of text.matchAll(/\]\(([^)]+)\)/g)){const target=m[1].split('#')[0];if(!target||/^[a-z][a-z0-9+.-]*:/i.test(target))continue;assert(fs.existsSync(path.resolve(path.dirname(f),decodeURIComponent(target))),'Broken link in '+f+': '+target);}}
assert(read('data/observations.json').observations.length===0,'Review new observations and update validator policy');
for(const h of read('data/hypotheses.json').hypotheses){assert(h.tested===false&&h.results===null,'Unexpected experiment claim');h.case_ids.forEach(id=>assert(ci.has(id),'Unknown hypothesis case'));}
for(const t of read('data/transformations.json').transformations)t.input_symbols.forEach(id=>assert(si.has(id),'Unknown transformation symbol'));
console.log(JSON.stringify({status:'PASS',symbols:symbols.length,cases:cases.length,sources:sources.length,assets:assets.length,external_media:media.length,local_game_screenshots:0},null,2));
