import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { escape as e, markdown, docUrl, badge, statuses, documentClaims } from '../site/lib.mjs';
import { loadGuestPolicy, unclassified, auditOutput } from './guest-content.mjs';

export const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
export const out=path.join(root,'.site-dist');
// Clean only the fixed, generated directory inside this checkout; never an arbitrary path.
if(path.dirname(out)!==root || path.basename(out)!=='.site-dist')throw Error('Unsafe output path');
if(fs.existsSync(out) && fs.lstatSync(out).isSymbolicLink())throw Error('Output must not be a symlink');
// O1-R1: remove the previous output before anything can fail, and remove any
// partial output if the build does not finish, so a failed build never
// leaves a deployable .site-dist behind.
fs.rmSync(out,{recursive:true,force:true});
let complete=false;
process.on('exit',code=>{if(!complete||code!==0)fs.rmSync(out,{recursive:true,force:true});});
const read=p=>fs.readFileSync(path.join(root,p),'utf8');
const json=p=>JSON.parse(read(p));
const modules=json('site/modules.json'),sem=json('data/vi-semantics.json');
const cases=json('data/cases.json').cases,symbols=json('data/symbols.json').symbols;
const sources=[...json('sources/manifest.json').sources,...json('sources/atlas-history.json').sources];
const timeline=json('site/timeline.json'),colors=json('data/colors.json').colors;
const transformations=json('data/transformations.json').transformations;
const sourceIndex=new Map(sources.map(s=>[s.id,s]));
const colorIndex=new Map(sem.colors.map(c=>[c.id,c]));
const search=[];
// O1-P01: only files the guest content manifest names are published.
const policy=loadGuestPolicy(root),published=policy.isPublished;
// A page every Atlas user needs; excluding it is a manifest error, not a silent gap.
const essential=file=>{if(!published(file))throw Error('Essential page is not guest-visible: '+file);return docUrl(file);};
const optional=(file,html)=>published(file)?html(docUrl(file)):'';
// Search text keeps link labels, never local or private link targets.
const searchText=text=>text.replace(/\]\((?!https?:)[^)]*\)/g,']');
const write=(p,s)=>{const file=path.join(out,p);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,s);};
const walk=p=>fs.readdirSync(path.join(root,p),{withFileTypes:true}).flatMap(f=>f.isDirectory()?walk(p+'/'+f.name):[p+'/'+f.name]);
const srcLinks=ids=>`<div class="source-links">${ids.map(id=>{if(!sourceIndex.has(id))throw Error('Unknown source '+id);return `<a href="/sources.html#${e(id)}">↗ ${e(sourceIndex.get(id).title)}</a>`;}).join('')}</div>`;
const textValues=value=>Array.isArray(value)?value.map(textValues).join(' · '):value&&typeof value==='object'?Object.values(value).map(textValues).join(' · '):String(value??'');
const addSearch=(title,url,text,kind,status='',evidence={})=>search.push({title,url,text,kind,status,...evidence});
const nav=[['/','Карта'],...modules.map(m=>['/modules/'+m.id+'.html',m.title]),['/research.html','Исследования'],['/sources.html','Источники']];

function shell(title,body,current='/',extra='') {
  return `<!doctype html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><meta name="referrer" content="no-referrer"><meta name="description" content="VI Atlas — персональная исследовательская карта Visual Interaction, VladChok."><title>${e(title)} · VI Atlas</title><link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/style.css"><script src="/app.js" defer></script></head><body>
  <a class="skip" href="#main">К содержимому</a><header class="topbar"><a class="brand" href="/" aria-label="VI Atlas — на карту"><b>VI<span> / </span></b><span>ATLAS<small>VISUAL INTERACTION</small></span></a><div class="top-meta">ИССЛЕДОВАНИЕ VLADCHOK <span> / </span> v0.2</div><a class="search-link" href="/search.html">Поиск <kbd>/</kbd></a><button class="mode" id="color-mode" aria-pressed="false" title="Отключить цветовой слой VI">Цвет: вкл.</button></header>
  <div class="app-layout"><aside class="sidebar"><div class="nav-caption">КАРТА ЗНАНИЙ</div><nav aria-label="Основная навигация">${nav.map(([href,label],i)=>`<a href="${href}" ${href===current?'aria-current="page"':''}><span class="nav-number">${i===0?'◉':String(i).padStart(2,'0')}</span>${label}</a>`).join('')}</nav><div class="sidebar-note"><span class="tiny-label">РАБОЧАЯ ТЕОРИЯ</span><p>Форма становится знаком<br>в контексте действия.</p><a href="${essential('docs/coverage.md')}">Охват и пробелы ↗</a></div>${optional('site/README.md',url=>`<a class="contribute" href="${url}">＋ Как дополнить атлас</a>`)}<div class="local-label">ЛОКАЛЬНЫЙ ПРОТОТИП</div></aside>
  <main id="main" tabindex="-1" class="${extra}">${current!=='/'?'<a class="backlink" href="/">← Карта VI</a>':''}${body}</main></div><footer><span>VI Visual Interaction research · VladChok · подготовлено при помощи Codex</span><a href="${essential('LICENSE.md')}">Лицензии и атрибуция</a><span>Оригинальные схемы · сторонние изображения по ссылкам</span></footer></body></html>`;
}
function page(file,title,body,current='/'+file,extra=''){write(file,shell(title,body,current,extra));}
const sectionHead=(label,title,link='',linkText='Смотреть все')=>`<div class="section-head"><div><span class="eyebrow">${label}</span><h2>${title}</h2></div>${link?`<a href="${link}">${linkText} ↗</a>`:''}</div>`;
const swatch=id=>{const c=colorIndex.get(id);return `<span class="swatch swatch-${id}" title="${e(c.name)}" style="--swatch:${c.hex}"></span>`;};
function moduleArt(id){
  if(id==='color')return `<div class="family-art">${sem.families.map(f=>swatch(f.id)).join('')}<span class="axis"></span></div>`;
  if(id==='shapes')return '<div class="shape-art" aria-hidden="true">○ □ △ + ×</div>';
  if(id==='spatial')return '<div class="spatial-art" aria-hidden="true"><i><i><i></i></i></i><span>01 / 02 / 03</span></div>';
  if(id==='interaction')return `<div class="action-art">${['yellow','orange','green'].map((id,i)=>`<span>${swatch(id)}<small>${['ВЫБРАТЬ','ИЗМЕНИТЬ','ПРИНЯТЬ'][i]}</small></span>`).join('<b>→</b>')}</div>`;
  if(id==='evolution')return '<div class="evolution-art" aria-hidden="true"><span>1993</span><i></i><i></i><i></i><i></i><i></i><span>2026</span></div>';
  return '<div class="context-art" aria-hidden="true"><span>○<small>объект</small></span><b>+</b><span>▣<small>экран</small></span><b>→</b><span>⊙<small>смысл</small></span></div>';
}
function caseCards(list=cases){return `<div class="case-grid">${list.map(c=>`<a class="case-card" href="/cases/${c.id}.html"><img src="/${c.layout_asset}" alt="${e(c.title)} — аналитическая схема UI" width="960" height="540" loading="lazy"><div><span class="tiny-label">${e(c.genre)}</span><h3>${e(c.title)}</h3><p>${e(c.period)}</p><span class="card-link">Открыть исследование ↗</span></div></a>`).join('')}</div>`;}
function timelineView(compact=false){return `<div class="timeline ${compact?'compact':''}">${timeline.map((t,i)=>`<div class="era"><span class="era-number">${String(i+1).padStart(2,'0')}</span><span class="era-period">${e(t.period)}</span><h3>${e(t.title)}</h3><p>${e(t.description)}</p>${compact?'':`<small>${e(t.scope)}</small>`}<div>${t.case_ids.map(id=>`<a href="/cases/${id}.html">${e(cases.find(c=>c.id===id).title)} ↗</a>`).join('')}${!t.case_ids.length?badge('needs-verification'):''}</div></div>`).join('')}</div>`;}
function sequences(){return `<div class="sequence-list">${sem.sequences.map(s=>`<div class="sequence"><h3>${s.name}</h3><div>${s.colors.map((id,i)=>`<span>${swatch(id)}<b>${e(s.steps[i])}</b><small>${e(colorIndex.get(id).name)}</small></span>`).join('<i aria-hidden="true">→</i>')}</div></div>`).join('')}</div>`;}
function depth(){return `<div class="depth-demo"><span>01 · Рабочая среда</span><div><span>02 · Раздел</span><div><span>03 · Объект / детали</span><b>Внутрь → темнее</b></div></div></div>`;}
function symbolGrid(){return `<div class="symbol-grid">${symbols.map(s=>`<details class="symbol-card" id="symbol-${s.id}"><summary><img src="/${s.asset}" alt="" width="64" height="64" loading="lazy"><span>${e(s.name_ru)}</span><small>${e(s.shape)} / ${e(s.color)}</small>${badge(s.evidence_status)}</summary><div><p>${e(s.image_description_ru)}</p><p><b>Значение:</b> ${e(s.meaning_ru)}</p><p><b>Контекст:</b> ${e(s.context_ru)}</p><p>${e(s.vi_interpretation_ru)}</p><p class="fine">${e(s.evidence_scope_ru)}</p>${s.case_ids.map(id=>`<a class="inline-case" href="/cases/${id}.html">${e(cases.find(c=>c.id===id).title)} ↗</a>`).join('')}${srcLinks(s.source_ids)}<small>${e(s.creator)} · ${e(s.rights)}</small></div></details>`).join('')}</div>`;}
function gameColors(){return `<div class="context-grid">${colors.map(c=>`<article class="info-card" id="color-claim-${c.id}"><h3>${e(c.name_ru)}</h3>${badge(c.status)}<p>${e(c.meaning_ru)}</p><p class="fine">${e(c.caveat_ru)}</p>${srcLinks(c.source_ids)}</article>`).join('')}</div>`;}
function extras(id){
  if(id==='color')return `${sectionHead('01 / СЕМАНТИКА','Четыре опорных семейства')}<div class="family-grid">${sem.families.map(f=>`<article>${swatch(f.id)}<h3>${f.name}</h3><p>${e(f.meaning)}</p></article>`).join('')}</div><div class="axis-panel"><span>WHITE</span><span class="axis"></span><span>BLACK</span><p>${e(sem.achromatic_axis.meaning)}</p></div><p class="note">Семейства описывают широкие ассоциации; словарь ниже — конкретные значения в личной системе VI.</p>${sectionHead('02 / СЛОВАРЬ','15 утверждённых значений')}<div class="color-grid">${sem.colors.map(c=>`<article>${swatch(c.id)}<div><h3>${e(c.name)}</h3><p>${e(c.meaning)}</p></div></article>`).join('')}</div>${sectionHead('03 / СЦЕНАРИИ','Пять смысловых последовательностей')}<p class="note">${badge('owner-approved')} Авторские сценарии, не научно доказанные универсальные последовательности.</p>${sequences()}${sectionHead('04 / ГЛУБИНА','Светлота рабочей среды')}${depth()}<p class="fine">${e(sem.display_palette_note)}</p>`;
  if(id==='shapes')return `${sectionHead('01 / АЛФАВИТ','Базовые формы')}<div class="base-shapes">${['Круг|○','Квадрат|□','Треугольник|△','Прямой крест|+','Диагональный крест|×'].map(v=>{const[n,g]=v.split('|');return `<div><b aria-hidden="true">${g}</b><span>${n}</span></div>`;}).join('')}</div><a class="feature-link" href="${essential('docs/09-shape-grammar.md')}"><span>VI RESEARCH 09</span><h2>Shape Grammar · Родченко / Ахтырко ↗</h2><p>6 референсов, уточнённые атрибуции, 4 авторские гипотезы.</p></a>${sectionHead('02 / АТЛАС','55 оригинальных символов')}<p class="fine">Раскройте символ: описание, локальное значение, кейсы, источники и права.</p><div class="filter-bar"><label>Найти символ<input id="symbol-query" type="search" placeholder="Название символа…"></label><span id="symbol-count" role="status"></span></div><p id="symbol-empty" class="fine" hidden>Ничего не найдено.</p>${symbolGrid()}`;
  if(id==='spatial')return `${depth()}${sectionHead('01 / РАСКЛАДКИ','Положение в игровом UI')}${caseCards()}`;
  if(id==='evolution')return `${timelineView()}${sectionHead('02 / КОРПУС','Все игровые исследования')}${caseCards()}`;
  if(id==='context')return `${sectionHead('01 / СРАВНЕНИЕ','Цвет внутри игры')}${gameColors()}`;
  return `<section class="interaction-lab" aria-labelledby="lab-title"><span class="eyebrow">ИНТЕРАКТИВНОЕ УПРАЖНЕНИЕ · ACTION</span><h2 id="lab-title">Один объект. Три состояния.</h2><div class="lab-object" data-phase="idle"><span class="lab-shape" aria-hidden="true">□</span><strong id="object-label">Новый объект</strong><span id="phase-label">Ожидает выбора</span></div><div class="lab-controls"><button id="select-object">1 · Выбрать</button><label>Подпись объекта<input id="object-input" value="Новый объект" maxlength="80" disabled></label><button id="apply-object" disabled>3 · Подтвердить</button><button id="reset-object" class="quiet">Сбросить</button></div><p id="lab-status" role="status">Выберите объект, чтобы перейти к редактированию.</p><noscript>Для интерактивного упражнения включите JavaScript. Текстовые материалы доступны без него.</noscript></section>${sectionHead('02 / ОПЕРАЦИИ','Как меняется знак')}<div class="context-grid">${transformations.map(t=>`<article class="info-card"><h3>${e(t.name_ru)}</h3>${badge(t.status)}<p>${e(t.operation_ru)}</p><p class="fine">${e(t.interpretation_ru)}</p></article>`).join('')}</div>`;
}

fs.mkdirSync(out,{recursive:true});
for(const f of ['style.css','app.js','favicon.svg'])write(f,read('site/'+f));
for(const f of policy.assets){fs.mkdirSync(path.dirname(path.join(out,f)),{recursive:true});fs.copyFileSync(path.join(root,f),path.join(out,f));}
for(const f of policy.raw)write('raw/'+f,read(f));

page('index.html','Карта знаний',`<div class="page-title"><span class="eyebrow">ЛИЧНАЯ ИССЛЕДОВАТЕЛЬСКАЯ СИСТЕМА / 1993–2026</span><h1>Язык визуального<br>взаимодействия<span class="title-dot">.</span></h1><p>Как форма, цвет и действие становятся значением.<br>Одна карта — шесть направлений исследования.</p><div class="stats"><span><b>06</b> модулей</span><span><b>${symbols.length}</b> символов</span><span><b>${cases.length}</b> игровых кейсов</span><span><b>${sources.length}</b> источников</span></div></div>
  <section class="map" aria-labelledby="map-title"><div class="map-heading"><h2 id="map-title">VI / Карта связей</h2><span>ВЫБЕРИТЕ НАПРАВЛЕНИЕ ↙</span></div><div class="formula" aria-label="Geometry plus color plus position plus state plus context plus interaction leads to meaning"><span>GEOMETRY</span><i>+</i><span>COLOR</span><i>+</i><span>POSITION</span><i>+</i><span>STATE</span><i>+</i><span>CONTEXT</span><i>+</i><span>INTERACTION</span><i>→</i><strong>MEANING</strong></div><div class="evidence-strip"><span>КАК ЧИТАТЬ КАРТУ</span>${badge('owner-approved')}${badge('source-confirmed')}${badge('vi-interpretation')}<a href="/sources.html">Статусы и источники ↗</a></div><div class="module-grid">${modules.map((m,i)=>`<a class="module-card" href="/modules/${m.id}.html"><div class="module-top"><span>${String(i+1).padStart(2,'0')} / ${m.title}</span><b>↗</b></div>${moduleArt(m.id)}<h3>${m.subtitle}</h3><p>${m.description}</p><small>${m.meta}</small></a>`).join('')}</div></section>
  ${sectionHead('МАРШРУТ / 1993–2026','Эволюция игровых интерфейсов','/modules/evolution.html','Исследовать маршрут')}${timelineView(true)}
  ${sectionHead('В ФОКУСЕ','От формы к композиции',essential('docs/09-shape-grammar.md'),'Research 09')}<a class="research-feature" href="${essential('docs/09-shape-grammar.md')}"><div class="composition" aria-hidden="true"><i></i><i></i><i></i></div><div><span class="eyebrow">РОДЧЕНКО / АХТЫРКО / ВХУТЕМАС</span><h3>Что меняется, когда<br>формы остаются теми же?</h3><p>Расположение · масштаб · пересечение · вложение.<br>Исторические работы и авторские VI-гипотезы разделены.</p><span class="card-link">Открыть Shape Grammar ↗</span></div></a>
  <div class="map-bottom"><p><b>Атлас открыт для продолжения.</b><br>Новые наблюдения, ссылки и Markdown-записи становятся частью общей карты.</p>${optional('site/README.md',url=>`<a href="${url}">Как добавить материал ↗</a>`)}</div>`,'/');

for(const m of modules){
  const file='site/content/'+m.id+'.md',text=read(file);
  const boundary=text.indexOf('\n## ');
  const intro=boundary<0?text:text.slice(0,boundary);
  const background=boundary<0?'':text.slice(boundary);
  const ownership=m.id==='color'?'<p class="owner-line">'+badge('owner-approved')+' VladChok · персональная рабочая теория · 22.10.2026</p>':'';
  page('modules/'+m.id+'.html',m.title,'<span class="eyebrow">'+m.title.toUpperCase()+' / '+e(m.subtitle)+'</span><div class="prose module-intro">'+markdown(intro,file,published).html+'</div>'+ownership+extras(m.id)+'<section class="module-background prose">'+markdown(background,file,published).html+'</section>','/modules/'+m.id+'.html');
  addSearch(m.title,'/modules/'+m.id+'.html',text,'Модули',m.id==='color'?'owner-approved':'vi-interpretation');
}

for(const c of cases){
  const body=`<span class="eyebrow">КЕЙС / ${e(c.genre)}</span><h1>${e(c.title)}</h1><p class="lead">${e(c.period)} · ${e(c.platform)}</p><figure class="layout-figure"><img src="/${c.layout_asset}" alt="${e(c.title)} — оригинальная аналитическая схема" width="960" height="540"><figcaption>Оригинальная схема VI · условные координаты · не игровой скриншот</figcaption></figure>${sectionHead('01 / СВИДЕТЕЛЬСТВА','Что подтверждено')}<div class="claims">${c.fact_claims.map(f=>`<article id="${e(f.id)}">${badge(f.status)}<p>${e(f.text_ru)}</p>${srcLinks(f.source_ids)}</article>`).join('')}</div>${sectionHead('02 / ИНТЕРПРЕТАЦИЯ','Рабочее прочтение VI')}${badge('vi-interpretation')}<p class="lead">${e(c.vi_interpretation_ru)}</p><ul>${c.layout_notes_ru.map(n=>`<li>${e(n)}</li>`).join('')}</ul><aside class="note"><b>Границы исследования</b><p>${e(c.limitations_ru)}</p><p>Точная версия: ${e(c.version_exact||'не зафиксирована')}. Схема: ${e(c.layout_status)}.</p></aside><div class="page-actions">${optional('cases/'+c.id+'.md',url=>`<a href="${url}">Полная запись Markdown ↗</a>`)}<a href="/modules/spatial.html">Все раскладки ↗</a></div>`;
  for(const f of c.fact_claims)addSearch(c.title+' · '+f.id,'/cases/'+c.id+'.html#'+f.id,f.text_ru,'Утверждения',f.status,{source_ids:f.source_ids,origin:'data/cases.json'});
  page('cases/'+c.id+'.html',c.title,body,'/modules/evolution.html');addSearch(c.title,'/cases/'+c.id+'.html',textValues(c),'Игровые кейсы');
}

const docs=policy.docs;
for(const file of docs){const text=read(file),title=text.match(/^# (.+)/m)?.[1]||file,rendered=markdown(text,file,published),raw=policy.rawMarkdown(file);if(raw)write('raw/'+file,text);page(docUrl(file).slice(1),title,`<div class="reading-layout"><article class="prose">${rendered.html}<div class="document-credit">VI Visual Interaction research · VladChok; подготовлено при помощи Codex. Атрибуции сторонних работ указаны в тексте.${raw?`<br><a href="/raw/${file}">Исходный Markdown ↗</a>`:''}</div></article><aside class="toc"><span class="tiny-label">НА ЭТОЙ СТРАНИЦЕ</span>${rendered.toc.map(t=>`<a href="#${t.id}">${e(t.title)}</a>`).join('')}</aside></div>`,'/research.html');addSearch(title,docUrl(file),searchText(text),'Документы');for(const claim of documentClaims(text,file))addSearch(claim.title,claim.url,claim.text,'Утверждения',claim.status,{source_urls:claim.source_urls,origin:file});}

const sourceCard=s=>`<article class="source-card" id="${s.id}" data-kind="${s.layer?'history':'games'}"><div><span class="tiny-label">${e(s.layer||s.type)}</span><h2>${e(s.title)}</h2>${s.status?badge(s.status):'<span class="badge">Источник корпуса · см. конкретный кейс</span>'}<p>${e(s.supports_ru)}</p>${s.caveat_ru?`<p class="fine">${e(s.caveat_ru)}</p>`:''}<a href="${e(s.url)}" rel="noreferrer">Открыть первоисточник ↗</a></div><dl><dt>Автор / атрибуция</dt><dd>${e(s.attribution)}</dd><dt>Период / версия</dt><dd>${e(s.version_scope)}</dd><dt>Доступ · проверено</dt><dd>${e(s.access_status)} · ${e(s.checked_on)}</dd><dt>Права / использование</dt><dd>${e(s.rights)} · ${e(s.reuse||'link-only')}</dd></dl></article>`;
page('sources.html','Источники',`<span class="eyebrow">БИБЛИОТЕКА / ${sources.length} ЗАПИСЕЙ</span><h1>Источники и границы.</h1><p class="lead">Источник подтверждает конкретное утверждение. Художественная модель и перенос в VI — отдельные слои.</p><div class="status-legend">${Object.entries(statuses).map(([id,label])=>`<div>${badge(id)}<code>${id}</code></div>`).join('')}</div><div class="filter-bar"><label>Поиск по источникам<input id="source-query" type="search" placeholder="Автор, название, тема…"></label><label>Раздел<select id="source-kind"><option value="all">Все источники</option><option value="history">История и цвет</option><option value="games">Игры и Research 09</option></select></label><button id="source-reset" class="quiet">Сбросить фильтры</button><span id="source-count" role="status"></span></div><div class="history-intro"><h2>Исторические и культурные слои</h2><p>Гёте · Кандинский · Иттен · Баухаус · ВХУТЕМАС · исследовательницы цвета · Xerox.</p><p><a href="${essential('docs/09-shape-grammar.md')}">Родченко / Ахтырко → Research 09</a> · <a href="${essential('docs/beauty-research.md')}">Beauty → SCIENCE / PRO / INTERPRETATION / HYPOTHESIS</a></p></div><div id="source-list">${[...sources.filter(s=>s.layer),...sources.filter(s=>!s.layer)].map(sourceCard).join('')}</div><p id="source-empty" hidden>Источники не найдены. Измените запрос или сбросьте фильтры.</p>`);
sources.forEach(s=>addSearch(s.title,'/sources.html#'+s.id,textValues(s),'Источники',s.status||''));
colors.forEach(c=>addSearch('Игровой цвет · '+c.name_ru,'/modules/context.html#color-claim-'+c.id,c.meaning_ru,'Утверждения',c.status,{source_ids:c.source_ids,origin:'data/colors.json'}));
symbols.forEach(s=>addSearch(s.name_ru,'/modules/shapes.html#symbol-'+s.id,textValues(s),'Символы',s.evidence_status));
sem.colors.forEach(c=>addSearch('VI · '+c.name,'/modules/color.html',c.meaning,'Семантика VI','owner-approved'));
sem.sequences.forEach(s=>addSearch(s.name,'/modules/color.html',s.steps.join(' → '),'Семантика VI','owner-approved'));

page('research.html','Исследования',`<span class="eyebrow">ИССЛЕДОВАТЕЛЬСКАЯ БАЗА</span><h1>Записи, схемы, гипотезы.</h1><p class="lead">Весь существующий корпус доступен из одной карты. Документы собираются из Markdown, кейсы и символы — из JSON.</p><div class="page-actions"><a href="/search.html">Найти материал ↗</a>${optional('site/README.md',url=>`<a href="${url}">Добавить запись ↗</a>`)}</div>${sectionHead('01 / ДОКУМЕНТЫ','Метод и направления')}<div class="document-grid">${docs.filter(f=>!f.startsWith('cases/')).map(f=>{const title=read(f).match(/^# (.+)/m)?.[1]||f;return `<a href="${docUrl(f)}"><span class="tiny-label">${e(f)}</span><h3>${e(title)} ↗</h3></a>`;}).join('')}</div>${sectionHead('02 / ИГРЫ','15 исследований интерфейсов')}${caseCards()}`);
page('search.html','Поиск',`<span class="eyebrow">ПОИСК ПО АТЛАСУ</span><h1>Найти связь.</h1><p class="lead">Ищите по названиям, полным текстам, значениям, авторам и игровым контекстам.</p><form id="search-form" class="filter-bar" action="/search.html"><label>Запрос<input name="q" id="search-query" type="search" placeholder="Например: зелёный, Ахтырко, Minecraft…"></label><label>Тип материала<select name="kind" id="search-kind"><option value="all">Все материалы</option>${[...new Set(search.map(s=>s.kind))].map(k=>`<option>${e(k)}</option>`).join('')}</select></label><label>Статус<select name="status" id="search-status"><option value="all">Все статусы</option>${Object.entries(statuses).map(([id,label])=>`<option value="${id}">${label}</option>`).join('')}</select></label><button type="submit">Найти</button></form><p id="search-count" role="status"></p><div id="search-results" class="search-results"></div><noscript>Для поиска включите JavaScript. <a href="/research.html">Все записи доступны в каталоге исследований.</a></noscript>`);
page('404.html','Страница не найдена','<h1>Этой страницы пока нет.</h1><p>Вернитесь к карте или найдите материал по названию.</p><a href="/search.html">Открыть поиск ↗</a>');
write('search-index.json',JSON.stringify(search));
write('robots.txt','User-agent: *\nDisallow: /\n');
// Fail closed: no infrastructure word may reach the output, whatever the manifest says.
const leaks=auditOutput(out);
if(leaks.length)throw Error('Guest build blocked, internal content in output: '+leaks.map(l=>l.file).join(', '));
const skipped=unclassified(root,policy);
if(skipped.length)console.warn(`Guest content policy: ${skipped.length} unclassified file(s) excluded: ${skipped.join(', ')}`);
console.log(`VI Atlas built: ${modules.length} modules, ${cases.length} cases, ${docs.length} documents, ${sources.length} sources, ${search.length} searchable records. Output: .site-dist`);
complete=true;
