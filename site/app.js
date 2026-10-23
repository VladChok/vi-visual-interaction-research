const $ = selector => document.querySelector(selector);
const params = new URLSearchParams(location.search);
const normalize = text => text.toLocaleLowerCase('ru').replaceAll('ё','е');
const node = (tag,text,className) => { const el=document.createElement(tag);if(text)el.textContent=text;if(className)el.className=className;return el; };

const mode=$('#color-mode');
let monochrome=false;
try { monochrome=localStorage.getItem('vi-monochrome')==='true'; } catch { /* Optional preference; private mode may deny storage. */ }
function applyMode(){document.body.classList.toggle('monochrome',monochrome);mode.textContent=monochrome?'Цвет: выкл.':'Цвет: вкл.';mode.setAttribute('aria-pressed',String(monochrome));mode.title=monochrome?'Включить цветовой слой VI':'Отключить цветовой слой VI';}
applyMode();
mode.addEventListener('click',()=>{monochrome=!monochrome;applyMode();try{localStorage.setItem('vi-monochrome',String(monochrome));}catch{}});
document.addEventListener('keydown',event=>{if(event.key==='/'&&!event.ctrlKey&&!event.metaKey&&!event.altKey&&!['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName)){event.preventDefault();if($('#search-query'))$('#search-query').focus();else location.href='/search.html';}});

// Search state is bookmarkable; the index contains only repository material.
if($('#search-form')){
  const query=$('#search-query'),kind=$('#search-kind'),status=$('#search-status'),results=$('#search-results'),count=$('#search-count');
  query.value=params.get('q')||'';kind.value=params.get('kind')||'all';status.value=params.get('status')||'all';
  if(!kind.value)kind.value='all';if(!status.value)status.value='all';
  let index=[];
  function run(){
    const q=normalize(query.value.trim()),words=q.split(/\s+/).filter(Boolean);
    const url=new URLSearchParams();if(q)url.set('q',query.value.trim());if(kind.value!=='all')url.set('kind',kind.value);if(status.value!=='all')url.set('status',status.value);
    history.replaceState(null,'',location.pathname+(url.size?'?'+url:''));
    const found=index.filter(r=>(kind.value==='all'||r.kind===kind.value)&&(status.value==='all'||r.status===status.value)&&words.every(w=>normalize(r.title+' '+r.text).includes(w))).sort((a,b)=>Number(normalize(b.title).includes(q))-Number(normalize(a.title).includes(q)));
    count.textContent=`Найдено: ${found.length}. ${!q?'Введите запрос или выберите тип материала.':''}`;
    results.replaceChildren();
    for(const r of found){
      const a=node('a',null,'search-result');a.href=r.url;
      a.append(node('span',r.kind,'tiny-label'),node('h2',r.title+' ↗'));
      if(r.status)a.append(node('small',r.status));
      const plain=r.text.replace(/[{}\[\]"#*_`]/g,' ').replace(/\s+/g,' ');
      const start=words.length?Math.max(0,normalize(plain).indexOf(words[0])-70):0;
      a.append(node('p',(start?'…':'')+plain.slice(start,start+230)+(plain.length>start+230?'…':'')));results.append(a);
    }
    if(!found.length)results.append(node('p','Ничего не найдено. Попробуйте другой запрос или выберите «Все материалы» и «Все статусы».'));
  }
  fetch('/search-index.json').then(r=>{if(!r.ok)throw Error();return r.json();}).then(data=>{index=data;run();}).catch(()=>{count.textContent='Не удалось загрузить поиск. Обновите страницу; все записи доступны в разделе «Исследования».';});
  $('#search-form').addEventListener('submit',event=>{event.preventDefault();run();});
  let timer;query.addEventListener('input',()=>{clearTimeout(timer);timer=setTimeout(run,120);});kind.addEventListener('change',run);status.addEventListener('change',run);
}

if($('#source-query')){
  const q=$('#source-query'),kind=$('#source-kind'),cards=[...document.querySelectorAll('.source-card')];
  q.value=params.get('q')||'';kind.value=params.get('kind')||'all';if(!kind.value)kind.value='all';
  function filter(){let count=0;const words=normalize(q.value).split(/\s+/).filter(Boolean);for(const card of cards){const show=words.every(w=>normalize(card.textContent).includes(w))&&(kind.value==='all'||card.dataset.kind===kind.value);card.hidden=!show;if(show)count++;}$('#source-count').textContent=`Показано: ${count} из ${cards.length}`;$('#source-empty').hidden=!!count;const p=new URLSearchParams();if(q.value)p.set('q',q.value);if(kind.value!=='all')p.set('kind',kind.value);history.replaceState(null,'',location.pathname+(p.size?'?'+p:'')+location.hash);}
  q.addEventListener('input',filter);kind.addEventListener('change',filter);$('#source-reset').addEventListener('click',()=>{q.value='';kind.value='all';filter();q.focus();});filter();
}

if($('#symbol-query')){
  const q=$('#symbol-query'),cards=[...document.querySelectorAll('.symbol-card')],count=$('#symbol-count'),empty=$('#symbol-empty');
  function filter(){
    const query=normalize(q.value.trim());let shown=0;
    for(const card of cards){const name=normalize(card.querySelector('summary span').textContent);const show=!query||name.includes(query);card.hidden=!show;if(show)shown++;}
    count.textContent=`Показано: ${shown} из ${cards.length}`;empty.hidden=!!shown;
  }
  q.addEventListener('input',filter);filter();
}

if($('#select-object')){
  const select=$('#select-object'),apply=$('#apply-object'),input=$('#object-input'),label=$('#object-label'),phase=$('#phase-label'),box=$('.lab-object'),status=$('#lab-status');
  // This exercise demonstrates every ACTION step; it is not a general UI rule.
  select.addEventListener('click',()=>{box.dataset.phase='selected';phase.textContent='1 · Выбран';input.disabled=false;apply.disabled=true;select.disabled=true;status.textContent='Жёлтый: выбор. Измените подпись — начнётся редактирование.';input.focus();});
  input.addEventListener('input',()=>{if(input.disabled)return;box.dataset.phase='editing';phase.textContent='2 · Редактирование';label.textContent=input.value.trim()||'Без подписи';apply.disabled=!input.value.trim();status.textContent=input.value.trim()?'Оранжевый: изменение существующего. Подтвердите результат.':'Введите подпись, чтобы подтвердить.';});
  apply.addEventListener('click',()=>{if(box.dataset.phase!=='editing'||input.disabled||!input.value.trim())return;label.textContent=input.value.trim();box.dataset.phase='applied';phase.textContent='3 · Подтверждён';input.disabled=true;apply.disabled=true;select.disabled=false;select.textContent='1 · Выбрать снова';status.textContent='Зелёный: принятие, Apply. Результат только в этом упражнении; файлы не изменены.';select.focus();});
  $('#reset-object').addEventListener('click',()=>{input.value='Новый объект';input.disabled=true;apply.disabled=true;select.disabled=false;select.textContent='1 · Выбрать';label.textContent='Новый объект';phase.textContent='Ожидает выбора';box.dataset.phase='idle';status.textContent='Выберите объект, чтобы перейти к редактированию.';select.focus();});
}

function revealAnchor(){if(!location.hash)return;let target;try{target=document.getElementById(decodeURIComponent(location.hash.slice(1)));}catch{return;}if(target?.tagName==='DETAILS'){target.open=true;target.scrollIntoView();}}
revealAnchor();window.addEventListener('hashchange',revealAnchor);
