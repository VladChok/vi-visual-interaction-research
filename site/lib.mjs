import path from 'node:path';

export const escape = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export const slug = value => value.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-|-$/g, '');
export const docUrl = file => '/read/' + file.replace(/\.md$/, '.html');

// Index explicit evidence annotations, never a whole section/document as a fact.
// Lists (including status glossaries), tables, code and unmarked prose are excluded.
export function documentClaims(text, file) {
  const sections=[], ids=new Map();let section={title:file,id:'',lines:[]},inCode=false;
  for(const line of text.replace(/\r/g,'').split('\n')){
    if(line.startsWith('```')){inCode=!inCode;section.lines.push('');continue;}
    if(inCode)continue;
    const heading=line.match(/^#{1,6} (.+)$/);
    if(heading){
      sections.push(section);const title=heading[1],base=slug(title),count=ids.get(base)||0;
      ids.set(base,count+1);section={title,id:base+(count?'-'+count:''),lines:[]};
    }else section.lines.push(line);
  }
  sections.push(section);
  return sections.flatMap(s=>{
    const body=s.lines.join('\n');
    const source_urls=[...new Set([...body.matchAll(/\]\((https?:\/\/[^)]+)\)/g)].map(m=>m[1]))];
    return body.split(/\n\s*\n/).flatMap(paragraph=>{
      if(/^\s*(?:[-*] |\d+\. |\|)/.test(paragraph))return [];
      const markers=[...paragraph.matchAll(/\*\*([^*\n]+):\*\*\s*/g)];
      return markers.flatMap((m,i)=>{
        const status=m[1].match(/^(source-confirmed|source-conflict|needs-verification)(?:,|$)/)?.[1];
        if(!status || (status==='source-confirmed'&&!source_urls.length))return [];
        const text=paragraph.slice(m.index+m[0].length,markers[i+1]?.index??paragraph.length).trim();
        return text?[{title:s.title,url:docUrl(file)+(s.id?'#'+s.id:''),text,status,source_urls}]:[];
      });
    });
  });
}

// isPublished (optional): repository path → is it part of the build? A link to
// anything else, and an owner-only chatgpt-conversation: link, becomes plain text.
export function resolveLink(href, file, isPublished) {
  if (/^https?:/i.test(href)) return href;
  if (/^chatgpt-conversation:/i.test(href)) return isPublished ? null : href;
  if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('//')) return null;
  if (href.startsWith('#')) return href;
  const [base, anchor] = href.split('#');
  const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(file), decodeURIComponent(base)));
  if (resolved.startsWith('../') || resolved.startsWith('/')) return null;
  if (isPublished && !isPublished(resolved)) return null;
  const url = resolved.endsWith('.md') ? docUrl(resolved) : resolved.startsWith('assets/') ? '/' + resolved : '/raw/' + resolved;
  return url + (anchor ? '#' + anchor : '');
}

// Deliberately small, escaped Markdown subset. Raw HTML is text, never executable.
export function inline(text, file, isPublished) {
  const tokens = [];
  const keep = html => `\u0000${tokens.push(html)-1}\u0000`;
  let out = text.replace(/`([^`]+)`/g, (_, code) => keep(`<code>${escape(code)}</code>`));
  out = out.replace(/(!?)\[([^\]]+)\]\(([^)]+)\)/g, (_, img, label, href) => {
    const url = resolveLink(href, file, isPublished);
    if (!url) return keep(escape(label));
    if (img) return keep(url.startsWith('/assets/') ? `<img class="doc-image" src="${escape(url)}" alt="${escape(label)}" loading="lazy" width="960" height="540">` : `<span>${escape(label)} — <a href="${escape(url)}" rel="noreferrer">внешнее изображение</a></span>`);
    return keep(`<a href="${escape(url)}"${url.startsWith('http') ? ' rel="noreferrer"' : ''}>${escape(label)}</a>`);
  });
  out = escape(out).replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>').replace(/\*([^*]+)\*/g, '<em>$1</em>');
  return out.replace(/\u0000(\d+)\u0000/g, (_, i) => tokens[Number(i)]);
}

export function markdown(text, file, isPublished) {
  const lines = text.replace(/\r/g, '').split('\n');
  const output = [], toc = [], ids = new Map();
  for (let i=0; i<lines.length;) {
    const line=lines[i];
    if (!line.trim()) { i++; continue; }
    const legacyAnchor=line.match(/^<a id="([a-z0-9-]+)"><\/a>$/);
    if(legacyAnchor){output.push(`<span id="${legacyAnchor[1]}"></span>`);i++;continue;}
    if (line.startsWith('```')) {
      const code=[]; i++;
      while (i<lines.length && !lines[i].startsWith('```')) code.push(lines[i++]);
      i++; output.push(`<pre><code>${escape(code.join('\n'))}</code></pre>`); continue;
    }
    const heading=line.match(/^(#{1,6}) (.+)$/);
    if (heading) {
      const level=heading[1].length, title=heading[2], base=slug(title), count=ids.get(base)||0;
      ids.set(base,count+1); const id=base+(count?'-'+count:'');
      if(level>1)toc.push({id,title});
      output.push(`<h${level} id="${id}">${inline(title,file,isPublished)}</h${level}>`);i++;continue;
    }
    if (line.startsWith('|') && /^\|[\s:|\-]+\|$/.test(lines[i+1]||'')) {
      const cells=s=>s.trim().replace(/^\||\|$/g,'').split('|').map(v=>v.trim());
      const headers=cells(line);i+=2;const rows=[];
      while(i<lines.length && lines[i].startsWith('|'))rows.push(cells(lines[i++]));
      output.push(`<div class="table-scroll" tabindex="0" role="region" aria-label="Таблица"><table><thead><tr>${headers.map(v=>`<th scope="col">${inline(v,file,isPublished)}</th>`).join('')}</tr></thead><tbody>${rows.map(row=>`<tr>${row.map(v=>`<td>${inline(v,file,isPublished)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);continue;
    }
    if (/^(- |\d+\. )/.test(line)) {
      const ordered=/^\d/.test(line),items=[];
      while(i<lines.length && /^(- |\d+\. )/.test(lines[i]))items.push(lines[i++].replace(/^(- |\d+\. )/,''));
      output.push(`<${ordered?'ol':'ul'}>${items.map(v=>`<li>${inline(v,file,isPublished)}</li>`).join('')}</${ordered?'ol':'ul'}>`);continue;
    }
    const para=[line];i++;
    while(i<lines.length && lines[i].trim() && !/^(#|```|\||- |\d+\. )/.test(lines[i]))para.push(lines[i++]);
    output.push(`<p>${inline(para.join(' '),file,isPublished)}</p>`);
  }
  return {html:output.join('\n'),toc};
}

export const statuses = {'owner-approved':'Утверждено владельцем','source-confirmed':'Подтверждено источником','source-conflict':'Расхождение источников','vi-interpretation':'VI-гипотеза / интерпретация','needs-verification':'Требует проверки','user-direction':'Направление владельца'};
export const badge = status => `<span class="badge" data-status="${escape(status)}">${escape(statuses[status]||status)}</span>`;
