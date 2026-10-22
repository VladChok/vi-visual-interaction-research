import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../.site-dist');
const port=Number(process.env.VI_PORT||4173);
if(!fs.existsSync(path.join(root,'index.html')))throw Error('Run npm run build first.');
const mime={'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.json':'application/json; charset=utf-8','.svg':'image/svg+xml','.md':'text/plain; charset=utf-8','.txt':'text/plain; charset=utf-8','.csv':'text/csv; charset=utf-8'};
const server=http.createServer((req,res)=>{
  if(!['GET','HEAD'].includes(req.method)){res.writeHead(405,{'Allow':'GET, HEAD'});res.end();return;}
  let pathname;try{pathname=decodeURIComponent(new URL(req.url,'http://localhost').pathname);}catch{res.writeHead(400);res.end('Bad request');return;}
  const segments=pathname.split(/[\\/]+/);
  if(segments.some(s=>s==='..'||s.startsWith('.'))||pathname.includes('\0')){res.writeHead(403);res.end('Forbidden');return;}
  const file=path.resolve(root,'.'+pathname+(pathname.endsWith('/')?'index.html':''));
  if(file!==root&&!file.startsWith(root+path.sep)){res.writeHead(403);res.end('Forbidden');return;}
  const found=fs.existsSync(file)&&fs.statSync(file).isFile();
  const resolved=found?file:path.join(root,'404.html');
  if(found&&!fs.realpathSync(file).startsWith(fs.realpathSync(root)+path.sep)){res.writeHead(403);res.end('Forbidden');return;}
  res.writeHead(found?200:404,{'Content-Type':mime[path.extname(resolved)]||'application/octet-stream','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cache-Control':'no-store','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"});
  if(req.method==='HEAD')res.end();else fs.createReadStream(resolved).pipe(res);
});
server.listen(port,'127.0.0.1',()=>console.log(`VI Atlas local preview: http://127.0.0.1:${port}\nBound to loopback only. Press Ctrl+C to stop.`));
server.on('error',error=>{console.error(error.message);process.exitCode=1;});
