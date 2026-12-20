const SYNONYMS = {
  сео: ["seo"], гео: ["geo", "ai"], цен: ["economics", "прайс", "тариф", "ставк"],
  тариф: ["economics", "прайс", "цен"], прайс: ["economics", "тариф", "цен"],
  ставк: ["economics", "час", "тариф"], кейс: ["case", "cases"],
  лимонхис: ["limonhis", "clickme"], би: ["bi", "group", "dooh"],
  сервис: ["120%", "ценност"], основан: ["2013", "профил"],
  срм: ["crm", "sql"], нпс: ["nps", "отзыв"], наружк: ["dooh", "meter"],
  дсп: ["dsp"], асо: ["aso"], фокус: ["fokus"], адв: ["advy", "инфлюенс"],
  эконометрик: ["mmm", "meridian"], противореч: ["contradictions", "конфликт"],
};

function tokenize(text) {
  const raw = (text || "").toLowerCase().replace(/ё/g, "е").match(/[a-zа-я0-9%+-]{2,}/g);
  if (!raw) return [];
  const out = [];
  for (const t of raw) {
    const stem = t.length > 5 && /[а-я]/.test(t) ? t.slice(0, -2) : t;
    out.push(t);
    if (stem !== t) out.push(stem);
    for (const [k, vals] of Object.entries(SYNONYMS)) if (t.startsWith(k)) out.push(...vals);
  }
  return out;
}

function buildBM25(pages) {
  const docs = pages.map((p) => {
    const tTok = tokenize(`${p.title} ${p.slug} ${p.product} ${p.market} ${p.industry}`);
    const bTok = tokenize(`${p.summary} ${p.body}`);
    const tf = new Map();
    for (const t of tTok) tf.set(t, (tf.get(t) || 0) + 3);
    for (const t of bTok) tf.set(t, (tf.get(t) || 0) + 1);
    return { slug: p.slug, len: tTok.length * 3 + bTok.length, tf };
  });
  const N = docs.length;
  const avgdl = docs.reduce((s, d) => s + d.len, 0) / Math.max(N, 1);
  const df = new Map();
  for (const d of docs) for (const term of d.tf.keys()) df.set(term, (df.get(term) || 0) + 1);
  return { docs, N, avgdl, df };
}

function searchBM25(query, topK = 6) {
  if (!BM25_INDEX) return [];
  const qTokens = [...new Set(tokenize(query))];
  if (!qTokens.length) return [];
  const { docs, N, avgdl, df } = BM25_INDEX;
  const scored = [];
  for (const d of docs) {
    let score = 0;
    for (const t of qTokens) {
      const f = d.tf.get(t) || 0;
      if (!f) continue;
      const n = df.get(t) || 0;
      const idf = Math.log(1 + (N - n + 0.5) / (n + 0.5));
      score += idf * ((f * 2.5) / (f + 1.5 * (0.25 + 0.75 * (d.len / avgdl))));
    }
    if (score > 0) scored.push({ slug: d.slug, score });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, topK).map((s) => ({ page: PAGES_BY_SLUG.get(s.slug), score: s.score }));
}

function extractBestSnippet(page, query) {
  const qTokens = new Set(tokenize(query));
  let best = { heading: page.title, text: page.summary || page.body.slice(0, 280), score: -1 };
  for (const sec of page.sections || []) {
    let hits = 0;
    for (const t of tokenize(`${sec.heading} ${sec.text}`)) if (qTokens.has(t)) hits++;
    if (hits > best.score) best = { heading: sec.heading, text: sec.text, score: hits };
  }
  const clean = best.text.replace(/\s+/g, " ").trim();
  return { heading: best.heading, snippet: clean.length > 260 ? clean.slice(0, 260) + "…" : clean };
}

// --- Web Crypto ---
function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function decryptKB(encJson, password) {
  const baseKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: b64ToBytes(encJson.salt), iterations: encJson.iterations, hash: "SHA-256" },
    baseKey, { name: "AES-GCM", length: 256 }, false, ["decrypt"]
  );
  const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64ToBytes(encJson.iv) }, aesKey, b64ToBytes(encJson.ciphertext));
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

// --- Markdown ---
function escHtml(s) {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function renderInline(value) {
  const token=/\[\[([^\]|#\\]+)(?:\\?\|([^\]]+))?\]\]|\[([^\]\n]+)\]\((https?:\/\/[^)\s]+)\)|\x60([^\x60]+)\x60|\*\*([^*\n]+)\*\*|\*([^*\n]+)\*/g;
  let out="", end=0;
  for(const m of String(value||"").matchAll(token)){
    out+=escHtml(String(value).slice(end,m.index));
    if(m[1]){const slug=m[1].trim(), label=escHtml((m[2]||slug).trim());out+=PAGES_BY_SLUG.has(slug)?'<a class="wikilink" href="#'+encodeURIComponent(slug)+'">'+label+'</a>':'<code>'+label+'</code>';}
    else if(m[3]){const href=HTTPS(m[4]);out+=href?'<a href="'+escHtml(href)+'" target="_blank" rel="noopener noreferrer">'+escHtml(m[3])+'</a>':escHtml(m[3]);}
    else if(m[5])out+='<code>'+escHtml(m[5])+'</code>';
    else if(m[6])out+='<strong>'+escHtml(m[6])+'</strong>';
    else if(m[7])out+='<em>'+escHtml(m[7])+'</em>';
    end=m.index+m[0].length;
  }
  return out+escHtml(String(value||"").slice(end));
}

function renderMarkdown(md) {
  const lines = (md || "").split(/\r?\n/);
  const out = [];
  let inCode = false, codeBuf = [], inList = false, listTag = "ul", inTable = false, tableRows = [];
  const flushList = () => { if (inList) { out.push(`</${listTag}>`); inList = false; } };
  const flushTable = () => {
    if (!inTable) return;
    const head = tableRows[0] || [], body = tableRows.slice(2);
    let html = '<div class="table-scroll"><table><thead><tr>' + head.map((c) => `<th>${renderInline(c)}</th>`).join("") + "</tr></thead><tbody>";
    for (const r of body) html += "<tr>" + r.map((c) => `<td>${renderInline(c)}</td>`).join("") + "</tr>";
    out.push(html + "</tbody></table></div>");
    inTable = false; tableRows = [];
  };
  for (const line of lines) {
    if (line.trim().startsWith("```")) {
      flushList(); flushTable();
      if (!inCode) { inCode = true; codeBuf = []; }
      else { out.push(`<pre><code>${escHtml(codeBuf.join("\n"))}</code></pre>`); inCode = false; }
      continue;
    }
    if (inCode) { codeBuf.push(line); continue; }
    if (line.trim().startsWith("|") && line.trim().endsWith("|")) {
      flushList(); inTable = true;
      tableRows.push(line.trim().slice(1, -1).split(/(?<!\\)\|/).map((c) => c.trim()));
      continue;
    } else flushTable();
    const hm = line.match(/^(#{1,4})\s+(.+)$/);
    if (hm) { flushList(); out.push(`<h${hm[1].length}>${renderInline(hm[2])}</h${hm[1].length}>`); continue; }
    if (line.trim().startsWith(">")) { flushList(); out.push(`<blockquote>${renderInline(line.replace(/^>\s?/, ""))}</blockquote>`); continue; }
    const ulm = line.match(/^\s*[-*]\s+(.+)$/), olm = line.match(/^\s*\d+\.\s+(.+)$/);
    if (ulm || olm) {
      const wantTag = ulm ? "ul" : "ol";
      if (!inList || listTag !== wantTag) { flushList(); listTag = wantTag; out.push(`<${listTag}>`); inList = true; }
      out.push(`<li>${renderInline((ulm || olm)[1])}</li>`);
      continue;
    } else flushList();
    if (line.trim() === "" || line.trim() === "---") { if (line.trim() === "---") out.push("<hr/>"); continue; }
    out.push(`<p>${renderInline(line)}</p>`);
  }
  flushList(); flushTable();
  return out.join("\n");
}



const SESSION_KEY = "wunder_kb_pw_session";
let KB, KB_MAP, BM25_INDEX;
let PAGES_BY_SLUG = new Map();
const SECTIONS = [
  ["home","Обзор","⌂"],["all","Все материалы","☷"],["services","Услуги","▦"],
  ["cases","Кейсы","◇"],["templates","Шаблоны","▤"],["process","Процессы и онбординг","◷"]
];
const DESCRIPTIONS = {
 services:"Что мы предлагаем и в каких задачах применяем наши инструменты.",
 cases:"Найдите примеры по рынку, отрасли и услуге. Перед отправкой клиенту проверьте права использования.",
 templates:"Материалы для подготовки КП, клиентских презентаций и брифов.",
 process:"Как устроена работа: от знакомства с компанией до передачи и сопровождения сделки."
};
const ui = {q:"", market:"", industry:"", product:"", rights:"", limit:12, active:"home", readerFrom:"home"};
const main = document.querySelector("#content");
const sectionName = k => SECTIONS.find(x=>x[0]===k)?.[1] || "Все материалы";
const sectionHref = k => "#view:" + k;
const linkPage = s => "#" + encodeURIComponent(s);
const svgSearch = '<svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 4 4"/></svg>';
const facets = [["market","Рынок"],["industry","Отрасль"],["product","Услуга"],["rights","Использование"]];
const unique = a => [...new Set(a.filter(Boolean))].sort((a,b)=>a.localeCompare(b,"ru"));
const enc = escHtml;
const HTTPS = url => {try { const u=new URL(url); return /^https?:$/.test(u.protocol) ? u.href : ""; } catch {return "";}};
function classify(p){
 if(p.category==="cases"||p.type==="case")return "cases";
 const map=KB_MAP||{};
 if(p.category==="services"||(map.product_groups||[]).some(g=>g.items?.some(x=>x.slug===p.slug))||/^(company-)?(brandformance|smm-content|advy|wunder-dsp|wunder-pay|wunder-fokus|wunder-seo|wunder-geo|wunder-dooh|geo-cases|aso-)/.test(p.slug))return "services";
 if(/(?:^|[-_])(template|templates|briefs|credentials)(?:[-_]|$)/i.test(p.slug)||/^(шаблон|образец|реестр брифов)/i.test(p.title))return "templates";
 if(/process|onboarding/.test(p.category)||/профиль и миссия|этический кодекс|оргструктура|портрет продавца|адаптация|planfix|процесс продаж/i.test(p.title))return "process";
 return "all";
}
function rights(p){
 const value=String(p.external_usage_rights||"").trim().toLowerCase();
 if(["approved","public","public-approved","public_approved","approved-for-external-use","approved_for_external_use"].includes(value))return "Разрешено по реестру";
 if(/nda|internal|restricted|private/.test(value)&&!/(verif|unknown)/.test(value))return "Ограничено";
 return "Нужно проверить";
}
function compact(p,q=""){const raw=(q?extractBestSnippet(p,q).snippet:p.summary||p.body||"").replace(/[#*_]+/g,"").replace(/\s+/g," ").trim();return raw.length>165?raw.slice(0,164)+"…":raw;}
function card(p,q=""){
 const k=classify(p);
 const loc=[k!=="all"?sectionName(k):"Материал",p.market,p.industry].filter(Boolean).join(" · ");
 const state=k==="cases"?rights(p):/verif|draft|deprecat|review|histor/i.test(p.status||"")?"Проверить статус":"";
 return '<a class="kb-card" href="'+linkPage(p.slug)+'"><span class="kb-card-meta">'+enc(loc)+'</span><strong>'+enc(p.title)+'</strong><span class="kb-summary">'+enc(compact(p,q))+'</span>'+(state?'<span class="kb-status">'+enc(state)+'</span>':"")+'</a>';
}
function reset(){ui.kind="all";ui.q="";ui.limit=12;for(const [k] of facets)ui[k]="";}
function move(view){if(ui.active!==view){reset();location.hash=sectionHref(view);}else if(view==="home"){reset();draw();}}
function searchForm(){
 return '<form id="search-form" class="kb-search" role="search"><label class="sr-only" for="q">Поиск по базе знаний</label>'+svgSearch+'<input id="q" type="search" autocomplete="off" placeholder="Например, SEO или кейсы для застройщиков" value="'+enc(ui.q)+'"><button type="submit">Найти</button></form>';
}
function drawHome(){
 const tabs = [["services","Что предлагаем клиентам"],["cases","Примеры работ и результаты"],["templates","КП, презентации и брифы"],["process","Инструкции и онбординг"]];
 const suggested=KB.pages.filter(p=>classify(p)==="services" || classify(p)==="cases").slice(0,4);
 main.innerHTML='<section class="kb-hero"><div class="kb-eyebrow">ДЛЯ СОТРУДНИКОВ WUNDER KZ</div><h1>База знаний</h1><p>Услуги, кейсы и рабочие материалы в одном месте.</p>'+searchForm()+
 '<div class="kb-suggestions"><small>Попробуйте:</small>'+["SEO","Недвижимость","Подготовка КП"].map(q=>'<button type="button" data-query="'+q+'">'+q+'</button>').join("")+'</div></section>'+
 '<section class="kb-block"><div class="kb-block-head"><h2>Разделы</h2><a href="#view:all">Все материалы</a></div><div class="kb-grid kb-shortcuts">'+tabs.map(([k,d])=>'<a href="'+sectionHref(k)+'"><span class="kb-symbol" aria-hidden="true">'+SECTIONS.find(x=>x[0]===k)[2]+'</span><strong>'+sectionName(k)+'</strong><span>'+d+'</span></a>').join("")+'</div></section>'+
 '<section class="kb-block"><div class="kb-block-head"><h2>Из базы знаний</h2><span>'+KB.pages.length+' материалов в сборке</span></div><div class="kb-grid">'+suggested.map(p=>card(p)).join("")+'</div></section>';
}
function subset(view){return view==="all"?KB.pages:KB.pages.filter(p=>classify(p)===view);}
function drawCatalog(view){
 const rows=subset(view);
 const facetHTML=(view==="cases"||view==="all")?'<div class="kb-filters">'+facets.map(([key,label])=>{
   const values=unique(rows.filter(p=>key!=="rights"||classify(p)==="cases").map(p=>key==="rights"?rights(p):p[key]));
   return '<label>'+label+'<select data-filter="'+key+'"><option value="">Все</option>'+values.map(v=>'<option '+(ui[key]===v?"selected ":"")+'value="'+enc(v)+'">'+enc(v)+'</option>').join("")+'</select></label>';
 }).join("")+'<button type="button" id="clear">Сбросить</button></div>':"";
 main.innerHTML='<section class="kb-catalog"><div class="kb-eyebrow">КАТАЛОГ</div><h1>'+sectionName(view)+'</h1><p>'+enc(DESCRIPTIONS[view]||"Ищите по названиям и содержанию. Откройте материал, чтобы увидеть его источники.")+'</p>'+searchForm()+
 (view==="all"?'<div class="kb-kind" aria-label="Тип материала">'+["all","services","cases","templates","process"].map(k=>'<button type="button" data-kind="'+k+'" aria-pressed="false">'+sectionName(k)+'</button>').join("")+'</div>':"")+
 facetHTML+'<div id="results"></div></section>';
 if(view==="all")main.querySelectorAll("[data-kind]").forEach(b=>b.setAttribute("aria-pressed",String((ui.kind||"all")===b.dataset.kind)));
 drawResults();
}
function drawResults(){
 const output=document.querySelector("#results");if(!output)return;
 const view=ui.active;
 const rows=ui.q?searchBM25(ui.q,KB.pages.length).map(x=>x.page):subset(view);
 const filtered=rows.filter(p=>(view==="all"?(!ui.kind||ui.kind==="all"||classify(p)===ui.kind):classify(p)===view)&&facets.every(([k])=>!ui[k]||(k==="rights"?classify(p)==="cases"&&rights(p)===ui[k]:p[k]===ui[k])));
 const hint=view==="templates"&&!ui.q?"Утверждённые шаблоны КП и презентаций появятся после проверки. Существующие материалы не выдаются за утверждённые шаблоны.":"Попробуйте другой запрос или снимите фильтры.";
 output.innerHTML='<div class="kb-results-label" role="status">Материалов: <strong>'+filtered.length+'</strong></div>'+
 (filtered.length?'<div class="kb-grid">'+filtered.slice(0,ui.limit).map(p=>card(p,ui.q)).join("")+'</div>':'<div class="kb-empty"><h2>Материалы не найдены</h2><p>'+hint+'</p></div>')+
 (filtered.length>ui.limit?'<button id="more" type="button" class="kb-more">Показать ещё</button>':"");
}
function drawReader(p){
 const kind=classify(p), parent=ui.readerFrom==="home"||ui.readerFrom==="article"?kind:ui.readerFrom;
 const source=HTTPS(p.source_url);
 const wikiLink=p.path&&p.path.startsWith("wiki/")?"https://github.com/wunder-hub/obsidian/blob/main/"+p.path.split("/").map(encodeURIComponent).join("/"):"";
 const safeRelated=[...new Set([...(p.links||[]),...(p.backlinks||[])])].filter(s=>PAGES_BY_SLUG.has(s)&&s!==p.slug).slice(0,8);
 const body=(p.body||"").replace(/^#\s+[^\n]+\n+/,"");
 main.innerHTML='<div class="kb-reader"><a class="kb-back" href="'+sectionHref(parent)+'">Назад: '+sectionName(parent)+'</a><header><div class="kb-eyebrow">'+sectionName(kind)+'</div><h1>'+enc(p.title)+'</h1>'+
 '<div class="kb-reader-meta">'+[p.market,p.industry,p.product,p.updated&&"Обновлено: "+p.updated].filter(Boolean).map(v=>'<span>'+enc(v)+'</span>').join("")+'</div></header>'+
 (kind==="cases"||/verif|draft|deprecat|review|histor/i.test(p.status||"")?'<aside class="kb-warning">'+(kind==="cases"?'Использование в материалах для клиента: '+rights(p)+'.':'Статус материала: '+enc(p.status)+'. Перед использованием проверьте источник.')+'</aside>':"")+
 '<article class="markdown-body kb-prose">'+renderMarkdown(body)+'</article><footer class="kb-doc-footer"><h2>Источники и связанные материалы</h2>'+
 (source?'<a target="_blank" rel="noopener noreferrer" href="'+enc(source)+'">Оригинал материала</a>':"")+(wikiLink?'<a target="_blank" rel="noopener noreferrer" href="'+enc(wikiLink)+'">Запись в Obsidian на GitHub</a>':"")+
 (safeRelated.length?'<ul>'+safeRelated.map(s=>'<li><a href="'+linkPage(s)+'">'+enc(PAGES_BY_SLUG.get(s).title)+'</a></li>').join("")+'</ul>':"")+'</footer></div>';
}
function draw(){
 let raw=location.hash.slice(1);let route;try{route=decodeURIComponent(raw);}catch{route="view:home";}
 const desired=route.startsWith("view:")?route.slice(5):"home";
 const page=PAGES_BY_SLUG.get(route);
 if(page&&ui.active!=="article")ui.readerFrom=ui.active;
 const next=page?"article":SECTIONS.some(x=>x[0]===desired)?desired:"home";
 const active=page?classify(page):next;
 ui.active=next;
 document.querySelector("#nav").innerHTML=SECTIONS.map(([k,l,i])=>'<a href="'+sectionHref(k)+'" '+(active===k?'aria-current="page"':"")+'><span aria-hidden="true">'+i+'</span>'+l+'</a>').join("");
 document.querySelector("#location-label").textContent=page?"Материал":sectionName(next);
 if(page)drawReader(page);else if(next==="home")drawHome();else drawCatalog(next);
 document.title=(page?page.title:sectionName(next))+" | Wunder Digital KZ";
 window.scrollTo(0,0);
}
function submitQuery(q){
 ui.q=q.trim(); ui.kind="all";ui.limit=12;
 if(ui.active==="home"){location.hash=sectionHref("all");}else if(ui.active==="all"){main.querySelectorAll("[data-kind]").forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.kind==="all")));drawResults();}
 else drawResults();
}
function initData(payload){
 if(!Array.isArray(payload?.pages))throw new Error("Некорректный формат данных");
 KB=payload;KB_MAP=payload.kb_map||null;PAGES_BY_SLUG=new Map(KB.pages.map(p=>[p.slug,p]));BM25_INDEX=buildBM25(KB.pages);
 document.querySelector("#gate").classList.add("hidden");document.querySelector("#app").classList.remove("hidden");
 draw();
}
function showGateError(message){document.querySelector("#gate-error").textContent=message;}
async function unlock(password,remember){
 const btn=document.querySelector("#unlock-btn");btn.disabled=true;btn.textContent="Открываем базу…";showGateError("");
 try{
   const res=await fetch("../data/kb.enc.json",{cache:"no-store"});if(!res.ok)throw new Error("База временно недоступна.");
   const data=await res.json();
   let payload;try{payload=await decryptKB(data,password);}catch{throw new Error("Не удалось открыть базу. Проверьте пароль.");}
   initData(payload);if(remember)sessionStorage.setItem(SESSION_KEY,password);else sessionStorage.removeItem(SESSION_KEY);
   document.querySelector("#password-input").value="";
 }catch(e){showGateError(e.message||"База временно недоступна.");sessionStorage.removeItem(SESSION_KEY);}finally{btn.disabled=false;btn.textContent="Войти";}
}
const gateInput=document.querySelector("#password-input");
document.querySelector("#toggle-pw").addEventListener("click",e=>{gateInput.type=gateInput.type==="password"?"text":"password";e.currentTarget.textContent=gateInput.type==="password"?"Показать":"Скрыть";});
document.querySelector("#unlock-form").addEventListener("submit",e=>{e.preventDefault();unlock(gateInput.value,document.querySelector("#remember-session").checked);});
const themeKey="wunder_kb_portal_theme";
document.body.setAttribute("data-wd-theme",localStorage.getItem(themeKey)||"light");
document.querySelector("#theme").addEventListener("click",()=>{const value=document.body.getAttribute("data-wd-theme")==="dark"?"light":"dark";document.body.setAttribute("data-wd-theme",value);localStorage.setItem(themeKey,value);});
document.querySelector("#mobile-logout").addEventListener("click",()=>{sessionStorage.removeItem(SESSION_KEY);location.reload();});
document.querySelector("#logout").addEventListener("click",()=>{sessionStorage.removeItem(SESSION_KEY);location.reload();});
function focusSearch(){if(!document.querySelector("#q")){location.hash=sectionHref("all");setTimeout(()=>document.querySelector("#q")?.focus(),50);}else document.querySelector("#q").focus();}
document.querySelector("#top-search").addEventListener("click",focusSearch);
document.addEventListener("keydown",e=>{if(KB&&((e.key==="/"&&!/INPUT|TEXTAREA|SELECT/.test(e.target.tagName))||(e.key.toLowerCase()==="k"&&(e.metaKey||e.ctrlKey)))){e.preventDefault();focusSearch();}});
main.addEventListener("submit",e=>{if(e.target.id==="search-form"){e.preventDefault();submitQuery(main.querySelector("#q").value);}});
main.addEventListener("input",e=>{if(e.target.id==="q"&&ui.active!=="home"){ui.q=e.target.value.trim();ui.limit=12;drawResults();}});
main.addEventListener("change",e=>{if(e.target.dataset.filter){ui[e.target.dataset.filter]=e.target.value;ui.limit=12;drawResults();}});
main.addEventListener("click",e=>{
 const b=e.target.closest("button");if(!b)return;
 if(b.dataset.query){submitQuery(b.dataset.query);return;}
 if(b.dataset.kind){ui.kind=b.dataset.kind;ui.limit=12;main.querySelectorAll("[data-kind]").forEach(el=>el.setAttribute("aria-pressed",String(el===b)));drawResults();return;}
 if(b.id==="clear"){reset();ui.kind="all";drawCatalog(ui.active);return;}
 if(b.id==="more"){const last=main.querySelectorAll(".kb-card").length;ui.limit+=12;drawResults();main.querySelectorAll(".kb-card")[last]?.focus();}
});
document.querySelector(".kb-skip").addEventListener("click",e=>{e.preventDefault();main.focus();});
document.querySelector(".kb-side").addEventListener("click",e=>{const a=e.target.closest("a");if(!a)return;if(a.hash!==location.hash){reset();ui.kind="all";}});
window.addEventListener("hashchange",()=>{if(KB)draw();});
const saved=sessionStorage.getItem(SESSION_KEY);if(saved)unlock(saved,true);
