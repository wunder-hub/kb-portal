// Wunder Digital KZ — Minimalist Editorial Knowledge Base Portal
const SESSION_KEY = "wunder_kb_pw_session";
const LLM_CFG_KEY = "wunder_kb_llm_cfg";
const THEME_KEY = "wunder_kb_wd_theme_v2";

let KB = null;
let KB_MAP = null;
let PAGES_BY_SLUG = new Map();
let BM25_INDEX = null;
let LAST_VIEW = "home";
let CASE_MARKET = "KZ";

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

function renderInline(text) {
  let s = escHtml(text);
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  s = s.replace(/\[\[([^\]|#\\]+)(?:\\?\|([^\]]+))?\]\]/g, (_, slug, label) => {
    const target = slug.trim();
    const disp = (label || target).trim();
    return PAGES_BY_SLUG.has(target)
      ? `<a class="wikilink" href="#${encodeURIComponent(target)}" data-slug="${escHtml(target)}">${disp}</a>`
      : `<code>${disp}</code>`;
  });
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1 ↗</a>');
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/\*([^*]+)\*/g, "<em>$1</em>");
  return s;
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

// --- Agent Drawer ---
function openAgent(prefillQuery = null) {
  document.getElementById("agent-backdrop").classList.remove("hidden");
  document.getElementById("agent-drawer").classList.remove("hidden");
  if (prefillQuery) handleQuery(prefillQuery);
  else document.getElementById("chat-input").focus();
}

function closeAgent() {
  document.getElementById("agent-backdrop").classList.add("hidden");
  document.getElementById("agent-drawer").classList.add("hidden");
}

// --- Views ---
function setActiveNav(view) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
}

function showView(view) {
  LAST_VIEW = view;
  location.hash = `view:${view}`;
  setActiveNav(view);
  const stage = document.getElementById("stage");
  if (view === "home") renderHome(stage);
  else if (view === "products") renderProducts(stage);
  else if (view === "cases") renderCases(stage);
  else if (view === "process") renderProcess(stage);
  window.scrollTo({ top: 0 });
}

function renderHome(stage) {
  const spotlight = KB_MAP?.kz_media_spotlight || [];
  stage.innerHTML = `
    <div class="stage-inner">
      <div class="wd-kicker">Wunder Digital KZ</div>
      <h1 class="page-title">База знаний</h1>
      <p class="page-sub">Быстрый поиск по продуктам, 36 кейсам, процессам продаж и проверенным ограничениям.</p>

      <form id="home-search-form" class="search-box">
        <input id="home-search-input" type="search" placeholder="Найти документ, кейс, тариф или задать вопрос AI…" autocomplete="off" />
        <button type="submit" class="wd-btn"><span>Найти</span><span class="wd-arrow">→</span></button>
      </form>
      <div id="instant-results" class="instant-results hidden"></div>

      <div class="grid-2">
        <button class="card" data-view="products">
          <div class="card-head"><span class="card-title">Продукты и КП</span><span class="card-arrow">→</span></div>
          <p class="card-desc">16 направлений, матрица продаж SEO/GEO, тарифы, бенчмарки и брифы.</p>
        </button>
        <button class="card" data-view="cases">
          <div class="card-head"><span class="card-title">Кейсы (KZ и рынки)</span><span class="card-arrow">→</span></div>
          <p class="card-desc">36 карточек с фильтром по рынку и обязательными оговорками NDA.</p>
        </button>
        <button class="card" data-view="process">
          <div class="card-head"><span class="card-title">Онбординг и процессы</span><span class="card-arrow">→</span></div>
          <p class="card-desc">Компания (с 2013), 7 ценностей, структура и цикл продаж (главы 01–12).</p>
        </button>
        <button class="card" data-slug="open-contradictions-and-questions">
          <div class="card-head"><span class="card-title">Ограничения и спорные зоны</span><span class="card-arrow">→</span></div>
          <p class="card-desc">Что нельзя обещать клиенту: открытые вопросы по ставкам, NDA и KPI.</p>
        </button>
      </div>

      <section class="section-block">
        <h2 class="section-title">Прямые площадки Казахстана</h2>
        <div class="clean-list">
          ${spotlight.map((s) => `
            <button class="list-row" data-slug="${escHtml(s.slug)}">
              <div class="list-row-left">
                <span class="list-title">${escHtml(s.name)}</span>
                <span class="list-sub">${escHtml(s.note)}</span>
              </div>
              <span class="list-tag">${escHtml(s.tag)}</span>
            </button>
          `).join("")}
        </div>
      </section>
    </div>
  `;

  const inp = document.getElementById("home-search-input");
  const resBox = document.getElementById("instant-results");
  inp.addEventListener("input", () => {
    const q = inp.value.trim();
    if (q.length < 2) { resBox.classList.add("hidden"); return; }
    const hits = searchBM25(q, 6);
    if (!hits.length) {
      resBox.innerHTML = `<div style="padding:14px 16px;color:var(--wd-muted);font-size:13.5px;">Совпадений нет — нажмите Enter, чтобы спросить AI-агента.</div>`;
    } else {
      resBox.innerHTML = hits.map((h) => `
        <button class="list-row" style="padding:12px 16px;" data-slug="${escHtml(h.page.slug)}">
          <div class="list-row-left">
            <span class="list-title">${escHtml(h.page.title.replace(/^Источник:\s*/i, ""))}</span>
          </div>
          <span class="list-tag">${escHtml(h.page.market || h.page.category)}</span>
        </button>
      `).join("");
    }
    resBox.classList.remove("hidden");
  });

  document.getElementById("home-search-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const q = inp.value.trim();
    if (q) openAgent(q);
  });
}

function renderProducts(stage) {
  const groups = KB_MAP?.product_groups || [];
  stage.innerHTML = `
    <div class="stage-inner">
      <div class="wd-kicker">Глава 02</div>
      <h1 class="page-title">Продукты и данные для КП</h1>
      <p class="page-sub">Выберите направление — внутри паспорта, УТП, ограничения и ссылки на кейсы.</p>
      ${groups.map((g) => `
        <section class="section-block" style="margin-top:32px;">
          <h2 class="section-title">${escHtml(g.title)}</h2>
          <div class="clean-list">
            ${g.items.map((it) => {
              const st = PAGES_BY_SLUG.get(it.slug)?.status || "active";
              return `
                <button class="list-row" data-slug="${escHtml(it.slug)}">
                  <div class="list-row-left">
                    <span class="list-title">${escHtml(it.name)}</span>
                    <span class="list-sub">${escHtml(it.tag)}</span>
                  </div>
                  <span class="list-tag">${st === "needs-verification" ? "проверить" : "→"}</span>
                </button>
              `;
            }).join("")}
          </div>
        </section>
      `).join("")}
    </div>
  `;
}

function renderCases(stage) {
  const allCases = KB.pages.filter((p) => p.category === "cases");
  const filtered = CASE_MARKET === "ALL_M" ? allCases : allCases.filter((c) => c.market === CASE_MARKET);
  const markets = ["KZ", "ALL_M", "UZ", "BY", "RU"];

  stage.innerHTML = `
    <div class="stage-inner">
      <div class="wd-kicker">Портфолио · NDA требует проверки</div>
      <h1 class="page-title">Кейсы (${filtered.length})</h1>
      <p class="page-sub">Перед отправкой клиенту проверяйте статус NDA и оговорки внутри карточки (включая Limonhis и BI Group).</p>

      <div class="filter-bar">
        ${markets.map((m) => {
          const count = m === "ALL_M" ? allCases.length : allCases.filter((c) => c.market === m).length;
          return `<button class="pill-btn ${CASE_MARKET === m ? "active" : ""}" data-cm="${m}">${m === "ALL_M" ? "Все рынки" : m} · ${count}</button>`;
        }).join("")}
      </div>

      <div class="grid-2">
        ${filtered.map((c) => `
          <button class="card" data-slug="${escHtml(c.slug)}">
            <div class="card-head">
              <span class="card-title">${escHtml(c.title.replace(/^Кейс\s+/i, ""))}</span>
              <span class="card-arrow">→</span>
            </div>
            <p class="card-desc">${escHtml(c.product)}${c.industry ? ` · ${escHtml(c.industry)}` : ""}</p>
            <div class="card-meta">${escHtml(c.market)} · ${escHtml(String(c.year))} · <span class="warn">NDA check</span></div>
          </button>
        `).join("")}
      </div>
    </div>
  `;

  stage.querySelectorAll("[data-cm]").forEach((b) => {
    b.addEventListener("click", () => { CASE_MARKET = b.dataset.cm; renderCases(stage); });
  });
}

function renderProcess(stage) {
  const ch01 = KB_MAP?.onboarding_ch01 || [];
  const timeline = KB_MAP?.sales_timeline || [];
  const gov = KB_MAP?.governance_pages || [];

  stage.innerHTML = `
    <div class="stage-inner">
      <div class="wd-kicker">WUNDER КНИГА</div>
      <h1 class="page-title">Онбординг и процессы</h1>
      <p class="page-sub">От знакомства с компанией до передачи сделки в ОКС и реестра открытых вопросов.</p>

      <section class="section-block" style="margin-top:28px;">
        <h2 class="section-title">Онбординг — Глава 01</h2>
        <div class="clean-list">
          ${ch01.map((it) => `
            <button class="list-row" data-slug="${escHtml(it.slug)}">
              <div class="list-row-left">
                <span class="list-num">${escHtml(it.step)}</span>
                <span class="list-title">${escHtml(it.title)}</span>
                <span class="list-sub">${escHtml(it.note)}</span>
              </div>
              <span class="list-tag">→</span>
            </button>
          `).join("")}
        </div>
      </section>

      <section class="section-block">
        <h2 class="section-title">Цикл продаж и операции — Главы 03–12</h2>
        <div class="clean-list">
          ${timeline.map((it) => `
            <button class="list-row" data-slug="${escHtml(it.slug)}">
              <div class="list-row-left">
                <span class="list-num">${escHtml(it.chapter)}</span>
                <span class="list-title">${escHtml(it.title)}</span>
                <span class="list-sub">${escHtml(it.note)}</span>
              </div>
              <span class="list-tag">→</span>
            </button>
          `).join("")}
        </div>
      </section>

      <section class="section-block">
        <h2 class="section-title">Контроль и реестры</h2>
        <div class="clean-list">
          ${gov.map((g) => `
            <button class="list-row" data-slug="${escHtml(g.slug)}">
              <div class="list-row-left">
                <span class="list-title">${escHtml(g.title)}</span>
                <span class="list-sub">${escHtml(g.note)}</span>
              </div>
              <span class="list-tag">→</span>
            </button>
          `).join("")}
        </div>
      </section>
    </div>
  `;
}

function openPage(slug) {
  const p = PAGES_BY_SLUG.get(slug);
  if (!p) return;
  location.hash = encodeURIComponent(slug);
  setActiveNav("");

  const warningHtml = (p.status === "needs-verification" || p.external_usage_rights === "needs-verification")
    ? `<div class="reader-warning" data-wd-theme="yellow">${
        p.category === "cases"
          ? `<strong>NDA / внешнее использование не подтверждены.</strong> Перед отправкой клиенту сверьте оговорки ниже.`
          : `<strong>Требует проверки (<code>needs-verification</code>):</strong> см. <a class="wikilink" href="#open-contradictions-and-questions" data-slug="open-contradictions-and-questions">открытые вопросы SSOT</a>.`
      }</div>`
    : "";

  const related = [...new Set([...p.links, ...p.backlinks])].slice(0, 14);
  const relHtml = related.length
    ? `<section class="reader-related"><h4>Связанные материалы</h4><div class="link-chips">${related.map((s) => `<a class="wikilink" href="#${encodeURIComponent(s)}" data-slug="${escHtml(s)}">${escHtml(s)}</a>`).join("")}</div></section>`
    : "";

  document.getElementById("stage").innerHTML = `
    <div class="reader-inner">
      <div class="reader-top">
        <button class="wd-btn wd-btn--line btn-xs" data-view="${escHtml(LAST_VIEW)}">← Назад</button>
        <div style="display:flex;gap:12px;align-items:center;">
          <span class="subtle-meta">${escHtml(p.market ? `${p.market} · ` : "")}обн. ${escHtml(p.updated || "—")}</span>
          ${p.source_url ? `<a class="wd-btn wd-btn--line btn-xs" href="${escHtml(p.source_url)}" target="_blank" rel="noopener">GitHub ↗</a>` : ""}
        </div>
      </div>
      ${warningHtml}
      <article class="markdown-body">${renderMarkdown(p.body)}</article>
      ${relHtml}
    </div>
  `;
  window.scrollTo({ top: 0 });
}

// --- AI Agent ---
function getLlmCfg() {
  try { return JSON.parse(localStorage.getItem(LLM_CFG_KEY) || "null") || { provider: "local", model: "gemini-2.5-flash", key: "" }; }
  catch { return { provider: "local", model: "gemini-2.5-flash", key: "" }; }
}

function updateAgentBadge() {
  const cfg = getLlmCfg();
  const el = document.getElementById("agent-mode-badge");
  if (cfg.provider === "gemini" && cfg.key) el.textContent = `RAG · ${cfg.model || "Gemini"}`;
  else if (cfg.provider === "openai" && cfg.key) el.textContent = `RAG · ${cfg.model || "OpenAI"}`;
  else el.textContent = "Локальный поиск BM25";
}

function appendChatMessage(role, html, sources = []) {
  const wrap = document.getElementById("chat-messages");
  const div = document.createElement("div");
  div.className = `msg ${role}`;
  const srcHtml = sources.length
    ? `<div class="msg-sources">${sources.map((s) => `<a class="wikilink" href="#${encodeURIComponent(s.slug)}" data-slug="${escHtml(s.slug)}">${escHtml(s.slug)}</a>`).join("")}</div>`
    : "";
  div.innerHTML = `<div class="markdown-body">${html}</div>${srcHtml}`;
  wrap.appendChild(div);
  wrap.scrollTop = wrap.scrollHeight;
  return div;
}

async function callLlmRag(query, hits, cfg) {
  const context = hits.map((h, i) => `### [${i + 1}] [[${h.page.slug}]] (${h.page.title} | status=${h.page.status})\n${h.page.body.slice(0, 2400)}`).join("\n\n");
  const systemPrompt = `Ты — встроенный AI-агент базы знаний Wunder Digital KZ. Отвечай строго по предоставленным чанкам на русском, ссылайся в формате [[slug]], сохраняй оговорки needs-verification, NDA, Limonhis и BI Group.`;
  const userPrompt = `Вопрос: ${query}\n\nЧанки:\n${context}`;

  if (cfg.provider === "gemini") {
    const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(cfg.model || "gemini-2.5-flash")}:generateContent?key=${encodeURIComponent(cfg.key)}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ system_instruction: { parts: [{ text: systemPrompt }] }, contents: [{ role: "user", parts: [{ text: userPrompt }] }], generationConfig: { temperature: 0.2 } }),
    });
    if (!res.ok) throw new Error(`Gemini ${res.status}`);
    return (await res.json()).candidates?.[0]?.content?.parts?.[0]?.text || "Пустой ответ.";
  }
  if (cfg.provider === "openai") {
    const res = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg.key}` },
      body: JSON.stringify({ model: cfg.model || "gpt-4o-mini", temperature: 0.2, messages: [{ role: "system", content: systemPrompt }, { role: "user", content: userPrompt }] }),
    });
    if (!res.ok) throw new Error(`OpenAI ${res.status}`);
    return (await res.json()).choices?.[0]?.message?.content || "Пустой ответ.";
  }
  throw new Error("Неизвестный провайдер");
}

async function handleQuery(query) {
  appendChatMessage("user", `<p>${escHtml(query)}</p>`);
  const hits = searchBM25(query, 5);
  if (!hits.length) {
    appendChatMessage("bot", renderMarkdown(`По запросу **«${query}»** ничего не найдено.`));
    return;
  }
  const cfg = getLlmCfg();
  const topPages = hits.map((h) => h.page);

  if ((cfg.provider === "gemini" || cfg.provider === "openai") && cfg.key) {
    const pending = appendChatMessage("bot", `<p class="muted-text">Ищу по базе…</p>`);
    try {
      const md = await callLlmRag(query, hits, cfg);
      pending.remove();
      appendChatMessage("bot", renderMarkdown(md), topPages);
      return;
    } catch (err) {
      pending.remove();
      appendChatMessage("bot", `<p style="color:var(--wd-accent)">Ошибка LLM (${escHtml(err.message)}), показываю локальный поиск:</p>`);
    }
  }

  const lines = hits.slice(0, 4).map((h) => {
    const { snippet } = extractBestSnippet(h.page, query);
    return `- **[[${h.page.slug}|${h.page.title.replace(/^Источник:\s*/i, "")}]]** — ${snippet}`;
  });
  appendChatMessage("bot", renderMarkdown(lines.join("\n")), topPages);
}

// --- Bootstrap ---
async function unlockWithPassword(password, saveSession) {
  const errEl = document.getElementById("gate-error");
  const btn = document.getElementById("unlock-btn");
  errEl.textContent = ""; btn.disabled = true; btn.textContent = "Расшифровка…";
  try {
    const res = await fetch("./data/kb.enc.json?v=20261220-4", { cache: "no-store" });
    KB = await decryptKB(await res.json(), password);
    KB_MAP = KB.kb_map || null;
    PAGES_BY_SLUG = new Map(KB.pages.map((p) => [p.slug, p]));
    BM25_INDEX = buildBM25(KB.pages);

    if (saveSession) sessionStorage.setItem(SESSION_KEY, password);
    else sessionStorage.removeItem(SESSION_KEY);

    document.getElementById("gate").classList.add("hidden");
    document.getElementById("app").classList.remove("hidden");
    updateAgentBadge();

    const hash = decodeURIComponent(location.hash.replace(/^#/, ""));
    if (hash.startsWith("view:")) showView(hash.slice(5));
    else if (PAGES_BY_SLUG.has(hash)) openPage(hash);
    else showView("home");
  } catch {
    errEl.textContent = "Неверный пароль.";
    sessionStorage.removeItem(SESSION_KEY);
  } finally {
    btn.disabled = false; btn.textContent = "Войти →";
  }
}

function init() {
  document.body.setAttribute("data-wd-theme", localStorage.getItem(THEME_KEY) || "dark");

  document.getElementById("toggle-pw").addEventListener("click", (e) => {
    const inp = document.getElementById("password-input");
    const isPw = inp.type === "password";
    inp.type = isPw ? "text" : "password";
    e.currentTarget.textContent = isPw ? "Скрыть" : "Показать";
  });

  document.getElementById("unlock-form").addEventListener("submit", (e) => {
    e.preventDefault();
    unlockWithPassword(document.getElementById("password-input").value, document.getElementById("remember-session").checked);
  });

  const savedPw = sessionStorage.getItem(SESSION_KEY);
  if (savedPw) unlockWithPassword(savedPw, true);

  document.addEventListener("click", (e) => {
    const viewEl = e.target.closest("[data-view]");
    if (viewEl) { e.preventDefault(); showView(viewEl.dataset.view); return; }
    const slugEl = e.target.closest("[data-slug]");
    if (slugEl) { e.preventDefault(); closeAgent(); openPage(slugEl.dataset.slug); return; }
    if (e.target.matches("[data-close-modal]") || e.target.classList.contains("modal")) {
      document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
    }
  });

  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAgent(); });
  document.getElementById("open-agent-btn").addEventListener("click", () => openAgent());
  document.getElementById("close-agent-btn").addEventListener("click", closeAgent);
  document.getElementById("agent-backdrop").addEventListener("click", closeAgent);

  document.getElementById("toggle-theme").addEventListener("click", () => {
    const next = (document.body.getAttribute("data-wd-theme") || "dark") === "dark" ? "light" : "dark";
    document.body.setAttribute("data-wd-theme", next);
    localStorage.setItem(THEME_KEY, next);
  });
  document.getElementById("lock-btn").addEventListener("click", () => { sessionStorage.removeItem(SESSION_KEY); location.reload(); });

  document.getElementById("open-settings").addEventListener("click", () => {
    const cfg = getLlmCfg();
    document.getElementById("llm-provider").value = cfg.provider;
    document.getElementById("llm-model").value = cfg.model || "";
    document.getElementById("llm-key").value = cfg.key || "";
    document.getElementById("settings-modal").classList.remove("hidden");
  });
  document.getElementById("save-settings").addEventListener("click", () => {
    localStorage.setItem(LLM_CFG_KEY, JSON.stringify({
      provider: document.getElementById("llm-provider").value,
      model: document.getElementById("llm-model").value.trim(),
      key: document.getElementById("llm-key").value.trim(),
    }));
    updateAgentBadge();
    document.getElementById("settings-modal").classList.add("hidden");
  });
  document.getElementById("reset-settings").addEventListener("click", () => {
    localStorage.removeItem(LLM_CFG_KEY); updateAgentBadge();
    document.getElementById("settings-modal").classList.add("hidden");
  });

  document.getElementById("chat-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("chat-input");
    const q = inp.value.trim();
    if (!q) return;
    inp.value = "";
    handleQuery(q);
  });
  document.getElementById("chat-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); document.getElementById("chat-form").requestSubmit(); }
  });
  document.getElementById("quick-prompts").addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (chip) handleQuery(chip.dataset.q);
  });
}

init();
