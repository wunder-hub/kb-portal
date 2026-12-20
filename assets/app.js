// Wunder Digital KZ — Interactive Knowledge Base Portal v2 (driven by bdm/data/kb-map.json)
const SESSION_KEY = "wunder_kb_pw_session";
const LLM_CFG_KEY = "wunder_kb_llm_cfg";
const THEME_KEY = "wunder_kb_wd_theme_v2";

let KB = null;
let KB_MAP = null;
let PAGES_BY_SLUG = new Map();
let BM25_INDEX = null;

let CURRENT_VIEW = "home";
let LAST_VIEW = "home";
let CURRENT_SLUG = null;

// Interactive filters state
const STATE = {
  productGroup: "all",
  caseMarket: "KZ",
  caseIndustry: "all",
  caseProduct: "all",
  caseQuery: "",
  libCat: "all",
  libStatus: "all",
  libMarket: "all",
  libQuery: "",
};

// --- RU/EN Search & BM25 ---
const SYNONYMS = {
  сео: ["seo"],
  гео: ["geo", "ai"],
  цен: ["economics", "прайс", "тариф", "ставк", "стоимост"],
  тариф: ["economics", "прайс", "цен", "пакет"],
  прайс: ["economics", "тариф", "цен"],
  ставк: ["economics", "час", "тариф"],
  кейс: ["case", "cases"],
  лимонхис: ["limonhis", "clickme"],
  би: ["bi", "group", "dooh"],
  груп: ["group", "bi"],
  сервис: ["120%", "ценност", "service"],
  основан: ["2013", "профил", "wunder-digital"],
  срм: ["crm", "sql"],
  нпс: ["nps", "отзыв"],
  наружк: ["dooh", "meter", "pdooh"],
  дсп: ["dsp"],
  асо: ["aso"],
  фокус: ["fokus", "frame"],
  адв: ["advy", "инфлюенс"],
  эконометрик: ["mmm", "meridian"],
  противореч: ["contradictions", "конфликт", "needs-verification"],
};

function tokenize(text) {
  const raw = (text || "").toLowerCase().replace(/ё/g, "е").match(/[a-zа-я0-9%+-]{2,}/g);
  if (!raw) return [];
  const out = [];
  for (const t of raw) {
    const stem = t.length > 5 && /[а-я]/.test(t) ? t.slice(0, -2) : t;
    out.push(t);
    if (stem !== t) out.push(stem);
    for (const [k, vals] of Object.entries(SYNONYMS)) {
      if (t.startsWith(k)) out.push(...vals);
    }
  }
  return out;
}

function buildBM25(pages) {
  const docs = pages.map((p) => {
    const titleTokens = tokenize(`${p.title} ${p.slug} ${p.product} ${p.market} ${p.industry} ${p.tags.join(" ")}`);
    const bodyTokens = tokenize(`${p.summary} ${p.body}`);
    const tf = new Map();
    for (const t of titleTokens) tf.set(t, (tf.get(t) || 0) + 3);
    for (const t of bodyTokens) tf.set(t, (tf.get(t) || 0) + 1);
    return { slug: p.slug, len: titleTokens.length * 3 + bodyTokens.length, tf };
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
  const k1 = 1.5, b = 0.75;
  const scored = [];
  for (const d of docs) {
    let score = 0;
    for (const t of qTokens) {
      const f = d.tf.get(t) || 0;
      if (!f) continue;
      const n = df.get(t) || 0;
      const idf = Math.log(1 + (N - n + 0.5) / (n + 0.5));
      score += idf * ((f * (k1 + 1)) / (f + k1 * (1 - b + b * (d.len / avgdl))));
    }
    if (score > 0) scored.push({ slug: d.slug, score });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, topK).map((s) => ({ page: PAGES_BY_SLUG.get(s.slug), score: s.score }));
}

function extractBestSnippet(page, query) {
  const qTokens = new Set(tokenize(query));
  let best = { heading: page.title, text: page.summary || page.body.slice(0, 320), score: -1 };
  for (const sec of page.sections || []) {
    const tokens = tokenize(`${sec.heading} ${sec.text}`);
    let hits = 0;
    for (const t of tokens) if (qTokens.has(t)) hits++;
    if (hits > best.score) best = { heading: sec.heading, text: sec.text, score: hits };
  }
  const clean = best.text.replace(/\s+/g, " ").trim();
  return { heading: best.heading, snippet: clean.length > 320 ? clean.slice(0, 320) + "…" : clean };
}

// --- Web Crypto AES-256-GCM ---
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
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64ToBytes(encJson.iv) }, aesKey, b64ToBytes(encJson.ciphertext));
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

// --- Markdown Renderer ---
function escHtml(s) {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function renderInline(text) {
  let s = escHtml(text);
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  s = s.replace(/\[\[([^\]|#\\]+)(?:\\?\|([^\]]+))?\]\]/g, (_, slug, label) => {
    const target = slug.trim();
    const disp = (label || target).trim();
    if (PAGES_BY_SLUG.has(target)) {
      return `<a class="wikilink" href="#${encodeURIComponent(target)}" data-slug="${escHtml(target)}">${disp}</a>`;
    }
    return `<code>${disp}</code>`;
  });
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1 ↗</a>');
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/\*([^*]+)\*/g, "<em>$1</em>");
  return s;
}

function renderMarkdown(md) {
  const lines = (md || "").split(/\r?\n/);
  const out = [];
  let inCode = false, codeBuf = [];
  let inList = false, listTag = "ul";
  let inTable = false, tableRows = [];

  const flushList = () => { if (inList) { out.push(`</${listTag}>`); inList = false; } };
  const flushTable = () => {
    if (!inTable) return;
    const head = tableRows[0] || [];
    const body = tableRows.slice(2);
    let html = '<div class="table-scroll"><table><thead><tr>' + head.map((c) => `<th>${renderInline(c)}</th>`).join("") + "</tr></thead><tbody>";
    for (const r of body) html += "<tr>" + r.map((c) => `<td>${renderInline(c)}</td>`).join("") + "</tr>";
    html += "</tbody></table></div>";
    out.push(html);
    inTable = false;
    tableRows = [];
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
      flushList();
      inTable = true;
      const cells = line.trim().slice(1, -1).split(/(?<!\\)\|/).map((c) => c.trim());
      tableRows.push(cells);
      continue;
    } else flushTable();

    const hm = line.match(/^(#{1,4})\s+(.+)$/);
    if (hm) { flushList(); out.push(`<h${hm[1].length}>${renderInline(hm[2])}</h${hm[1].length}>`); continue; }
    if (line.trim().startsWith(">")) { flushList(); out.push(`<blockquote>${renderInline(line.replace(/^>\s?/, ""))}</blockquote>`); continue; }

    const ulm = line.match(/^\s*[-*]\s+(.+)$/);
    const olm = line.match(/^\s*\d+\.\s+(.+)$/);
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

// --- Navigation Helpers ---
function setActiveNav(view) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
}

function showView(view, preset = null) {
  CURRENT_VIEW = view;
  LAST_VIEW = view;
  CURRENT_SLUG = null;
  if (preset && preset.market) STATE.caseMarket = preset.market;
  location.hash = `view:${view}`;
  setActiveNav(view);

  const stage = document.getElementById("stage");
  if (view === "home") renderHome(stage);
  else if (view === "products") renderProducts(stage);
  else if (view === "cases") renderCases(stage);
  else if (view === "process") renderProcess(stage);
  else if (view === "library") renderLibrary(stage);
  stage.scrollTop = 0;
}

function openPage(slug) {
  const p = PAGES_BY_SLUG.get(slug);
  if (!p) return;
  CURRENT_VIEW = "reader";
  CURRENT_SLUG = slug;
  location.hash = encodeURIComponent(slug);
  setActiveNav("");

  const badges = [
    `<span class="wd-badge ${p.status === "active" ? "solid" : "gold"}">${escHtml(p.status)}</span>`,
    `<span class="wd-badge">${escHtml(p.category)}</span>`,
  ];
  if (p.market) badges.push(`<span class="wd-badge">${escHtml(p.market)}</span>`);
  if (p.year) badges.push(`<span class="wd-badge">${escHtml(String(p.year))}</span>`);
  if (p.external_usage_rights) badges.push(`<span class="wd-badge gold">NDA: ${escHtml(p.external_usage_rights)}</span>`);
  if (p.updated) badges.push(`<span class="wd-badge">обн. ${escHtml(p.updated)}</span>`);

  const warningHtml = (p.status === "needs-verification" || p.external_usage_rights === "needs-verification")
    ? `<div class="reader-warning" data-wd-theme="yellow">${
        p.category === "cases"
          ? `<strong>Права внешнего использования / NDA требуют проверки.</strong> Перед отправкой клиенту сверьте оговорки ниже.`
          : `<strong>Статус <code>needs-verification</code>:</strong> часть сведений требует подтверждения владельца; см. <a class="wikilink" href="#open-contradictions-and-questions" data-slug="open-contradictions-and-questions">матрицу открытых противоречий</a>.`
      }</div>`
    : "";

  const outHtml = p.links.length
    ? p.links.map((s) => `<a class="wikilink" href="#${encodeURIComponent(s)}" data-slug="${escHtml(s)}">${escHtml(s)}</a>`).join("")
    : `<span class="muted-text">Нет исходящих связей</span>`;
  const inHtml = p.backlinks.length
    ? p.backlinks.map((s) => `<a class="wikilink" href="#${encodeURIComponent(s)}" data-slug="${escHtml(s)}">${escHtml(s)}</a>`).join("")
    : `<span class="muted-text">Нет входящих связей</span>`;

  const stage = document.getElementById("stage");
  stage.innerHTML = `
    <div class="reader-inner">
      <div class="reader-toolbar">
        <button class="wd-btn wd-btn--line btn-xs" data-view="${escHtml(LAST_VIEW)}">← Назад</button>
        <div style="display:flex;gap:8px;align-items:center;">
          <button class="wd-btn wd-btn--line btn-xs" id="reader-graph-btn">◈ Граф связей</button>
          ${p.source_url ? `<a class="wd-btn wd-btn--line btn-xs" href="${escHtml(p.source_url)}" target="_blank" rel="noopener">GitHub SSOT ↗</a>` : ""}
        </div>
      </div>
      <div class="wd-kicker">${escHtml(p.category)} · ${escHtml(p.path)}</div>
      <div class="reader-meta">${badges.join("")}</div>
      ${warningHtml}
      <article class="markdown-body">${renderMarkdown(p.body)}</article>
      <section class="reader-links">
        <div class="link-box"><h4>Ссылается на (${p.links.length})</h4><div class="link-chips">${outHtml}</div></div>
        <div class="link-box"><h4>Ссылки на эту страницу (${p.backlinks.length})</h4><div class="link-chips">${inHtml}</div></div>
      </section>
    </div>
  `;
  document.getElementById("reader-graph-btn")?.addEventListener("click", () => {
    renderGraph(p.slug);
    document.getElementById("graph-modal").classList.remove("hidden");
  });
  stage.scrollTop = 0;
}

// --- View 1: Home (Wunder Digital KZ) ---
function renderHome(stage) {
  const kzCount = KB.pages.filter((p) => p.category === "cases" && p.market === "KZ").length;
  const tasks = KB_MAP?.quick_tasks || [];
  const spotlight = KB_MAP?.kz_media_spotlight || [];

  stage.innerHTML = `
    <div class="stage-inner">
      <section class="hero-header">
        <div class="wd-kicker">Wunder Digital KZ · Рабочая витрина знаний</div>
        <h1 class="hero-title">БАЗА ЗНАНИЙ <span class="wd-accent">WUNDER KZ</span></h1>
        <p class="hero-sub">Быстрый доступ к продуктам, 36 кейсам с приоритетом Казахстана, процессам продаж и проверенным ограничениям.</p>
        <form id="home-search-form" class="hero-search">
          <input id="home-search-input" type="search" placeholder="Найти продукт, кейс, площадку KZ или спросить агента…" />
          <button type="submit" class="wd-btn"><span>Найти</span><span class="wd-arrow">→</span></button>
        </form>
        <dl class="wd-stats gate-stats">
          <div><dt>материалов в базе</dt><dd>${KB.page_count}</dd></div>
          <div><dt>продуктов</dt><dd>16</dd></div>
          <div><dt>кейсов (KZ: ${kzCount})</dt><dd>36</dd></div>
          <div><dt>площадок KZ</dt><dd>5</dd></div>
        </dl>
      </section>

      <section class="section-block">
        <div class="section-head"><h2 class="section-title">С чего начать</h2></div>
        <div class="grid-2">
          ${tasks.map((t) => `
            <button class="card highlight" ${t.action === "view" ? `data-view="${escHtml(t.target)}"` : `data-slug="${escHtml(t.target)}"`} ${t.preset ? `data-preset='${JSON.stringify(t.preset)}'` : ""}>
              <span class="step-num">${escHtml(t.kicker)}</span>
              <div class="card-title"><span>${escHtml(t.title)}</span><span class="card-arrow">→</span></div>
              <p class="card-desc">${escHtml(t.description)}</p>
            </button>
          `).join("")}
        </div>
      </section>

      <section class="section-block">
        <div class="section-head">
          <h2 class="section-title">Прямая медийка Казахстана (5 площадок)</h2>
          <button class="wd-btn wd-btn--line btn-xs" data-slug="company-direct-media-partners">Полный справочник →</button>
        </div>
        <div class="grid-5">
          ${spotlight.map((s) => `
            <button class="card" data-slug="${escHtml(s.slug)}">
              <div class="card-title"><span>${escHtml(s.name)}</span><span class="card-arrow">→</span></div>
              <span class="wd-badge accent">${escHtml(s.tag)}</span>
              <p class="card-desc">${escHtml(s.note)}</p>
            </button>
          `).join("")}
        </div>
      </section>
    </div>
  `;

  document.getElementById("home-search-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const q = document.getElementById("home-search-input").value.trim();
    if (!q) return;
    handleQuery(q);
    document.getElementById("agent-panel")?.classList.add("open");
  });
}

// --- View 2: Products Showcase ---
function renderProducts(stage) {
  const groups = KB_MAP?.product_groups || [];
  const activeGroups = STATE.productGroup === "all" ? groups : groups.filter((g) => g.id === STATE.productGroup);

  stage.innerHTML = `
    <div class="stage-inner">
      <div class="wd-kicker">Глава 02 · Продукты и коммерческие данные</div>
      <h1 class="hero-title">ВИТРИНА <span class="wd-accent">ПРОДУКТОВ</span></h1>
      <div class="filter-bar">
        <button class="pill-btn ${STATE.productGroup === "all" ? "active" : ""}" data-pg="all">Все направления</button>
        ${groups.map((g) => `<button class="pill-btn ${STATE.productGroup === g.id ? "active" : ""}" data-pg="${escHtml(g.id)}">${escHtml(g.title)}</button>`).join("")}
      </div>

      ${activeGroups.map((g) => `
        <section class="section-block" style="margin-top:22px;">
          <div class="section-head"><h2 class="section-title">${escHtml(g.title)}</h2></div>
          <div class="grid-2">
            ${g.items.map((it) => {
              const p = PAGES_BY_SLUG.get(it.slug);
              const st = p?.status || "active";
              return `
                <button class="card ${it.highlight ? "highlight" : ""}" data-slug="${escHtml(it.slug)}">
                  <div class="card-title"><span>${escHtml(it.name)}</span><span class="card-arrow">→</span></div>
                  <p class="card-desc">${escHtml(it.tag)}</p>
                  <div class="card-meta">
                    <span class="wd-badge ${st === "active" ? "solid" : "gold"}">${escHtml(st)}</span>
                  </div>
                </button>
              `;
            }).join("")}
          </div>
        </section>
      `).join("")}
    </div>
  `;

  stage.querySelectorAll("[data-pg]").forEach((btn) => {
    btn.addEventListener("click", () => {
      STATE.productGroup = btn.dataset.pg;
      renderProducts(stage);
    });
  });
}

// --- View 3: Cases Filter (KZ-first) ---
function renderCases(stage) {
  const allCases = KB.pages.filter((p) => p.category === "cases");
  const industries = [...new Set(allCases.map((c) => c.industry).filter(Boolean))].sort();
  const products = [...new Set(allCases.map((c) => c.product).filter(Boolean))].sort();

  const filtered = allCases.filter((c) => {
    if (STATE.caseMarket !== "ALL_MARKETS" && c.market !== STATE.caseMarket) return false;
    if (STATE.caseIndustry !== "all" && c.industry !== STATE.caseIndustry) return false;
    if (STATE.caseProduct !== "all" && c.product !== STATE.caseProduct) return false;
    if (STATE.caseQuery) {
      const hay = `${c.title} ${c.summary} ${c.industry} ${c.product} ${c.body}`.toLowerCase();
      if (!hay.includes(STATE.caseQuery.toLowerCase())) return false;
    }
    return true;
  });

  const markets = ["KZ", "ALL_MARKETS", "UZ", "BY", "RU", "ALL"];
  const marketLabel = (m) => (m === "ALL_MARKETS" ? `Все (${allCases.length})` : `${m} (${allCases.filter((c) => c.market === m).length})`);

  stage.innerHTML = `
    <div class="stage-inner">
      <div class="wd-kicker">Каталог кейсов · Приоритет Wunder Digital KZ</div>
      <h1 class="hero-title">КЕЙСЫ <span class="wd-accent">(${filtered.length} из ${allCases.length})</span></h1>
      <div class="reader-warning" data-wd-theme="yellow">
        <strong>Важно (NDA):</strong> у всех 36 карточек статус прав внешнего использования <code>needs-verification</code>. У <strong>Limonhis</strong> охват 24 ч не равен уникальным пользователям; у <strong>BI Group</strong> визиты не доказывают причинность, продажи квартир или премиальный сегмент.
      </div>
      <div class="filter-bar">
        ${markets.map((m) => `<button class="pill-btn ${STATE.caseMarket === m ? "active" : ""}" data-cm="${m}">${marketLabel(m)}</button>`).join("")}
        <select id="case-ind" class="filter-select">
          <option value="all">Отрасль: все</option>
          ${industries.map((i) => `<option value="${escHtml(i)}" ${STATE.caseIndustry === i ? "selected" : ""}>${escHtml(i)}</option>`).join("")}
        </select>
        <select id="case-prod" class="filter-select">
          <option value="all">Продукт: все</option>
          ${products.map((pr) => `<option value="${escHtml(pr)}" ${STATE.caseProduct === pr ? "selected" : ""}>${escHtml(pr)}</option>`).join("")}
        </select>
        <input id="case-q" class="filter-input" type="search" value="${escHtml(STATE.caseQuery)}" placeholder="Поиск по клиенту или метрике…" />
      </div>
      <div class="grid-2">
        ${filtered.length ? filtered.map((c) => `
          <button class="card ${c.market === "KZ" ? "highlight" : ""}" data-slug="${escHtml(c.slug)}">
            <div class="card-title"><span>${escHtml(c.title.replace(/^Кейс\s+/i, ""))}</span><span class="card-arrow">→</span></div>
            <p class="card-desc">${escHtml(c.summary)}</p>
            <div class="card-meta">
              <span class="wd-badge solid">${escHtml(c.market)}</span>
              ${c.industry ? `<span class="wd-badge">${escHtml(c.industry)}</span>` : ""}
              ${c.year ? `<span class="wd-badge">${escHtml(String(c.year))}</span>` : ""}
              <span class="wd-badge gold">NDA: check</span>
            </div>
          </button>
        `).join("") : `<p class="muted-text">Нет кейсов по выбранным фильтрам.</p>`}
      </div>
    </div>
  `;

  stage.querySelectorAll("[data-cm]").forEach((b) => b.addEventListener("click", () => { STATE.caseMarket = b.dataset.cm; renderCases(stage); }));
  document.getElementById("case-ind")?.addEventListener("change", (e) => { STATE.caseIndustry = e.target.value; renderCases(stage); });
  document.getElementById("case-prod")?.addEventListener("change", (e) => { STATE.caseProduct = e.target.value; renderCases(stage); });
  document.getElementById("case-q")?.addEventListener("input", (e) => { STATE.caseQuery = e.target.value; renderCases(stage); });
}

// --- View 4: Process & Onboarding ---
function renderProcess(stage) {
  const ch01 = KB_MAP?.onboarding_ch01 || [];
  const timeline = KB_MAP?.sales_timeline || [];

  stage.innerHTML = `
    <div class="stage-inner">
      <div class="wd-kicker">Онбординг и операционный цикл</div>
      <h1 class="hero-title">ПРОЦЕСС <span class="wd-accent">И СТАРТ</span></h1>

      <section class="section-block" style="margin-top:20px;">
        <div class="section-head"><h2 class="section-title">Онбординг — Глава 01 (Компания и стандарты)</h2></div>
        <div class="grid-3">
          ${ch01.map((it) => {
            const st = PAGES_BY_SLUG.get(it.slug)?.status || "active";
            return `
              <button class="card highlight" data-slug="${escHtml(it.slug)}">
                <span class="step-num">${escHtml(it.step)}</span>
                <div class="card-title"><span>${escHtml(it.title)}</span><span class="card-arrow">→</span></div>
                <p class="card-desc">${escHtml(it.note)}</p>
                <div class="card-meta"><span class="wd-badge ${st === "active" ? "solid" : "gold"}">${escHtml(st)}</span></div>
              </button>
            `;
          }).join("")}
        </div>
      </section>

      <section class="section-block">
        <div class="section-head"><h2 class="section-title">Цикл продаж и операции — Главы 03 → 12</h2></div>
        <div class="timeline-grid">
          ${timeline.map((it) => `
            <button class="card" data-slug="${escHtml(it.slug)}">
              <span class="step-num">Глава ${escHtml(it.chapter)}</span>
              <div class="card-title"><span>${escHtml(it.title)}</span><span class="card-arrow">→</span></div>
              <p class="card-desc">${escHtml(it.note)}</p>
              <div class="card-meta"><span class="wd-badge gold">needs-verification</span></div>
            </button>
          `).join("")}
        </div>
      </section>
    </div>
  `;
}

// --- View 5: Guardrails & Full 118-Page Library ---
function renderLibrary(stage) {
  const gov = KB_MAP?.governance_pages || [];
  let list = STATE.libQuery ? searchBM25(STATE.libQuery, 120).map((h) => h.page) : KB.pages;
  list = list.filter((p) => {
    if (STATE.libCat !== "all" && p.category !== STATE.libCat) return false;
    if (STATE.libStatus !== "all" && p.status !== STATE.libStatus) return false;
    if (STATE.libMarket !== "all" && p.market !== STATE.libMarket) return false;
    return true;
  });

  stage.innerHTML = `
    <div class="stage-inner">
      <div class="wd-kicker">Контроль качества, противоречия и полный каталог</div>
      <h1 class="hero-title">ОГРАНИЧЕНИЯ <span class="wd-accent">И ВСЯ БАЗА</span></h1>

      <section class="section-block" style="margin-top:18px;">
        <div class="section-head"><h2 class="section-title">Обязательный контроль и реестры SSOT</h2></div>
        <div class="grid-2">
          ${gov.map((g, i) => `
            <button class="card ${i === 0 ? "highlight" : ""}" data-slug="${escHtml(g.slug)}">
              <div class="card-title"><span>${escHtml(g.title)}</span><span class="card-arrow">→</span></div>
              <p class="card-desc">${escHtml(g.note)}</p>
            </button>
          `).join("")}
        </div>
      </section>

      <section class="section-block">
        <div class="section-head"><h2 class="section-title">Все материалы базы (${list.length} из ${KB.page_count})</h2></div>
        <div class="filter-bar">
          ${["all", "sources", "concepts", "entities", "cases", "syntheses"].map((c) => `
            <button class="pill-btn ${STATE.libCat === c ? "active" : ""}" data-lc="${c}">${c === "all" ? "Все" : c}</button>
          `).join("")}
          <select id="lib-status" class="filter-select">
            <option value="all" ${STATE.libStatus === "all" ? "selected" : ""}>Статус: все</option>
            <option value="active" ${STATE.libStatus === "active" ? "selected" : ""}>active</option>
            <option value="needs-verification" ${STATE.libStatus === "needs-verification" ? "selected" : ""}>needs-verification</option>
          </select>
          <select id="lib-market" class="filter-select">
            <option value="all" ${STATE.libMarket === "all" ? "selected" : ""}>Рынок: все</option>
            ${["KZ", "UZ", "BY", "RU", "ALL"].map((m) => `<option value="${m}" ${STATE.libMarket === m ? "selected" : ""}>${m}</option>`).join("")}
          </select>
          <input id="lib-q" class="filter-input" type="search" value="${escHtml(STATE.libQuery)}" placeholder="Фильтр по названию или тексту…" />
        </div>
        <div class="compact-list">
          ${list.map((p) => `
            <button class="compact-row" data-slug="${escHtml(p.slug)}">
              <div class="compact-row-main">
                <span class="compact-row-title">${escHtml(p.title.replace(/^Источник:\s*/i, ""))}</span>
                <span class="compact-row-sub">${escHtml(p.summary)}</span>
              </div>
              <div class="compact-row-tags">
                ${p.market ? `<span class="wd-badge">${escHtml(p.market)}</span>` : ""}
                <span class="wd-badge ${p.status === "active" ? "solid" : "gold"}">${escHtml(p.status)}</span>
              </div>
            </button>
          `).join("")}
        </div>
      </section>
    </div>
  `;

  stage.querySelectorAll("[data-lc]").forEach((b) => b.addEventListener("click", () => { STATE.libCat = b.dataset.lc; renderLibrary(stage); }));
  document.getElementById("lib-status")?.addEventListener("change", (e) => { STATE.libStatus = e.target.value; renderLibrary(stage); });
  document.getElementById("lib-market")?.addEventListener("change", (e) => { STATE.libMarket = e.target.value; renderLibrary(stage); });
  document.getElementById("lib-q")?.addEventListener("input", (e) => { STATE.libQuery = e.target.value; renderLibrary(stage); });
}

// --- Local SVG Graph ---
function renderGraph(centerSlug) {
  const center = PAGES_BY_SLUG.get(centerSlug);
  if (!center) return;
  document.getElementById("graph-title").textContent = `Граф связей: ${center.title}`;
  const neighbors = [...new Set([...center.links, ...center.backlinks])].slice(0, 22);
  const w = 760, h = 440, cx = w / 2, cy = h / 2, r = Math.min(w, h) * 0.37;

  const nodes = [{ slug: center.slug, x: cx, y: cy, isCenter: true, status: center.status }];
  neighbors.forEach((slug, i) => {
    const angle = (2 * Math.PI * i) / Math.max(neighbors.length, 1);
    const p = PAGES_BY_SLUG.get(slug);
    nodes.push({ slug, x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle), isCenter: false, status: p?.status || "active" });
  });

  const lines = nodes.slice(1).map((n) => `<line x1="${cx}" y1="${cy}" x2="${n.x}" y2="${n.y}" stroke="var(--wd-line)" stroke-width="1.5"/>`).join("");
  const circles = nodes
    .map((n) => {
      const fill = n.isCenter ? "var(--wd-color-gold)" : n.status === "needs-verification" ? "var(--wd-color-ochre)" : "var(--wd-ink)";
      const rad = n.isCenter ? 14 : 7;
      const label = n.slug.length > 26 ? n.slug.slice(0, 25) + "…" : n.slug;
      return `<g class="graph-node" data-slug="${escHtml(n.slug)}" style="cursor:pointer">
        <circle cx="${n.x}" cy="${n.y}" r="${rad}" fill="${fill}" stroke="var(--wd-bg)" stroke-width="2"/>
        <text x="${n.x}" y="${n.y + rad + 14}" text-anchor="middle" fill="var(--wd-ink)" font-family="Manrope, Arial, sans-serif" font-weight="700" font-size="11">${escHtml(label)}</text>
      </g>`;
    })
    .join("");
  document.getElementById("graph-canvas-wrap").innerHTML = `<svg viewBox="0 0 ${w} ${h}">${lines}${circles}</svg>`;
}

// --- Built-in AI Agent ---
function getLlmCfg() {
  try { return JSON.parse(localStorage.getItem(LLM_CFG_KEY) || "null") || { provider: "local", model: "gemini-2.5-flash", key: "" }; }
  catch { return { provider: "local", model: "gemini-2.5-flash", key: "" }; }
}

function updateAgentBadge() {
  const cfg = getLlmCfg();
  const badge = document.getElementById("agent-mode-badge");
  if (cfg.provider === "gemini" && cfg.key) badge.textContent = `RAG · ${cfg.model || "Gemini"}`;
  else if (cfg.provider === "openai" && cfg.key) badge.textContent = `RAG · ${cfg.model || "OpenAI"}`;
  else badge.textContent = "Локальный BM25";
}

function appendChatMessage(role, html, sources = []) {
  const wrap = document.getElementById("chat-messages");
  const div = document.createElement("div");
  div.className = `msg ${role}`;
  let srcHtml = "";
  if (sources.length) {
    srcHtml = `<div class="msg-sources"><span>Источники:</span>` +
      sources.map((s) => `<a class="wikilink" href="#${encodeURIComponent(s.slug)}" data-slug="${escHtml(s.slug)}">${escHtml(s.slug)}</a>`).join("") +
      `</div>`;
  }
  div.innerHTML = `<div class="markdown-body">${html}</div>${srcHtml}`;
  wrap.appendChild(div);
  wrap.scrollTop = wrap.scrollHeight;
  return div;
}

async function callLlmRag(query, hits, cfg) {
  const context = hits
    .map((h, i) => {
      const p = h.page;
      const bodyTrim = p.body.length > 2600 ? p.body.slice(0, 2600) + "\n…[truncated]" : p.body;
      return `### [${i + 1}] [[${p.slug}]] (${p.title} | status=${p.status} | market=${p.market || "all"} | NDA=${p.external_usage_rights || "n/a"})\n${bodyTrim}`;
    })
    .join("\n\n");

  const systemPrompt = `Ты — встроенный AI-агент корпоративной базы знаний Wunder Digital KZ.
Правила:
1. Отвечай ТОЛЬКО на основе предоставленных чанков. Не выдумывай цифры и тарифы.
2. Всегда ссылайся на страницы в формате [[slug]].
3. Строго сохраняй все оговорки: needs-verification, Limonhis (охват 24 ч ≠ уникальные пользователи), BI Group (визиты ≠ продажи / причинность / премиум), права NDA не подтверждены.
4. Отвечай кратко и структурированно на русском языке.`;

  const userPrompt = `Вопрос: ${query}\n\nРелевантные чанки:\n\n${context}`;

  if (cfg.provider === "gemini") {
    const model = cfg.model || "gemini-2.5-flash";
    const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(cfg.key)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        system_instruction: { parts: [{ text: systemPrompt }] },
        contents: [{ role: "user", parts: [{ text: userPrompt }] }],
        generationConfig: { temperature: 0.2 },
      }),
    });
    if (!res.ok) throw new Error(`Gemini API ${res.status}`);
    const data = await res.json();
    return data.candidates?.[0]?.content?.parts?.[0]?.text || "Пустой ответ от Gemini.";
  }
  if (cfg.provider === "openai") {
    const model = cfg.model || "gpt-4o-mini";
    const res = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg.key}` },
      body: JSON.stringify({ model, temperature: 0.2, messages: [{ role: "system", content: systemPrompt }, { role: "user", content: userPrompt }] }),
    });
    if (!res.ok) throw new Error(`OpenAI API ${res.status}`);
    const data = await res.json();
    return data.choices?.[0]?.message?.content || "Пустой ответ от OpenAI.";
  }
  throw new Error("Неизвестный провайдер LLM");
}

async function handleQuery(query) {
  appendChatMessage("user", `<p>${escHtml(query)}</p>`);
  const hits = searchBM25(query, 6);
  if (!hits.length) {
    appendChatMessage("bot", renderMarkdown(`По запросу **«${query}»** совпадений не найдено. Откройте [[company-sales-book-handbook]] или [[open-contradictions-and-questions]].`));
    return;
  }

  const cfg = getLlmCfg();
  const topPages = hits.map((h) => h.page);

  if ((cfg.provider === "gemini" || cfg.provider === "openai") && cfg.key) {
    const pending = appendChatMessage("bot", `<p class="muted-text">Ищу по ${hits.length} чанкам и формирую ответ…</p>`);
    try {
      const answerMd = await callLlmRag(query, hits, cfg);
      pending.remove();
      appendChatMessage("bot", renderMarkdown(answerMd), topPages);
      return;
    } catch (err) {
      pending.remove();
      appendChatMessage("bot", `<p style="color:var(--wd-accent)">⚠ Ошибка LLM (${escHtml(err.message)}). Показываю локальный BM25:</p>`);
    }
  }

  const warnCount = topPages.filter((p) => p.status === "needs-verification").length;
  const lines = [`Найдено **${hits.length}** релевантных материалов${warnCount ? ` *(из них ${warnCount} — \`needs-verification\`)*` : ""}:`];
  for (const h of hits.slice(0, 4)) {
    const { heading, snippet } = extractBestSnippet(h.page, query);
    const flag = h.page.status === "needs-verification" ? " · `needs-verification`" : "";
    lines.push(`- **[[${h.page.slug}|${h.page.title.replace(/^Источник:\s*/i, "")}]]**${flag} — *${heading}*: ${snippet}`);
  }
  lines.push(`\n*Для генеративных ответов укажите ключ Gemini/OpenAI через «⚙ Агент».*`);
  appendChatMessage("bot", renderMarkdown(lines.join("\n")), topPages);
}

// --- Bootstrap ---
async function unlockWithPassword(password, saveSession) {
  const errEl = document.getElementById("gate-error");
  const btn = document.getElementById("unlock-btn");
  errEl.textContent = "";
  btn.disabled = true;
  btn.textContent = "Расшифровка…";
  try {
    const res = await fetch("./data/kb.enc.json?v=20261220-3", { cache: "no-store" });
    if (!res.ok) throw new Error("fetch failed");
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

    appendChatMessage("bot", renderMarkdown(`База знаний **Wunder Digital KZ** расшифрована (${KB.page_count} страниц). Задайте вопрос или выберите раздел в верхнем меню.`));
  } catch {
    errEl.textContent = "Неверный пароль или повреждённый файл базы знаний.";
    sessionStorage.removeItem(SESSION_KEY);
  } finally {
    btn.disabled = false;
    btn.textContent = "Открыть базу знаний →";
  }
}

async function init() {
  const savedTheme = localStorage.getItem(THEME_KEY) || "dark";
  document.body.setAttribute("data-wd-theme", savedTheme);

  try {
    const m = await (await fetch("./data/meta.json?v=20261220-3", { cache: "no-store" })).json();
    document.getElementById("gate-meta").textContent = `Страниц в зашифрованном пакете: ${m.page_count} · Сборка: ${m.built_at.slice(0, 10)}`;
    const statEl = document.getElementById("gate-stat-pages");
    if (statEl) statEl.textContent = String(m.page_count);
  } catch {
    document.getElementById("gate-meta").textContent = "AES-256-GCM · PBKDF2-SHA256";
  }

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

  // Unified click delegation
  document.addEventListener("click", (e) => {
    const viewEl = e.target.closest("[data-view]");
    if (viewEl) {
      e.preventDefault();
      let preset = null;
      if (viewEl.dataset.preset) { try { preset = JSON.parse(viewEl.dataset.preset); } catch {} }
      showView(viewEl.dataset.view, preset);
      return;
    }
    const slugEl = e.target.closest("[data-slug]");
    if (slugEl) {
      e.preventDefault();
      openPage(slugEl.dataset.slug);
      document.getElementById("graph-modal").classList.add("hidden");
      return;
    }
    if (e.target.matches("[data-close-modal]") || e.target.classList.contains("modal")) {
      document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
    }
  });

  document.getElementById("toggle-theme").addEventListener("click", () => {
    const next = (document.body.getAttribute("data-wd-theme") || "dark") === "dark" ? "light" : "dark";
    document.body.setAttribute("data-wd-theme", next);
    localStorage.setItem(THEME_KEY, next);
  });
  document.getElementById("toggle-agent")?.addEventListener("click", () => {
    document.getElementById("agent-panel")?.classList.toggle("open");
  });
  document.getElementById("lock-btn").addEventListener("click", () => {
    sessionStorage.removeItem(SESSION_KEY);
    location.reload();
  });

  // Settings modal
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
    localStorage.removeItem(LLM_CFG_KEY);
    updateAgentBadge();
    document.getElementById("settings-modal").classList.add("hidden");
  });

  // Chat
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
  document.getElementById("clear-chat").addEventListener("click", () => {
    document.getElementById("chat-messages").innerHTML = "";
  });
}

init();
