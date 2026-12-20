// Wunder Digital — Encrypted Knowledge Base Portal & Built-in AI Search Agent
const SESSION_KEY = "wunder_kb_pw_session";
const LLM_CFG_KEY = "wunder_kb_llm_cfg";
const THEME_KEY = "wunder_kb_wd_theme_v2";

let KB = null;
let PAGES_BY_SLUG = new Map();
let CURRENT_SLUG = null;
let CURRENT_CAT = "all";
let BM25_INDEX = null;

// --- Synonym / domain expansion for RU + EN search ---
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
  const raw = (text || "")
    .toLowerCase()
    .replace(/ё/g, "е")
    .match(/[a-zа-я0-9%+-]{2,}/g);
  if (!raw) return [];
  const out = [];
  for (const t of raw) {
    // Light Russian suffix trim for recall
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
    const titleTokens = tokenize(`${p.title} ${p.slug} ${p.product} ${p.market} ${p.tags.join(" ")}`);
    const bodyTokens = tokenize(`${p.summary} ${p.body}`);
    const tf = new Map();
    for (const t of titleTokens) tf.set(t, (tf.get(t) || 0) + 3);
    for (const t of bodyTokens) tf.set(t, (tf.get(t) || 0) + 1);
    return { slug: p.slug, len: titleTokens.length * 3 + bodyTokens.length, tf };
  });
  const N = docs.length;
  const avgdl = docs.reduce((s, d) => s + d.len, 0) / Math.max(N, 1);
  const df = new Map();
  for (const d of docs) {
    for (const term of d.tf.keys()) df.set(term, (df.get(term) || 0) + 1);
  }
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
  return { heading: best.heading, snippet: clean.length > 340 ? clean.slice(0, 340) + "…" : clean };
}

// --- Web Crypto AES-256-GCM Decryption ---
function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function decryptKB(encJson, password) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: b64ToBytes(encJson.salt), iterations: encJson.iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64ToBytes(encJson.iv) },
    aesKey,
    b64ToBytes(encJson.ciphertext)
  );
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

// --- Lightweight Safe Markdown Renderer with [[wiki-links]] ---
function escHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function renderInline(text) {
  let s = escHtml(text);
  // Inline code
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  // [[slug|label]] or [[slug]]
  s = s.replace(/\[\[([^\]|#\\]+)(?:\\?\|([^\]]+))?\]\]/g, (_, slug, label) => {
    const target = slug.trim();
    const disp = (label || target).trim();
    if (PAGES_BY_SLUG.has(target)) {
      return `<a class="wikilink" href="#${encodeURIComponent(target)}" data-slug="${escHtml(target)}">${disp}</a>`;
    }
    return `<code>${disp}</code>`;
  });
  // External markdown links [text](url)
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1 ↗</a>');
  // Bold & italic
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

  const flushList = () => {
    if (inList) { out.push(`</${listTag}>`); inList = false; }
  };
  const flushTable = () => {
    if (!inTable) return;
    const head = tableRows[0] || [];
    const body = tableRows.slice(2);
    let html = '<div class="table-scroll"><table><thead><tr>' + head.map((c) => `<th>${renderInline(c)}</th>`).join("") + "</tr></thead><tbody>";
    for (const r of body) {
      html += "<tr>" + r.map((c) => `<td>${renderInline(c)}</td>`).join("") + "</tr>";
    }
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
    } else {
      flushTable();
    }

    const hm = line.match(/^(#{1,4})\s+(.+)$/);
    if (hm) {
      flushList();
      const lvl = hm[1].length;
      out.push(`<h${lvl}>${renderInline(hm[2])}</h${lvl}>`);
      continue;
    }

    if (line.trim().startsWith(">")) {
      flushList();
      out.push(`<blockquote>${renderInline(line.replace(/^>\s?/, ""))}</blockquote>`);
      continue;
    }

    const ulm = line.match(/^\s*[-*]\s+(.+)$/);
    const olm = line.match(/^\s*\d+\.\s+(.+)$/);
    if (ulm || olm) {
      const wantTag = ulm ? "ul" : "ol";
      if (!inList || listTag !== wantTag) {
        flushList();
        listTag = wantTag;
        out.push(`<${listTag}>`);
        inList = true;
      }
      out.push(`<li>${renderInline((ulm || olm)[1])}</li>`);
      continue;
    } else {
      flushList();
    }

    if (line.trim() === "" || line.trim() === "---") {
      if (line.trim() === "---") out.push("<hr/>");
      continue;
    }

    out.push(`<p>${renderInline(line)}</p>`);
  }
  flushList();
  flushTable();
  return out.join("\n");
}

// --- UI Rendering ---
function renderPageList() {
  const q = document.getElementById("global-search").value.trim();
  const statusF = document.getElementById("filter-status").value;
  const marketF = document.getElementById("filter-market").value;

  let list = KB.pages;
  if (q) {
    const hits = searchBM25(q, 50);
    list = hits.map((h) => h.page);
  }
  list = list.filter((p) => {
    if (CURRENT_CAT !== "all" && p.category !== CURRENT_CAT) return false;
    if (statusF !== "all" && p.status !== statusF) return false;
    if (marketF !== "all" && p.market !== marketF) return false;
    return true;
  });

  const el = document.getElementById("page-list");
  const countEl = document.getElementById("list-count");
  if (countEl) countEl.textContent = `Показано: ${list.length}`;
  if (!list.length) {
    el.innerHTML = `<div style="padding:16px;color:var(--wd-muted);font-size:13px;">Ничего не найдено по фильтрам.</div>`;
    return;
  }
  el.innerHTML = list
    .map((p) => {
      const active = p.slug === CURRENT_SLUG ? "active" : "";
      const m = p.market ? `<span>· ${escHtml(p.market)}</span>` : "";
      return `<button class="page-item ${active}" data-slug="${escHtml(p.slug)}">
        <div class="page-item-title">
          <span class="status-dot ${escHtml(p.status)}"></span>
          <span>${escHtml(p.title.replace(/^Источник:\s*/i, ""))}</span>
        </div>
        <div class="page-item-sub"><span>${escHtml(p.category)}</span>${m}</div>
      </button>`;
    })
    .join("");
}

function openPage(slug) {
  const p = PAGES_BY_SLUG.get(slug);
  if (!p) return;
  CURRENT_SLUG = slug;
  location.hash = encodeURIComponent(slug);

  const kickerEl = document.getElementById("reader-kicker");
  if (kickerEl) kickerEl.textContent = `${p.category} · ${p.path}`;

  const metaEl = document.getElementById("reader-meta");
  const badges = [
    `<span class="wd-badge ${p.status === "active" ? "solid" : "gold"}">${escHtml(p.status)}</span>`,
    `<span class="wd-badge">${escHtml(p.category)}</span>`,
  ];
  if (p.market) badges.push(`<span class="wd-badge">${escHtml(p.market)}</span>`);
  if (p.year) badges.push(`<span class="wd-badge">${escHtml(String(p.year))}</span>`);
  if (p.external_usage_rights) badges.push(`<span class="wd-badge gold">NDA: ${escHtml(p.external_usage_rights)}</span>`);
  if (p.updated) badges.push(`<span class="wd-badge">обн. ${escHtml(p.updated)}</span>`);
  if (p.source_url) badges.push(`<a class="wd-link" href="${escHtml(p.source_url)}" target="_blank" rel="noopener"><span>GitHub SSOT</span><span class="wd-arrow">→</span></a>`);
  metaEl.innerHTML = badges.join("");

  const warnEl = document.getElementById("reader-warning");
  if (p.status === "needs-verification" || p.external_usage_rights === "needs-verification") {
    warnEl.classList.remove("hidden");
    warnEl.innerHTML = p.category === "cases"
      ? `⚠ <strong>Права внешнего использования / NDA требуют проверки.</strong> Перед отправкой клиенту сверьте оговорки в разделе <em>Contradictions &amp; Open Questions</em>.`
      : `⚠ <strong>Статус <code>needs-verification</code>:</strong> часть сведений требует подтверждения владельца; см. раздел противоречий и <a class="wikilink" href="#open-contradictions-and-questions" data-slug="open-contradictions-and-questions">матрицу открытых вопросов</a>.`;
  } else {
    warnEl.classList.add("hidden");
  }

  document.getElementById("reader-content").innerHTML = renderMarkdown(p.body);

  const linksEl = document.getElementById("reader-links");
  const outHtml = p.links.length
    ? p.links.map((s) => `<a class="wikilink" href="#${encodeURIComponent(s)}" data-slug="${escHtml(s)}">${escHtml(s)}</a>`).join("")
    : `<span class="muted-text">Нет исходящих связей</span>`;
  const inHtml = p.backlinks.length
    ? p.backlinks.map((s) => `<a class="wikilink" href="#${encodeURIComponent(s)}" data-slug="${escHtml(s)}">${escHtml(s)}</a>`).join("")
    : `<span class="muted-text">Нет входящих связей</span>`;
  linksEl.innerHTML = `
    <div class="link-box"><h4>Ссылается на (${p.links.length})</h4><div class="link-chips">${outHtml}</div></div>
    <div class="link-box"><h4>Ссылки на эту страницу (${p.backlinks.length})</h4><div class="link-chips">${inHtml}</div></div>
  `;

  document.getElementById("reader").scrollTop = 0;
  renderPageList();
}

// --- Interactive Local SVG Graph ---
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

  const wrap = document.getElementById("graph-canvas-wrap");
  wrap.innerHTML = `<svg viewBox="0 0 ${w} ${h}">${lines}${circles}</svg>`;
}

// --- Built-in AI Search Agent (Local BM25 + BYOK Gemini/OpenAI RAG) ---
function getLlmCfg() {
  try {
    return JSON.parse(localStorage.getItem(LLM_CFG_KEY) || "null") || { provider: "local", model: "gemini-2.5-flash", key: "" };
  } catch {
    return { provider: "local", model: "gemini-2.5-flash", key: "" };
  }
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

  const systemPrompt = `Ты — встроенный AI-агент корпоративной базы знаний Wunder Digital.
Правила:
1. Отвечай ТОЛЬКО на основе предоставленных чанков базы знаний. Не выдумывай цифры, тарифы или факты.
2. Всегда ссылайся на страницы в формате [[slug]].
3. Строго сохраняй все оговорки: если данные имеют статус needs-verification, предупреди об этом; у Limonhis охват за 24 ч не равен уникальным пользователям; у BI Group визиты не доказывают причинность, продажи квартир или премиальный сегмент; права внешнего использования кейсов (NDA) не подтверждены.
4. Отвечай структурированно и кратко на русском языке.`;

  const userPrompt = `Вопрос сотрудника: ${query}\n\nРелевантные чанки базы знаний:\n\n${context}`;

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
    if (!res.ok) throw new Error(`Gemini API ${res.status}: ${(await res.text()).slice(0, 180)}`);
    const data = await res.json();
    return data.candidates?.[0]?.content?.parts?.[0]?.text || "Пустой ответ от Gemini.";
  }

  if (cfg.provider === "openai") {
    const model = cfg.model || "gpt-4o-mini";
    const res = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${cfg.key}` },
      body: JSON.stringify({
        model,
        temperature: 0.2,
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: userPrompt },
        ],
      }),
    });
    if (!res.ok) throw new Error(`OpenAI API ${res.status}: ${(await res.text()).slice(0, 180)}`);
    const data = await res.json();
    return data.choices?.[0]?.message?.content || "Пустой ответ от OpenAI.";
  }

  throw new Error("Неизвестный провайдер LLM");
}

async function handleQuery(query) {
  appendChatMessage("user", `<p>${escHtml(query)}</p>`);
  const hits = searchBM25(query, 6);
  if (!hits.length) {
    appendChatMessage("bot", `<p>По запросу <strong>«${escHtml(query)}»</strong> точных совпадений не найдено. Попробуйте переформулировать или открыть [[company-sales-book-handbook]] / [[open-contradictions-and-questions]].</p>`);
    return;
  }

  const cfg = getLlmCfg();
  const topPages = hits.map((h) => h.page);

  if ((cfg.provider === "gemini" || cfg.provider === "openai") && cfg.key) {
    const pending = appendChatMessage("bot", `<p class="muted-text">Ищу по ${hits.length} релевантным чанкам и формирую ответ…</p>`);
    try {
      const answerMd = await callLlmRag(query, hits, cfg);
      pending.remove();
      appendChatMessage("bot", renderMarkdown(answerMd), topPages);
      return;
    } catch (err) {
      pending.remove();
      appendChatMessage("bot", `<p style="color:var(--amber)">⚠ Ошибка LLM (${escHtml(err.message)}). Показываю результаты локального BM25-агента:</p>`);
    }
  }

  // Local BM25 grounded synthesis
  const warnCount = topPages.filter((p) => p.status === "needs-verification").length;
  const lines = [];
  lines.push(`Найдено **${hits.length}** релевантных чанков${warnCount ? ` *(из них ${warnCount} со статусом \`needs-verification\`)*` : ""}:`);
  for (const h of hits.slice(0, 4)) {
    const { heading, snippet } = extractBestSnippet(h.page, query);
    const flag = h.page.status === "needs-verification" ? " ⚠ `needs-verification`" : "";
    lines.push(`- **[[${h.page.slug}|${h.page.title.replace(/^Источник:\s*/i, "")}]]**${flag} — *${heading}*: ${snippet}`);
  }
  lines.push(`\n*Для генеративных RAG-ответов подключите свой ключ Gemini/OpenAI через «⚙ Агент».*`);
  appendChatMessage("bot", renderMarkdown(lines.join("\n")), topPages);
}

// --- Bootstrap & Events ---
async function unlockWithPassword(password, saveSession) {
  const errEl = document.getElementById("gate-error");
  const btn = document.getElementById("unlock-btn");
  errEl.textContent = "";
  btn.disabled = true;
  btn.textContent = "Расшифровка…";
  try {
    const res = await fetch("./data/kb.enc.json", { cache: "no-store" });
    if (!res.ok) throw new Error("Не удалось загрузить data/kb.enc.json");
    const encJson = await res.json();
    KB = await decryptKB(encJson, password);
    PAGES_BY_SLUG = new Map(KB.pages.map((p) => [p.slug, p]));
    BM25_INDEX = buildBM25(KB.pages);

    if (saveSession) sessionStorage.setItem(SESSION_KEY, password);
    else sessionStorage.removeItem(SESSION_KEY);

    document.getElementById("gate").classList.add("hidden");
    document.getElementById("app").classList.remove("hidden");
    document.getElementById("stats-pill").textContent = `${KB.page_count} страниц`;
    updateAgentBadge();

    const hashSlug = decodeURIComponent(location.hash.replace(/^#/, ""));
    const startSlug = PAGES_BY_SLUG.has(hashSlug)
      ? hashSlug
      : PAGES_BY_SLUG.has("company-sales-book-handbook")
      ? "company-sales-book-handbook"
      : KB.pages[0]?.slug;
    if (startSlug) openPage(startSlug);

    appendChatMessage(
      "bot",
      renderMarkdown(`База знаний **Wunder Digital** расшифрована (${KB.page_count} страниц). Задайте вопрос или выберите быстрый запрос выше — я найду точные чанки, цитаты и проверю оговорки.`)
    );
  } catch (e) {
    errEl.textContent = "Неверный пароль или повреждённый файл базы знаний.";
    sessionStorage.removeItem(SESSION_KEY);
  } finally {
    btn.disabled = false;
    btn.textContent = "Открыть базу знаний →";
  }
}

async function init() {
  // Theme (default: Wunder Dark #121211 + Gold #FFC43F; toggleable to Light Paper #F2EEE5)
  const savedTheme = localStorage.getItem(THEME_KEY) || "dark";
  document.body.setAttribute("data-wd-theme", savedTheme);

  // Public meta
  try {
    const m = await (await fetch("./data/meta.json", { cache: "no-store" })).json();
    document.getElementById("gate-meta").textContent = `Страниц в зашифрованном пакете: ${m.page_count} · Сборка: ${m.built_at.slice(0, 10)}`;
    const statEl = document.getElementById("gate-stat-pages");
    if (statEl) statEl.textContent = String(m.page_count);
  } catch {
    document.getElementById("gate-meta").textContent = "AES-256-GCM · PBKDF2-SHA256";
  }

  // Gate handlers
  document.getElementById("toggle-pw").addEventListener("click", (e) => {
    const inp = document.getElementById("password-input");
    const isPw = inp.type === "password";
    inp.type = isPw ? "text" : "password";
    e.currentTarget.textContent = isPw ? "Скрыть" : "Показать";
  });

  document.getElementById("unlock-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const pw = document.getElementById("password-input").value;
    const rem = document.getElementById("remember-session").checked;
    unlockWithPassword(pw, rem);
  });

  // Auto-unlock if session password exists
  const savedPw = sessionStorage.getItem(SESSION_KEY);
  if (savedPw) unlockWithPassword(savedPw, true);

  // Global click delegation for page items & wikilinks & graph nodes
  document.addEventListener("click", (e) => {
    const link = e.target.closest("[data-slug]");
    if (link) {
      e.preventDefault();
      openPage(link.dataset.slug);
      document.getElementById("graph-modal").classList.add("hidden");
      document.getElementById("sidebar")?.classList.remove("open");
    }
    if (e.target.matches("[data-close-modal]") || e.target.classList.contains("modal")) {
      document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
    }
  });

  // Mobile drawers
  document.getElementById("toggle-sidebar")?.addEventListener("click", () => {
    document.getElementById("sidebar")?.classList.toggle("open");
    document.getElementById("agent-panel")?.classList.remove("open");
  });
  document.getElementById("toggle-agent")?.addEventListener("click", () => {
    document.getElementById("agent-panel")?.classList.toggle("open");
    document.getElementById("sidebar")?.classList.remove("open");
  });

  // Category tabs & filters
  document.getElementById("cat-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".cat-tab");
    if (!btn) return;
    document.querySelectorAll(".cat-tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    CURRENT_CAT = btn.dataset.cat;
    renderPageList();
  });
  document.getElementById("global-search").addEventListener("input", renderPageList);
  document.getElementById("filter-status").addEventListener("change", renderPageList);
  document.getElementById("filter-market").addEventListener("change", renderPageList);

  // Cmd+K shortcut
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      document.getElementById("global-search").focus();
    }
  });

  // Topbar buttons
  document.getElementById("open-contradictions").addEventListener("click", () => openPage("open-contradictions-and-questions"));
  document.getElementById("open-graph").addEventListener("click", () => {
    if (!CURRENT_SLUG) return;
    renderGraph(CURRENT_SLUG);
    document.getElementById("graph-modal").classList.remove("hidden");
  });
  document.getElementById("toggle-theme").addEventListener("click", () => {
    const cur = document.body.getAttribute("data-wd-theme") || "light";
    const next = cur === "dark" ? "light" : "dark";
    document.body.setAttribute("data-wd-theme", next);
    localStorage.setItem(THEME_KEY, next);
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
    const cfg = {
      provider: document.getElementById("llm-provider").value,
      model: document.getElementById("llm-model").value.trim(),
      key: document.getElementById("llm-key").value.trim(),
    };
    localStorage.setItem(LLM_CFG_KEY, JSON.stringify(cfg));
    updateAgentBadge();
    document.getElementById("settings-modal").classList.add("hidden");
  });
  document.getElementById("reset-settings").addEventListener("click", () => {
    localStorage.removeItem(LLM_CFG_KEY);
    updateAgentBadge();
    document.getElementById("settings-modal").classList.add("hidden");
  });

  // Chat form & quick prompts
  document.getElementById("chat-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("chat-input");
    const q = inp.value.trim();
    if (!q) return;
    inp.value = "";
    handleQuery(q);
  });
  document.getElementById("chat-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      document.getElementById("chat-form").requestSubmit();
    }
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
