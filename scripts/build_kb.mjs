#!/usr/bin/env node
/**
 * Build & encrypt WUNDER OBSIDIAN wiki/ into data/kb.enc.json (AES-256-GCM + PBKDF2-SHA256).
 * Zero plaintext knowledge base content or passwords are ever committed to Git.
 *
 * Usage:
 *   KB_PASSWORD="your-strong-password" node scripts/build_kb.mjs [path-to-obsidian-wiki]
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const password = process.env.KB_PASSWORD;
if (!password || password.length < 6) {
  console.error("ERROR: Set KB_PASSWORD env variable (min 6 chars). Password is never saved in repo.");
  process.exit(1);
}

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const wikiDir = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.resolve(repoRoot, "..", "WUNDER OBSIDIAN", "wiki");
const kbMapPath = process.argv[3]
  ? path.resolve(process.argv[3])
  : path.resolve(repoRoot, "..", "bdm", "data", "kb-map.json");

if (!fs.existsSync(wikiDir)) {
  console.error(`ERROR: Wiki directory not found: ${wikiDir}`);
  process.exit(1);
}

function walkMd(dir, list = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkMd(full, list);
    else if (entry.name.endsWith(".md")) list.push(full);
  }
  return list;
}

function parseFrontmatter(raw) {
  if (!raw.startsWith("---\n") && !raw.startsWith("---\r\n")) {
    return { fm: {}, body: raw };
  }
  const match = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!match) return { fm: {}, body: raw };
  const fmText = match[1];
  const body = match[2];
  const fm = {};
  let curKey = null;
  for (const line of fmText.split(/\r?\n/)) {
    const listItem = line.match(/^\s*-\s+(.*)$/);
    if (listItem && curKey) {
      if (!Array.isArray(fm[curKey])) fm[curKey] = [];
      fm[curKey].push(listItem[1].trim().replace(/^["']|["']$/g, ""));
      continue;
    }
    const kv = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (kv) {
      curKey = kv[1];
      let val = kv[2].trim();
      if (val.startsWith("[") && val.endsWith("]")) {
        fm[curKey] = val
          .slice(1, -1)
          .split(",")
          .map((s) => s.trim().replace(/^["']|["']$/g, ""))
          .filter(Boolean);
      } else if (val === "") {
        fm[curKey] = [];
      } else {
        fm[curKey] = val.replace(/^["']|["']$/g, "");
      }
    }
  }
  return { fm, body };
}

function extractWikilinks(text) {
  const cleaned = text.replace(/<!--[\s\S]*?-->/g, "");
  const links = new Set();
  for (const m of cleaned.matchAll(/\[\[([^\]|#\\]+)/g)) {
    const target = m[1].trim();
    if (target && target !== "index" && target !== "wiki-links") links.add(target);
  }
  return [...links];
}

function extractSections(body) {
  const lines = body.split(/\r?\n/);
  const sections = [];
  let curHeading = "Обзор";
  let buf = [];
  for (const line of lines) {
    const hm = line.match(/^#{1,3}\s+(.+)$/);
    if (hm) {
      if (buf.length) {
        const text = buf.join("\n").trim();
        if (text) sections.push({ heading: curHeading, text });
      }
      curHeading = hm[1].trim();
      buf = [];
    } else {
      buf.push(line);
    }
  }
  if (buf.length) {
    const text = buf.join("\n").trim();
    if (text) sections.push({ heading: curHeading, text });
  }
  return sections;
}

const files = walkMd(wikiDir).sort();
const pages = [];
const backlinksMap = new Map();

for (const full of files) {
  const rel = path.relative(wikiDir, full).replace(/\\/g, "/");
  const slug = path.basename(full, ".md");
  if (slug === "index" || slug === "log") continue;

  const raw = fs.readFileSync(full, "utf8");
  const { fm, body } = parseFrontmatter(raw);
  const folder = rel.includes("/") ? rel.split("/")[0] : "root";
  const isCase = slug.startsWith("case-");
  const category = isCase ? "cases" : folder;
  const links = extractWikilinks(body);

  for (const target of links) {
    if (!backlinksMap.has(target)) backlinksMap.set(target, new Set());
    backlinksMap.get(target).add(slug);
  }

  const h1Match = body.match(/^#\s+(.+)$/m);
  const title = fm.title || (h1Match ? h1Match[1].trim() : slug);

  pages.push({
    slug,
    path: `wiki/${rel}`,
    category,
    type: fm.type || (isCase ? "case" : folder.replace(/s$/, "")),
    title,
    summary: fm.summary || "",
    status: fm.status || "active",
    tags: Array.isArray(fm.tags) ? fm.tags : [],
    market: (fm.market || "").toUpperCase(),
    industry: fm.industry || "",
    product: fm.product || "",
    year: fm.year || "",
    external_usage_rights: fm.external_usage_rights || "",
    commit_sha: fm.commit_sha || "",
    source_url: fm.source_url || "",
    updated: fm.updated || "",
    links,
    sections: extractSections(body),
    body: body.trim(),
  });
}

// Attach backlinks
const validSlugs = new Set(pages.map((p) => p.slug));
for (const p of pages) {
  p.links = p.links.filter((l) => validSlugs.has(l));
  p.backlinks = [...(backlinksMap.get(p.slug) || [])].filter((l) => validSlugs.has(l)).sort();
}

const kbMap = fs.existsSync(kbMapPath)
  ? JSON.parse(fs.readFileSync(kbMapPath, "utf8"))
  : null;

const payload = {
  version: "2.0",
  edition: kbMap?.edition || "Wunder Digital KZ",
  built_at: new Date().toISOString(),
  page_count: pages.length,
  kb_map: kbMap,
  pages,
};

// Encrypt with PBKDF2-SHA256 (250,000 iterations) + AES-256-GCM (Web Crypto compatible)
const ITERATIONS = 250000;
const salt = crypto.randomBytes(16);
const iv = crypto.randomBytes(12);
const key = crypto.pbkdf2Sync(password, salt, ITERATIONS, 32, "sha256");
const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
const plaintext = Buffer.from(JSON.stringify(payload), "utf8");
const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
const authTag = cipher.getAuthTag();
// Web Crypto AES-GCM expects ciphertext + 16-byte authTag concatenated
const combined = Buffer.concat([encrypted, authTag]);

const outDir = path.join(repoRoot, "data");
fs.mkdirSync(outDir, { recursive: true });

fs.writeFileSync(
  path.join(outDir, "kb.enc.json"),
  JSON.stringify({
    alg: "AES-256-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: ITERATIONS,
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    ciphertext: combined.toString("base64"),
  })
);

fs.writeFileSync(
  path.join(outDir, "meta.json"),
  JSON.stringify(
    {
      version: "1.0",
      built_at: payload.built_at,
      page_count: pages.length,
      encrypted: true,
    },
    null,
    2
  ) + "\n"
);

console.log(`Encrypted ${pages.length} wiki pages -> data/kb.enc.json (${(combined.length / 1024).toFixed(1)} KB)`);
