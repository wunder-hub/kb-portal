# Wunder Digital — Knowledge Base Portal (`wunder-hub/kb-portal`)

Защищённый паролем HTML-портал корпоративной базы знаний Wunder Digital (сборка поверх `wunder-hub/obsidian`) со встроенным агентом поиска (BM25 + опциональный RAG-чат с LLM через BYOK).

## Безопасность

- Вся база знаний (`118` страниц) перед публикацией шифруется локально алгоритмом **AES-256-GCM** с выводом ключа через **PBKDF2-SHA256 (250 000 итераций)** и хранится только в зашифрованном виде (`data/kb.enc.json`).
- Пароль **не хранится** в репозитории и истории Git. Расшифровка происходит локально в браузере сотрудника через Web Crypto API.
- API-ключ LLM (Gemini / OpenAI) для расширенного RAG-чата вводится пользователем в настройках браузера (`localStorage`) и никогда не попадает в репозиторий.

## Обновление базы знаний или смена пароля

Из корня этого репозитория (при наличии соседней папки `../WUNDER OBSIDIAN/wiki`):

```bash
KB_PASSWORD="ваш-новый-пароль" node scripts/build_kb.mjs
git add data/kb.enc.json data/meta.json
git commit -m "data: rebuild encrypted knowledge base"
git push origin main
```

После `git push` GitHub Pages автоматически обновит портал.
