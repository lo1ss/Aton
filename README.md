# Aton

Запуск локально: `node server.js` -> http://localhost:3000 (Node 18+).
ИИ (ystonAI): `ANTHROPIC_API_KEY=sk-ant-... node server.js`.

## Выложить в интернет (Render)
1. Залей эту папку в репозиторий на GitHub.
2. render.com -> New -> Blueprint -> выбери репозиторий (подхватит render.yaml).
3. Укажи ANTHROPIC_API_KEY (можно пропустить, тогда без ИИ).
4. Готово: ссылка вида https://aton.onrender.com с HTTPS, звонки и микрофон работают.

Диск в render.yaml платный (starter) и нужен, чтобы чаты не пропадали при перезапуске.
Бесплатный тариф без диска стирает данные: тогда убери блок disk и plan: starter -> free.
