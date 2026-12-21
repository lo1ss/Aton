# Aton v2

Запуск локально: `npm install && node server.js` -> http://localhost:3000 (Node 18+).
ИИ (ystonAI): `ANTHROPIC_API_KEY=sk-ant-... node server.js`.

## Обновить на Render
1. Замените в репозитории файлы `server.js`, `index.html`, `package.json`, `render.yaml`, `README.md` и сделайте push.
2. Render пересоберёт сервис (теперь `npm install`, нужен для push).
3. В Render -> Environment добавьте переменные (все необязательные):
   - `VAPID_SUBJECT` = `mailto:ваша@почта.com` (для push)
   - `GOOGLE_CLIENT_ID`, `APPLE_CLIENT_ID` (для входа через Google и Apple, см. ниже)
4. Диск (`/var/data`) нужен: там база, загрузки, ключи push (`vapid.json`) и секреты 2FA (`sec.json`).
   Без диска после каждого перезапуска всё сотрётся, а push-ключи сменятся и подписки перестанут работать.
   Можно вместо файла задать `VAPID_PUBLIC` и `VAPID_PRIVATE` (создайте командой `npx web-push generate-vapid-keys`).

## Двухэтапная проверка (2FA)
Настройки -> 2FA -> «Начать». Ключ добавляется в Google Authenticator, Authy, 1Password и т. п. («Ввести ключ вручную», по времени).
Потом нужно ввести 6-значный код, чтобы включить. После этого при входе по телефону и паролю просят код.
Секрет хранится на сервере в `sec.json` и клиентам не отдаётся. Отключить можно кодом из приложения.
Если потеряли телефон с приложением, отключить 2FA можно только вручную на сервере: удалите запись пользователя из `sec.json` (`tfa`).

## Push-уведомления
Настройки -> Уведомления -> «Разрешить системные уведомления».
- Android и компьютер: работает в браузере.
- iPhone (iOS 16.4+): только если добавить сайт на экран «Домой» (Поделиться -> На экран «Домой») и открыть оттуда.
Приходят: новые сообщения, входящие звонки. «Скрывать текст» в настройках прячет текст сообщения в push.

## Вход через Google
1. console.cloud.google.com -> APIs & Services -> Credentials -> Create credentials -> OAuth client ID -> Web application.
2. Authorized JavaScript origins: `https://ВАШ-САЙТ.onrender.com` (и свой домен, если есть).
3. Скопируйте Client ID в переменную `GOOGLE_CLIENT_ID` на Render.

## Вход через Apple
Нужен платный аккаунт Apple Developer.
1. developer.apple.com -> Identifiers -> создайте Services ID (это и есть `APPLE_CLIENT_ID`), включите Sign in with Apple.
2. Configure: домен `ВАШ-САЙТ.onrender.com`, Return URL `https://ВАШ-САЙТ.onrender.com/`.
3. Apple попросит файл проверки домена. Положите его в корень репозитория под именем `apple-developer-domain-association.txt`,
   сервер отдаёт его по `/.well-known/apple-developer-domain-association.txt`.
4. Укажите `APPLE_CLIENT_ID` на Render.
Кнопки Google и Apple появляются на экране входа только если заданы эти переменные.

## Ограничения
Это прототип. Пароль, 2FA и вход через Google/Apple проверяет сервер, но прав доступа к чатам по сессиям нет:
любой клиент может читать и писать базу (кроме паролей, секретов 2FA и push). Для серьёзного использования нужна
авторизация каждого запроса, шифрование и проверка прав на сервере.
