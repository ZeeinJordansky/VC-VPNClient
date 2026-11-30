# start.md — установка, сборка и запуск VC — VPNClient

Что это за проект и как он устроен — в [README.md](README.md).

## Поддерживаемая среда

- Запуск: Windows 10 или 11, 64-бит (x86_64).
- Сборка: Windows (MSVC) — основной способ, им же собирает CI. Кросс-сборка с Linux через `x86_64-pc-windows-gnu` (MinGW) тоже проверена.
- Для разработки и тестов логики подходит Linux. Windows-функции там отключены.
- Для сборки и тестирования TypeScript-пакета `vclient-web`: Node.js 18.18+ и npm 9+. Для обычного запуска требуется Node.js 18.18+ и работающий VC на том же компьютере.

## Быстрый старт для пользователя (без сборки)

1. Откройте страницу [Releases](../../releases) репозитория.
2. Скачайте `VC-VPNClient-<версия>-windows-x64.zip` и распакуйте в отдельную папку. В архив входят `VC.exe`, `vclient.exe`, `VCupdater.exe`, `VCuninstall.exe`, папка `core\` с Xray и `wintun.dll`, а также лицензии.
   Отдельный `VC.exe` из релиза тоже работает: при первом запуске нажмите «Скачать Xray» на главной странице.
   sing-box и mihomo в архив не входят — их можно скачать в «Настройках» → «Ядро».
3. Запустите `VC.exe`. Если SmartScreen предупредит о неизвестном издателе, нажмите «Подробнее» → «Выполнить в любом случае» (файл не подписан).
4. Добавьте сервер: скопируйте ссылку (`vless://…`, `vmess://…`, `trojan://…`, `ss://…`, `hysteria2://…`, `tuic://…`, `wireguard://…` и другие — полный список в README) и на странице «Серверы» нажмите «Вставить из буфера» или Ctrl+V. Для подписки вставьте её адрес на странице «Подписки». Также сервер или адрес подписки можно импортировать QR-кодом через браузерную веб-панель.
5. На главной странице выберите режим («Прокси» или «Весь трафик») и нажмите большую кнопку.
6. Чтобы хранить данные и журналы, например, на диске D: откройте «Настройки» → «Хранение данных» → «Изменить папку…».

Режиму «Весь трафик» нужны права администратора. VC предложит перезапуститься с ними кнопкой «Перезапустить от имени администратора».

В «Настройках» → «Внешний вид» можно выбрать тёмную или светлую тему, один из готовых акцентов или собственный RGB-цвет, а также масштаб интерфейса от 85% до 125%. Собственная рамка окна использует элементы управления в стиле Windows.

## Prerequisites для сборки

- Актуальный Rust stable (нужны edition 2024 и let-chains, то есть Rust 1.88 или новее). Проверено на `rustc 1.100.1`. Установка: <https://rustup.rs>.
- Windows: Visual Studio Build Tools с компонентом «Desktop development with C++» (MSVC и Windows SDK).
- Кросс-сборка на Linux: `rustup target add x86_64-pc-windows-gnu` и пакет `mingw-w64` (например, `sudo apt-get install mingw-w64`).
- Git.

## Получение проекта

```bash
git clone https://github.com/ZeeinJordansky/VC-VPNClient.git
cd VC-VPNClient
```

Зависимости Cargo скачиваются автоматически при первой сборке. Версии зафиксированы в `Cargo.lock`.

## Сборка

Windows (PowerShell или cmd):

```powershell
cargo build --release
```

Результат: `target\release\VC.exe`, `vclient.exe`, `VCupdater.exe` и `VCuninstall.exe`. Рантайм MSVC встроен статически (`.cargo/config.toml`, `+crt-static`), иконка и сведения о файле встраиваются через `build.rs`.

Кросс-сборка на Linux:

```bash
cargo build --release --target x86_64-pc-windows-gnu
```

Результат: `target/x86_64-pc-windows-gnu/release/VC.exe`.

## Запуск

- Из собранного файла: `target\release\VC.exe`.
- Для разработки: `cargo run`.

Ядра ищутся в таком порядке (первое найденное):

| Ядро | 1. Папка данных (кнопка «Скачать») | 2. Рядом с VC.exe | 3. |
|---|---|---|---|
| Xray | `<папка данных>\core\xray.exe` | `<папка с VC.exe>\core\xray.exe` | `<папка с VC.exe>\xray.exe` |
| sing-box | `<папка данных>\core\sing-box\sing-box.exe` | `<папка с VC.exe>\core\sing-box\sing-box.exe` | — |
| mihomo | `<папка данных>\core\mihomo\mihomo.exe` | `<папка с VC.exe>\core\mihomo\mihomo.exe` | — |

Для режима «Весь трафик» с Xray рядом с `xray.exe` должен лежать `wintun.dll`. Он есть в официальном архиве `Xray-windows-64.zip`, и VC скачивает его вместе с ядром. sing-box и mihomo создают TUN-адаптер сами.

С GitHub скачиваются: Xray — `Xray-windows-64.zip`; sing-box — `sing-box-<версия>-windows-amd64.zip`; mihomo — `mihomo-windows-amd64-compatible-<версия>.zip` (сборка, совместимая со всеми x64-процессорами).

Признак успешного старта: открывается окно «VC — VPNClient», в журнале (`logs\vc.log`) появляется строка с версией VC и путём к папке данных.

### Консольные утилиты

Запускайте команды из папки, где лежат EXE:

```powershell
.\vclient.exe web
.\vclient.exe web off
```

Первая команда включает локальную веб-панель и открывает браузер; если VC ещё не запущен, она запускает его. Вторая отключает управление через браузер. Панель доступна только на этом компьютере по `127.0.0.1`.

- `VCupdater.exe`: вручную проверяет последний GitHub Release, скачивает `VC.exe`, сверяет SHA-256 и устанавливает обновление после закрытия VC.
- `VCuninstall.exe`: удаляет программу, сохраняя пользовательские данные. Для удаления также настроек, серверов и подписок запустите `VCuninstall.exe --remove-data` и в консоли введите `DELETE`.
- `--elevated`: внутренний аргумент перезапуска VC с правами администратора.
- `--renderer=wgpu`: внутренний аргумент переключения рендера, если OpenGL недоступен.

## Конфигурация и данные

Файлы конфигурации вручную создавать не нужно, всё задаётся в интерфейсе.

| Путь | Что хранит |
|---|---|
| `%APPDATA%\VC-VPNClient\location.json` | путь к выбранной папке данных |
| `%APPDATA%\VC-VPNClient\proxy_backup.json` | прежние настройки системного прокси на время сеанса |
| `%APPDATA%\VC-VPNClient\web-control.json` | порт и случайный ключ локальной веб-панели (удаляется при нормальном закрытии VC) |
| `<папка данных>\settings.json` | настройки (порты, режим, ядро, тема, DNS, автообновления…) |
| `<папка данных>\profiles.json` | серверы и подписки |
| `<папка данных>\logs\vc.log`, `vc.log.1` | журнал приложения, ротация по 2 МБ |
| `<папка данных>\logs\core.log`, `core.prev.log` | вывод ядра текущего и прошлого сеанса |
| `<папка данных>\core\` | `xray.exe`, `wintun.dll`, `geoip.dat`, `geosite.dat`; подпапки `sing-box\`, `mihomo\` |
| `<папка данных>\runtime\config.json` / `config.yaml` | конфигурация ядра активного сеанса, удаляется при отключении |
| `<папка с VC.exe>\VC.exe.new` | скачанное обновление VC, ставится при перезапуске или выходе |

`profiles.json` и файлы в `runtime\` содержат ключи доступа к серверам. Не публикуйте их.

## Тесты и проверки

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

Проверка сгенерированных конфигураций настоящими ядрами, полный цикл подключения и реальная задержка через локальный тестовый сервер. Нужны бинарники ядер для текущей ОС:

```bash
XRAY_TEST_BIN=/путь/к/xray \
SINGBOX_TEST_BIN=/путь/к/sing-box \
MIHOMO_TEST_BIN=/путь/к/mihomo \
XRAY_TEST_ZIP=/путь/к/Xray-windows-64.zip \
SINGBOX_TEST_ZIP=/путь/к/sing-box-1.14.6-windows-amd64.zip \
MIHOMO_TEST_ZIP=/путь/к/mihomo-windows-amd64-compatible-v1.19.34.zip \
VC_TEST_NET=1 cargo test
```

- `XRAY_TEST_BIN`, `SINGBOX_TEST_BIN`, `MIHOMO_TEST_BIN`: пути к ядрам. Включают проверку всех сгенерированных конфигураций самим ядром, запуск с занятым портом, подключение/отключение и замер реальной задержки. Тест с локальным сервером использует sing-box как сервер, поэтому ему нужен `SINGBOX_TEST_BIN`.
- `*_TEST_ZIP`: официальные Windows-архивы ядер. Включают проверку распаковки.
- `VC_TEST_NET=1`: тесты, которые обращаются к GitHub API и сервисам определения IP.

Без этих переменных интеграционные тесты пропускаются.

Проверка Windows-кода с Linux: `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings`.

## Релиз

Workflow `.github/workflows/build.yml` на `windows-latest`:

1. скачивает Xray-core версии из `XRAY_VERSION` и проверяет SHA2-256;
2. запускает тесты с настоящим `xray.exe` и Clippy;
3. собирает четыре EXE и ZIP-комплект;
4. собирает, проверяет и упаковывает `vclient-web` в npm tarball;
5. формирует `SHA256SUMS.txt` и публикует ZIP, EXE, npm tarball и контрольные суммы в Actions artifacts; для тега `v*` или release-ветки `release-v*` создаёт GitHub Release и прикладывает файлы.

Автообновление приложения использует `VC.exe` и строку его SHA-256 из `SHA256SUMS.txt`. Суммы остальных файлов предназначены для проверки загрузки комплекта.

## TypeScript-пакет vclient-web

В релизе VC 0.4.2 доступен отдельный npm-пакет `vclient-web` — TypeScript SDK и CLI для локального API. Скачайте `vclient-web-0.4.2.tgz` из Assets релиза и установите:

```bash
npm install --global ./vclient-web-0.4.2.tgz
vclient-web --help
```

Команды CLI:

```bash
vclient-web web
vclient-web web off
vclient-web status
vclient-web connect
vclient-web disconnect
vclient-web ping
vclient-web select <server-id>
vclient-web import "vless://..."
```

SDK в TypeScript:

```typescript
import { VClientWebClient } from "vclient-web";

const vc = new VClientWebClient();
const state = await vc.state();
console.log(state.connection, state.current_server);

await vc.connect();
await vc.ping();
await vc.disconnect();
```

Сборка и тестирование пакета из корня репозитория:

```bash
npm install --prefix packages/vclient-web
npm test --prefix packages/vclient-web
npm pack ./packages/vclient-web --pack-destination ./dist
```

Пакет читает локальный `web-control.json` VC и обращается только к `127.0.0.1`. Сам VC должен быть запущен. Файл содержит bearer-ключ доступа — не публикуйте его и не добавляйте в репозиторий. Дополнительные примеры и параметры — в [packages/vclient-web/README.md](packages/vclient-web/README.md).

## Устранение неполадок

- «Для сервера … нужно ядро …». Нажмите кнопку «Скачать …» в жёлтой плашке на главной странице или скачайте ядро в «Настройках» → «Ядро».
- «Xray не поддерживает …». Включите «Автовыбор ядра» в «Настройках» и скачайте sing-box или mihomo, либо выберите другое ядро вручную.
- После вылета VPN порты заняты, а ядро висит в диспетчере задач. «Настройки» → «Процессы ядра» → «Завершить процессы ядра».
- «Порт 10808 уже занят другой программой». Закройте другой VPN-клиент или поменяйте порты в «Настройках».
- «Режим „Весь трафик“ требует прав администратора». Нажмите «Перезапустить от имени администратора» на главной странице.
- «Рядом с xray.exe нет wintun.dll». В «Настройках» → «Ядро» нажмите «Обновить» напротив Xray: VC скачает полный комплект.
- Сайты не открываются после аварийного завершения. Запустите VC ещё раз: он восстановит прежний системный прокси. Можно и вручную: «Параметры Windows» → «Сеть и Интернет» → «Прокси-сервер», отключите «Использовать прокси-сервер».
- Подписка не обновляется. Текст ошибки показан под подпиской. Если адрес подписки заблокирован, подключитесь к любому серверу в режиме «Прокси»: обновление пойдёт через VPN.
- Окно не открывается в виртуальной машине. VC сам попробует рендер wgpu. Подробности — в `logs\vc.log`.
- Где искать причину ошибки: «Журнал» → «Приложение» или «Ядро», либо файлы в `<папка данных>\logs\`.
