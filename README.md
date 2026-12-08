# Работа 1. Защищённый REST API на Java

Учебный API для личных заметок. Сервер работает на Java 17, собирается Maven и хранит пользователей и записи во встроенной файловой базе H2. После входа пользователь получает JWT и может создавать и читать собственные заметки.

## Сборка и запуск

Установите JDK 17 и Maven 3.9. В корне проекта выполните:

```powershell
mvn clean package
java -jar target/secure-notes-api-1.0.0.jar create-user demo

$key = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($key)
$rng.Dispose()
$env:JWT_SECRET = ([BitConverter]::ToString($key)).Replace('-', '')
Remove-Variable key
java -jar target/secure-notes-api-1.0.0.jar
```

В Bash для генерации ключа можно использовать `export JWT_SECRET="$(openssl rand -hex 32)"`. Команда `create-user` дважды запрашивает пароль в интерактивном терминале. Пароль должен содержать не менее 12 символов и занимать до 72 байт в UTF-8. H2 создаёт файл `instance/notes.mv.db` при первом запуске. Создавайте учётную запись до запуска сервера. Для повторного запуска используйте существующую учётную запись.

Сервер слушает `127.0.0.1:8080`. Переменные `NOTES_PORT` и `NOTES_DATABASE` задают порт и путь к файлу базы без расширения. Смена `JWT_SECRET` аннулирует ранее выданные токены.

## Методы API

| Метод | Доступ | Запрос | Успешный ответ |
| --- | --- | --- | --- |
| `POST /auth/login` | Публичный | JSON с полями `username`, `password` | `200` и JSON с `access_token`, `token_type`, `expires_in` |
| `GET /api/data` | JWT | Заголовок `Authorization: Bearer <JWT>` | `200` и объект `items` с последними 100 заметками пользователя, начиная с новой |
| `POST /api/data` | JWT | Тот же заголовок, JSON с полями `title` и `body` | `201` и заметка с полями `id`, `title`, `body` |

Ошибки возвращаются в JSON с полем `error`. Сервер отвечает `400` при некорректном JSON или неверных полях, `401` при ошибке аутентификации, `413` при превышении 16 КиБ, `415` при запросе с неподдерживаемым типом содержимого и `429` при превышении лимита входа.

## Проверка через curl

Выполните во втором окне PowerShell при запущенном сервере:

```powershell
$base = 'http://127.0.0.1:8080'
curl.exe -i "$base/api/data"

$password = Read-Host 'Пароль demo' -AsSecureString
$loginJson = @{
    username = 'demo'
    password = [Net.NetworkCredential]::new('', $password).Password
} | ConvertTo-Json -Compress
try {
    $login = $loginJson | curl.exe --fail-with-body --silent --show-error `
        -H 'Content-Type: application/json' --data-binary '@-' "$base/auth/login" |
        ConvertFrom-Json
} finally {
    Remove-Variable loginJson, password
}
$auth = "Authorization: Bearer $($login.access_token)"

'{"title":"<draft> & quote","body":"First note"}' | curl.exe -i `
    -H $auth -H 'Content-Type: application/json' --data-binary '@-' "$base/api/data"
curl.exe -i -H $auth "$base/api/data"
```

Первый запрос возвращает `401`. Вход возвращает JWT, создание отвечает `201`, а чтение отвечает `200`. В обоих ответах с заметкой заголовок представлен как `&lt;draft&gt; &amp; quote`. Интеграционные тесты запускаются командой `mvn test`.

Проверка собранного JAR через `curl` подтвердила коды `401` для обоих защищённых методов без токена и для неверного пароля. Правильный пароль, создание и чтение заметки дали `200`, `201` и `200` соответственно. Все семь интеграционных тестов прошли.

## Реализованные меры защиты

- **SQL-инъекции.** Каждый запрос с данными пользователя выполняется через `PreparedStatement`. Драйвер получает логин, идентификатор владельца и содержимое заметки отдельными параметрами. SQL для создания схемы статичен.
- **XSS.** Сервер хранит исходный текст заметок и экранирует `<`, `>`, `&`, одинарные и двойные кавычки при формировании ответов на создание и чтение. Ответы сериализуются в JSON с заголовками `X-Content-Type-Options: nosniff` и `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.
- **Пароли.** Библиотека `at.favre.lib:bcrypt` вычисляет bcrypt с параметром стоимости 12 и случайной солью. База хранит хеш. Для неизвестного логина сервер выполняет ту же проверку с дополнительным хешем и отвечает таким же `401`, как при неверном пароле. Действует лимит 10 запросов входа с IP в минутном окне одного процесса.
- **JWT и контроль доступа.** Nimbus подписывает токены алгоритмом `HS256` с 256-битным ключом из `JWT_SECRET`. Общее middleware проверяет подпись, алгоритм, срок действия, время выпуска, издателя, аудиторию и существование пользователя. JWT действует 15 минут. Сервер определяет владельца записи по `sub` из проверенного JWT. Ответы содержат `Cache-Control: no-store`.
- **Валидация.** Для запросов с JSON проверяются тип содержимого, размер, состав полей, типы значений и длина строк. JSON с повторяющимися полями отклоняется.

## GitHub Actions

Workflow `.github/workflows/ci.yml` запускается на `push` и `pull_request`.

- **Тесты API.** JUnit запускает сервер на loopback-интерфейсе с отдельной базой и отправляет реальные HTTP-запросы.
- **SAST.** SpotBugs с плагином Find Security Bugs проверяет байт-код приложения. Найденные замечания останавливают задание, XML-отчёт сохраняется в артефакте `sast-spotbugs`.
- **SCA.** Maven разрешает прямые и транзитивные зависимости приложения, затем OWASP Dependency-Check проверяет JAR-файлы по базе NVD. Образ OWASP содержит обновляемую копию базы. Задание блокирует находки с CVSS от 7.0. Отчёты HTML и JSON сохраняются в артефакте `sca-dependency-check`.

Репозиторий закрытый. Отчёты Actions доступны после входа в аккаунт GitHub, у которого есть доступ к репозиторию. [Запуски Java API Security CI](https://github.com/frte-frte/secure-rest-api-java/actions).

GitHub зарегистрировал workflow, а `actionlint` подтвердил корректность конфигурации. Первый запуск завершился со статусом `startup_failure` до создания заданий. Для сдачи приложены локальные отчёты. [Диагностика первого запуска](https://github.com/frte-frte/secure-rest-api-java/actions/runs/48089802189).

## Локальные отчёты от 8 декабря 2026 года

**SAST.** SpotBugs 4.10.5 с Find Security Bugs 1.14.0 завершил проверку без замечаний. В копии отчёта пути к локальным файлам представлены относительными путями или именами файлов. [Отчёт SpotBugs](docs/evidence/spotbugs.xml).

![Вывод локального SAST. SpotBugs завершил проверку без замечаний.](docs/evidence/spotbugs-local.png)

**SCA.** OWASP Dependency-Check 13.0.0 проверил 7 JAR-файлов. В отчёте 11 компонентов с учётом вложенных файлов и библиотек. Уязвимостей и исключений нет. [Отчёт OWASP Dependency-Check](docs/evidence/dependency-check-report.json).

![Локальный отчёт OWASP Dependency-Check. Уязвимостей не найдено.](docs/evidence/owasp-dependency-check-local.png)
