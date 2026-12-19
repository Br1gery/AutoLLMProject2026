# Ассистент для анализа ИБ-инцидентов

Ассистент разбирает входы в аккаунты, подозрительные письма и срабатывания антивируса. По тексту алерта возвращает JSON с типом события, приоритетом, цитатами и следующей проверкой.

## Установка

Python 3.10, PowerShell. Зависимости указаны в `requirements.txt`.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Файл `.env` рядом с `main.py`. Ключ VirusTotal нужен только для проверки хешей.

```dotenv
OPENROUTER_API_KEY=
OPENROUTER_MODEL=nvidia/nemotron-3.5-super-vl:free
VIRUSTOTAL_API_KEY=
```

## Анализ алерта

One-shot формирует отчёт за один запрос. Sequential (`--workflow`) сначала извлекает и проверяет цитаты, затем формирует отчёт по ним.

```powershell
.\.venv\Scripts\python.exe main.py "Владелец подтвердил вход через корпоративный VPN."
.\.venv\Scripts\python.exe main.py --workflow "Владелец подтвердил вход через корпоративный VPN."
.\.venv\Scripts\python.exe main.py --schema
```

Для этого входа результат - `expected_activity` с приоритетом `low`.

Схема `AlertReport` в `alert_report.schema.json` задаёт типы полей, допустимые события и приоритеты, длину `next_check` от 1 до 300 символов и запрет лишних полей. `analyst_note` допускает `null`.

Python сверяет приоритет и флаг ручной проверки с типом события, проверяет число цитат и их наличие в алерте. В Sequential и `--format` модель получает причину ошибки и до двух попыток исправления. В вывод попадает только проверенный отчёт.

## Инструменты

| Функция | Проверка |
|---|---|
| `compare_login_history` | Устройство, сеть и час входа за последние 30 дней |
| `check_email_headers` | Домены From и Reply-To относительно корпоративного списка |
| `lookup_file_hash` | Срабатывания и дата анализа SHA-256 в VirusTotal |

В `--tools` приложение вызывает функции напрямую. В `--mcp` клиент запускает `mcp_server.py` через stdio, получает список инструментов и вызывает их через сервер. Модель выбирает следующую проверку по результатам предыдущей. Лимит - шесть вызовов на запрос.

```powershell
.\.venv\Scripts\python.exe main.py --tools "Проверь mail_external_reply.eml. Корпоративный домен corp.example."
.\.venv\Scripts\python.exe main.py --tools "Сравни login_unusual.json с history.json за 30 дней. Если устройство не встречалось, проверь mail_external_reply.eml. Корпоративный домен corp.example."
.\.venv\Scripts\python.exe main.py --mcp "Сравни login_unusual.json с history.json за 30 дней. Если устройство не встречалось, проверь mail_external_reply.eml. Корпоративный домен corp.example."
.\.venv\Scripts\python.exe main.py --mcp "Сравни login_unusual.json с history.json по устройству, сети и часу входа."
.\.venv\Scripts\python.exe main.py --mcp "Проверь SHA-256 $((Get-FileHash sample_data\file_sample.txt -Algorithm SHA256).Hash) в VirusTotal."
```

### Прямые вызовы и MCP

```powershell
.\.venv\Scripts\python.exe evaluate.py --compare-tools
```

Пять одинаковых запросов к `nvidia/nemotron-3.5-super-vl:free` через OpenRouter. Каждый запрос выполнен по одному разу в обоих режимах с чередованием порядка. Время включает ответ модели, выполнение функций и запуск локального сервера в режиме MCP.

| Запрос | Вызовы напрямую / MCP | Напрямую, с | MCP, с | Результат |
|---|---:|---:|---:|---|
| Вход из `login.json` | 1 / 1 | 2,736 | 4,300 | По 13 совпадений для устройства и сети. В ответе через MCP модель перепутала 23 записи с 13 совпадениями |
| Письмо без Reply-To | 1 / 1 | 4,165 | 5,690 | Оба ответа верно указали From `corp.example` и отсутствие Reply-To |
| SHA-256 тестового файла | 1 / 1 | 4,115 | 5,053 | VirusTotal вернул `not_found` в обоих режимах |
| Новый вход, затем проверка письма | 2 / 2 | 8,695 | 9,217 | В обоих режимах у `ws-91` 0 совпадений, Reply-To ведёт на `external.example` |
| Внешний Reply-To, затем проверка входа | 2 / 2 | 5,575 | 6,945 | Оба ответа указали на отсутствие истории у `user07` |

В обоих режимах модель верно выбрала функции и аргументы во всех пяти запросах. Все 7 вызовов в каждом режиме прошли без ошибок. По основному вопросу корректны 5 из 5 ответов напрямую и 4 из 5 через MCP. В первом запросе функции вернули одинаковые данные, ошибка возникла при их интерпретации.

Среднее время запроса - 5,057 с напрямую и 6,241 с через MCP. Прямой вызов проще для одного приложения. MCP требует отдельного процесса и клиента, зато другие приложения могут использовать те же функции через stdio. Разница во времени включает задержки внешних API.

## Локальные проверки

```powershell
.\.venv\Scripts\python.exe evaluate.py --validator-tests
.\.venv\Scripts\python.exe evaluate.py --workflow-demo
.\.venv\Scripts\python.exe evaluate.py --tool-tests
```

- Валидатор отклоняет неверный тип, лишнее поле и ошибку в числе цитат.
- Sequential на заданных ответах выдаёт отчёт сразу, исправляет его после повтора или завершает работу с кодом 1 после двух неудачных повторов.
- Инструменты отклоняют хеш `abc`, путь `../testing_results.json` и отсутствующий файл `missing.eml`. Доступны JSON и EML до 10 МБ в `sample_data` или папке из `--data-dir`.

## Эксперименты

`experiments.ipynb` использует ядро из `.venv` и замеры из `generation_results.json` и `testing_results.json`.

```powershell
.\.venv\Scripts\python.exe evaluate.py --generation
.\.venv\Scripts\python.exe evaluate.py --testing
.\.venv\Scripts\python.exe evaluate.py
```

### Prompt-only и JSON Schema

В `--format prompt-only` структура задана в промпте. В `--format json-schema` OpenRouter получает схему через `response_format`.

| Метрика | Prompt-only | JSON Schema |
|---|---:|---:|
| Корректный JSON, первый прогон | 10/10 | 10/10 |
| Прошли Pydantic, первый прогон | 10/10 | 10/10 |
| Среднее время, с | 2,569 | 2,171 |
| Среднее число токенов | 713,8 | 718,0 |
| Корректный JSON, прогон с retry | 12/12 | 12/12 |
| Прошли Pydantic с первой попытки | 12/12 | 12/12 |
| Повторы | 0 | 0 |
| Среднее время с retry, с | 4,276 | 3,008 |
| Токены за 12 запросов | 8 531 | 8 498 |
| Верный тип и приоритет | 11/12 | 11/12 |

JSON Schema в среднем ускорила обработку на 1,268 с во втором прогоне. Оба режима завысили приоритет в `login_new_ip`. Pydantic допускает и `medium`, и `high` для подозрительного входа.

### One-shot и Sequential

| Метрика | One-shot | Sequential |
|---|---:|---:|
| Доля успешных выполнений | 100% | 90% |
| Точность типа и приоритета | 90% | 90% |
| Среднее время, с | 10,071 | 2,114 |
| Среднее число вызовов | 1,0 | 1,9 |
| Средний расход токенов | 631,8 | 687,0 |

На 10 алертах One-shot завысил приоритет одного входа, а Sequential отклонил цитату, которой не было в алерте. На среднее время One-shot повлиял один запрос длительностью 88,31 с.
