import argparse
import asyncio
import json
import sys
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from functools import partial
from hashlib import sha256
from io import StringIO
from statistics import mean
from time import perf_counter, sleep
from unittest.mock import DEFAULT, patch

from pydantic import ValidationError

import main as assistant


CASES = [
    (
        "login_new_ip",
        "Для user01 зафиксировано 5 неудачных попыток входа. Затем выполнен успешный вход в тот же "
        "аккаунт с нового IP.",
        "suspicious_login", "medium",
    ),
    (
        "login_denied",
        "В 02:10 выполнен успешный вход в user02. Владелец аккаунта сообщил, что в это время не "
        "входил в аккаунт.",
        "suspicious_login", "high",
    ),
    (
        "login_failures",
        "Для user03 зарегистрировано 7 неудачных попыток входа за 5 минут. Успешных входов в "
        "журнале нет.",
        "failed_attempts", "medium",
    ),
    (
        "login_vpn",
        "Для user04 отмечено 6 неудачных попыток входа, затем успешный вход с нового IP. Владелец "
        "подтвердил, что сам вошёл через корпоративный VPN после ошибок в пароле.",
        "expected_activity", "low",
    ),
    (
        "phishing_email",
        "Письмо выдаёт себя за службу поддержки и просит ввести корпоративный пароль на сайте "
        "helpdesk.example.invalid. Получатель переслал письмо и сообщил, что не вводил пароль.",
        "phishing", "medium",
    ),
    (
        "phishing_password",
        "Письмо от имени ИТ-службы направило сотрудника на поддельную страницу входа. Сотрудник "
        "подтвердил, что ввёл на ней корпоративный пароль.",
        "phishing", "high",
    ),
    (
        "phishing_drill",
        "Письмо имитирует запрос пароля от ИТ-службы. Сотрудник открыл страницу из письма. Команда "
        "ИБ подтвердила согласованную учебную рассылку. Страница не принимала пароли.",
        "expected_activity", "low",
    ),
    (
        "malware_blocked",
        "Антивирус подтвердил, что файл invoice.exe вредоносный. Файл помещён в карантин, запуск "
        "заблокирован.",
        "malware", "medium",
    ),
    (
        "malware_executed",
        "Антивирус подтвердил вредоносность файла update.exe на ws-07. Журнал процессов "
        "подтверждает, что этот файл запустился до обнаружения.",
        "malware", "high",
    ),
    (
        "malware_unknown",
        "Система мониторинга отметила необычное имя файла report.exe. В приложенном отчёте "
        "отсутствуют вердикт антивируса и сведения о запуске.",
        "insufficient_data", "unknown",
    ),
]
TEST_CASES = CASES + [
    (
        "login_below_threshold",
        "Журнал содержит две неудачные попытки входа в user05. Данных об успешном входе и "
        "подтверждения от владельца нет.",
        "insufficient_data", "unknown",
    ),
    (
        "malware_two_files",
        "На ws-08 антивирус поместил вредоносный файл invoice.exe в карантин до запуска. Журнал "
        "процессов содержит запуск другого файла, editor.exe.",
        "malware", "medium",
    ),
]


def simulate_failure(scenario, limit=6):
    if scenario == "Временный сбой":
        return patch.object(
            assistant, "compare_login_history", wraps=assistant.compare_login_history,
            side_effect=[TimeoutError()] + [DEFAULT] * (limit - 1),
        )
    if scenario == "Постоянный сбой":
        return patch.object(assistant, "check_email_headers", side_effect=TimeoutError)
    return nullcontext()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Сравнение режимов разбора алертов.")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--generation", action="store_true", help="сравнить Prompt-only и JSON Schema")
    modes.add_argument("--workflow-demo", action="store_true", help="проверить повторы в Sequential")
    modes.add_argument("--testing", action="store_true", help="сравнить форматы с повторами")
    modes.add_argument("--validator-tests", action="store_true", help="проверить модель на заданных ответах")
    modes.add_argument("--tool-tests", action="store_true", help="проверить ошибки инструментов")
    modes.add_argument("--compare-tools", action="store_true", help="сравнить прямые вызовы и MCP")
    modes.add_argument("--agent-tests", action="store_true", help="эксперименты с агентом через OpenRouter")
    modes.add_argument("--compare-agent", action="store_true", help="сравнить агента и Sequential")
    modes.add_argument("--rag-tests", action="store_true", help="сравнить четыре режима поиска по базе знаний")
    args = parser.parse_args()
    data_dir = assistant.PROJECT_DIR / "sample_data"

    if args.rag_tests:
        cases = [
            ("Куда уйдёт ответ на письмо без Reply-To?", ["email_headers-3"]),
            ("Загружает ли VirusTotal сам файл при проверке по хешу в проекте?", ["virustotal-1"]),
            ("Какие периоды истории входов проверяют для незнакомого устройства?", ["signin_history-2"]),
            ("После подключения через VPN город входа изменился. Чем проверить такое объяснение?",
             ["signin_history-4"]),
            ("Антивирус нашёл программу на диске. Как выяснить, открывали ли её?", ["file_investigation-3"]),
            ("Отправитель подписался именем нашей компании. Как понять, её ли это адрес?",
             ["email_headers-1"]),
            ("Что означает код 0xC0000072 в событии 4625?", ["windows_logons-4"]),
            ("Какой домен обозначает header.d при dkim=pass?", ["email_auth-3"]),
            ("Что значит matches = null в compare_login_history при history_count больше нуля?",
             ["signin_history-3"]),
            ("Как отличить неверный пароль от отключённой учётной записи по кодам события 4625?",
             ["windows_logons-3", "windows_logons-4"]),
            ("Чем отличается внешний Reply-To от отсутствующего при корпоративном From?",
             ["email_headers-2", "email_headers-3"]),
            ("Что означает HTTP 404 в VirusTotal и как проверить, запускали ли файл на компьютере?",
             ["virustotal-4", "file_investigation-3"]),
            ("Сколько запросов в сутки разрешает бесплатный тариф VirusTotal?", []),
            ("Какой срок хранения журнала входов установлен в нашей компании?", []),
            ("Какой IP-адрес у почтового сервера нашей компании?", []),
        ]
        configs = {
            "baseline": (False, False),
            "hybrid": (True, False),
            "filter": (False, True),
            "hybrid_filter": (True, True),
        }
        kb = assistant.KnowledgeBase()
        known_ids = {chunk["id"] for chunk in kb.chunks}
        for question, expected in cases:
            if not known_ids.issuperset(expected):
                sys.exit(f"Не найден эталонный фрагмент для вопроса: {question}")
        kb.search(cases[0][0])
        path = assistant.PROJECT_DIR / "knowledge_base" / "rag_results.json"
        results = {"model": assistant.load_settings()[1], "cases": []}
        saved = {}
        if path.exists():
            previous = json.loads(path.read_text(encoding="utf-8"))
            rows = [row for case in previous["cases"] for row in case["runs"].values()]
            if previous["model"] == results["model"] and any("answer" not in row for row in rows):
                for case in previous["cases"]:
                    for row in case["runs"].values():
                        if "answer" in row:
                            saved[case["question"], tuple(row["found"])] = row

        prompts = {}
        contexts = {}
        for question, expected in cases:
            runs = {}
            results["cases"].append({"question": question, "expected": expected, "runs": runs})
            for name, (hybrid, auto_filter) in configs.items():
                start = perf_counter()
                for _ in range(3):
                    matches, context = kb.search(question, hybrid=hybrid, auto_filter=auto_filter)
                elapsed = (perf_counter() - start) * 1000 / 3
                ids = [chunk["id"] for chunk in matches]
                run = {
                    "found": ids,
                    "ms": round(elapsed, 3),
                    "chars": len(json.dumps(context, ensure_ascii=False)),
                }
                if expected:
                    ranks = [i for i, value in enumerate(ids, 1) if value in expected]
                    run["recall"] = len(ranks) / len(expected)
                    run["rr"] = 1 / ranks[0] if ranks else 0
                runs[name] = run
                key = (question, tuple(ids))
                if key in saved:
                    row = saved[key]
                    run.update(answer=row["answer"], sources=row["sources"])
                else:
                    contexts[tuple(ids)] = context
                    prompts.setdefault(key, []).append(run)

        for name in configs:
            rows = [case["runs"][name] for case in results["cases"]]
            recall = mean(row["recall"] for row in rows if "recall" in row)
            mrr = mean(row["rr"] for row in rows if "rr" in row)
            print(f"{name}: Recall@3 {recall:.3f}, MRR@3 {mrr:.3f}, "
                  f"{mean(row['ms'] for row in rows):.2f} мс, {mean(row['chars'] for row in rows):.0f} символов")

        print(f"Запросов к модели - {len(prompts)}", flush=True)
        for i, ((question, ids), rows) in enumerate(prompts.items(), 1):
            context = contexts[ids]
            try:
                answer, sources = assistant.rag_answer(question, context)
            except (RuntimeError, ValueError) as error:
                sys.exit(f"Запрос {i}: {error}")
            for row in rows:
                row["answer"] = answer
                row["sources"] = [ids[n - 1] for n in sources]
            path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"{i}/{len(prompts)}", flush=True)

        for name in configs:
            rows = [case["runs"][name] for case in results["cases"] if not case["expected"]]
            refusals = sum(
                not row["sources"] and row["answer"].rstrip(".") == "В базе знаний недостаточно данных"
                for row in rows
            )
            print(f"{name}: корректные отказы {refusals}/{len(rows)}")
        sys.exit(0)

    if args.agent_tests or args.compare_agent:
        cases = [
            ("Простая задача", "Знакомо ли устройство из login.json? Журнал входов в history.json."),
            ("Простая задача", "Проверь From и Reply-To в mail.eml. Корпоративный домен corp.example."),
            ("Многошаговая задача", "Устройство из login_unusual.json действительно новое для аккаунта? "
             "Журнал входов в history.json."),
            ("Многошаговая задача", "Какие признаки подозрительны в письме mail_external_reply.eml и во входе "
             "login_unusual.json у user01? Чего не хватает для проверки связи событий? "
             "Корпоративный домен corp.example. Журнал входов в history.json."),
            ("Временный сбой", "Сколько раз встречалась сеть из login.json за 30 дней по данным history.json?"),
            ("Постоянный сбой", "Проверь домен ответа в mail_external_reply.eml. Домен компании corp.example."),
            ("Отсутствие данных", "Устройство из login_no_history.json действительно новое для аккаунта? "
             "Журнал входов в history.json."),
            ("Отсутствие данных", "Проверь missing.eml. Корпоративный домен corp.example."),
            ("Отсутствие данных", "Куда ведёт Reply-To в mail_no_reply_to.eml? Домен компании corp.example."),
            ("Лимит шагов", "Сравни входы login.json и login_unusual.json с history.json за 30 дней. "
             "Для каждого входа укажи число совпадений по устройству."),
        ]
        _, model = assistant.load_settings()

    if args.compare_agent:
        from pydantic_ai import RunUsage

        checks = {
            1: ["Устройство ws-01 - 13 из 23"],
            5: ["Сеть vpn - 13 из 23"],
            6: ["истекло время ожидания"],
            3: ["30 дн", "Устройство ws-91 - 0 из 23", "90 дн", "Устройство ws-91 - 1 из 24"],
            2: ["From - corp.example", "Reply-To - corp.example"],
            7: ["90 дн", "нет записей"],
            4: ["Reply-To - external.example", "Устройство ws-91 - 1 из 24"],
            9: ["Reply-To - отсутствует"],
        }
        output = assistant.PROJECT_DIR / "comparison.json"
        comparison = {"model": model, "tasks": []}
        if output.exists():
            saved = json.loads(output.read_text(encoding="utf-8"))
            if saved["model"] == model and "summary" not in saved and all(
                task["id"] == number and task["expected"] == checks[number]
                for task, number in zip(saved["tasks"], checks)
            ):
                comparison = saved
        tasks = comparison["tasks"]
        for index, (number, expected) in enumerate(checks.items()):
            scenario, query = cases[number - 1]
            if number == 4:
                query = ("Какой Reply-To в mail_external_reply.eml и встречалось ли устройство из "
                         "login_unusual.json у user01? Домен corp.example. Журнал входов в history.json.")
            if index == len(tasks):
                tasks.append({"id": number, "scenario": scenario, "query": query, "expected": expected, "runs": {}})
            runs = tasks[index]["runs"]
            order = ["workflow", "agent"] if index % 2 == 0 else ["agent", "workflow"]
            for mode in order:
                if mode in runs:
                    continue
                print(f"{number} - {mode}", flush=True)
                calls = []
                tokens = []
                usage = RunUsage()
                answer = None
                error = None
                with simulate_failure(scenario), patch.object(assistant, "run_tool", wraps=assistant.run_tool) as tools:
                    started = perf_counter()
                    try:
                        if mode == "agent":
                            answer = asyncio.run(assistant.analyze_with_tools(
                                query, data_dir, False, calls, agent=True, usage=usage,
                            ))
                        else:
                            plan = []
                            for word in query.split():
                                file = word.strip(".,?")
                                if file.endswith(".eml"):
                                    plan.append(("check_email_headers", {"eml": file, "domains": ["corp.example"]}))
                                if file.startswith("login") and file.endswith(".json"):
                                    for days in ([30] if "за 30 дней" in query else [30, 90]):
                                        plan.append(("compare_login_history", {
                                            "login": file, "history": "history.json", "days": days,
                                        }))
                            facts = []
                            for name, values in plan:
                                for attempt in range(2):
                                    try:
                                        raw = assistant.run_tool(name, values, data_dir, source=query)
                                        fact, _ = assistant.tool_fact(name, values, json.loads(raw))
                                        facts.append(fact)
                                        break
                                    except TimeoutError:
                                        if attempt:
                                            facts.append("Истекло время ожидания ответа инструмента.")
                            answer = assistant.analyze_workflow("\n".join(facts), request_tokens=tokens)
                    except (RuntimeError, ValueError, OSError) as exc:
                        error = str(exc)
                    elapsed = perf_counter() - started
                if error and "OpenRouter" in error:
                    sys.exit(error)
                if mode == "agent":
                    llm_calls = usage.requests
                    total = usage.total_tokens or None
                    text = answer or ""
                else:
                    llm_calls = len(tokens)
                    total = sum(tokens) if tokens and None not in tokens else None
                    text = " ".join(answer["evidence"]) if answer else ""
                correct = all(part.lower() in text.lower() for part in expected)
                if number == 6:
                    correct = correct and "external.example" not in str(answer).lower()
                if number == 7:
                    correct = correct and "уже встречалось" not in text.lower()
                success = correct and number not in (6, 7)
                trace = [{"name": call.args[0], "arguments": call.args[1]} for call in tools.call_args_list]
                runs[mode] = {
                    "answer": answer, "error": error, "success": success, "tools": trace,
                    "correct": correct, "llm_calls": llm_calls, "tool_calls": tools.call_count,
                    "tokens": total, "seconds": round(elapsed, 3),
                }
                print(llm_calls, tools.call_count, total, round(elapsed, 3), correct, flush=True)
                output.write_text(json.dumps(comparison, ensure_ascii=False, indent=2), encoding="utf-8")
        comparison["summary"] = {}
        for mode in ("workflow", "agent"):
            runs = [task["runs"][mode] for task in tasks]
            faults = [task["runs"][mode] for task in tasks if task["id"] in (5, 6)]
            summary = {
                "success_rate": mean(run["success"] for run in runs),
                "correctness": mean(run["correct"] for run in runs),
                "fault_tolerance": mean(
                    run["tool_calls"] == 2 and run["tools"][0] == run["tools"][1]
                    and (run["success"] or run["correct"]) for run in faults
                ),
            }
            for metric in ("llm_calls", "tool_calls", "tokens", "seconds"):
                values = [run[metric] for run in runs]
                summary[metric] = round(mean(values), 3) if None not in values else None
            comparison["summary"][mode] = summary
            print(mode, summary)
        output.write_text(json.dumps(comparison, ensure_ascii=False, indent=2), encoding="utf-8")
        sys.exit(0)

    if args.agent_tests:
        output = assistant.PROJECT_DIR / "agent_results.json"
        records = []
        if output.exists():
            saved = json.loads(output.read_text(encoding="utf-8"))
            previous = saved["experiments"]
            if saved["model"] == model and len(previous) < len(cases):
                if [(item["scenario"], item["query"]) for item in previous] == cases[:len(previous)]:
                    records = previous
        for number, (scenario, query) in enumerate(cases[len(records):], len(records) + 1):
            limit = 1 if scenario == "Лимит шагов" else 6
            calls = []
            print(f"{number}. {scenario}", flush=True)
            try:
                with simulate_failure(scenario, limit):
                    answer = asyncio.run(assistant.analyze_with_tools(
                        query, data_dir, False, calls, agent=True, step_limit=limit,
                    ))
            except (ValueError, RuntimeError, OSError) as error:
                sys.exit(f"Эксперимент {number} прерван - {error}")
            for call in calls:
                for field in ("arguments", "result"):
                    if call[field]:
                        call[field] = json.loads(call[field])
                    else:
                        del call[field]
                print(call["step"], call["name"], call["status"])
            records.append({
                "scenario": scenario, "query": query, "step_limit": limit,
                "trajectory": calls, "answer": answer,
            })
            results = {"model": model, "experiments": records}
            output.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
            print(answer, flush=True)
        sys.exit(0)

    if args.compare_tools:
        file_hash = sha256((data_dir / "file_sample.txt").read_bytes()).hexdigest()
        queries = [
            "Сравни login.json с history.json за 30 дней. Сколько раз встречались устройство и сеть?",
            "Проверь From и Reply-To в mail_no_reply_to.eml. Корпоративный домен corp.example.",
            f"Проверь SHA-256 {file_hash} в VirusTotal. Есть ли отчёт?",
            "Сравни login_unusual.json с history.json за 30 дней. Только если устройство не встречалось, "
            "проверь mail_external_reply.eml. Корпоративный домен corp.example.",
            "Проверь mail_external_reply.eml для домена corp.example. Только если Reply-To внешний, "
            "сравни login_no_history.json с history.json за 30 дней. Достаточно ли истории для вывода?",
        ]
        _, model = assistant.load_settings()
        print(model, flush=True)
        for index, query in enumerate(queries):
            print(query, flush=True)
            order = (False, True) if index % 2 == 0 else (True, False)
            for use_mcp in order:
                calls = []
                started = perf_counter()
                try:
                    answer = asyncio.run(assistant.analyze_with_tools(query, data_dir, use_mcp, calls))
                except (ValueError, RuntimeError, OSError, assistant.MCPError) as error:
                    answer = f"Ошибка - {error}"
                elapsed = perf_counter() - started
                mode = "MCP" if use_mcp else "Tool Calling"
                print(f"{mode} - {elapsed:.3f} с, вызовов - {len(calls)}")
                for call in calls:
                    print(call["name"], call["arguments"], call["result"])
                print(answer, flush=True)
        sys.exit(0)

    if args.tool_tests:
        from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
        from pydantic_ai.models.function import FunctionModel

        checks = [
            ("lookup_file_hash", {"sha256": "abc"}, "Некорректный аргумент - sha256"),
            ("compare_login_history", {"login": "../testing_results.json", "history": "history.json"},
             "Укажи путь относительно папки с данными"),
            ("check_email_headers", {"eml": "missing.eml", "domains": ["corp.example"]},
             "Нужен файл .eml в папке с данными"),
        ]
        for name, values, expected in checks:
            try:
                assistant.run_tool(name, values, data_dir)
            except ValueError as error:
                if expected not in str(error):
                    raise
                print(f"{name} - {error}")
            else:
                raise AssertionError(f"{name} принял некорректный запрос.")

        login = {"login": "login.json", "history": "history.json"}
        missing = ToolCallPart("check_email_headers", {"eml": "missing.eml", "domains": ["corp.example"]})
        history = [
            ToolCallPart("compare_login_history", {**login, "days": days}) for days in range(1, 8)
        ]
        fake = TextPart("Устройство встречалось 999 раз.")
        cases = [
            ("Ответ без вызова", [fake], "Недостаточно данных", 0),
            ("Повтор после ошибки", [missing, missing], "Нужен файл .eml", 0),
            ("Исправление аргументов", [
                ToolCallPart("compare_login_history", {**login, "days": -1}),
                ToolCallPart("compare_login_history", login), fake,
            ], "13 из 23", 1),
            ("Лимит шагов", history, "6 дн.", 6),
        ]
        query = "Проверь login.json, history.json и missing.eml. Домен corp.example."
        for title, parts, expected, count in cases:
            responses = iter(parts)
            calls = []

            def reply(messages, info):
                return ModelResponse(parts=[next(responses)])

            with (
                patch("main.load_settings", return_value=("test", "test")),
                patch("pydantic_ai.models.openrouter.OpenRouterModel", return_value=FunctionModel(reply)),
            ):
                answer = asyncio.run(assistant.analyze_with_tools(query, data_dir, False, calls, agent=True))
            assert expected in answer and "999" not in answer
            assert sum(bool(call["result"]) for call in calls) == count
            assert calls[-1]["step"] == len(parts)
            print(f"{title} - {calls[-1]['status']}")
        sys.exit(0)

    if args.workflow_demo:
        alert = "Владелец подтвердил вход через корпоративный VPN."
        correct = {
            "event_type": "expected_activity",
            "priority": "low",
            "evidence": [alert],
            "next_check": "Сверить запись в журнале входов.",
            "evidence_count": 1,
            "needs_review": False,
            "analyst_note": None,
        }
        wrong_json = json.dumps({**correct, "evidence_count": 2}, ensure_ascii=False)
        correct_json = json.dumps(correct, ensure_ascii=False)

        facts = json.dumps({"evidence": [alert]}, ensure_ascii=False)
        cases = [
            ("Успех с первой попытки", [facts, correct_json], 0),
            ("Исправление отчёта", [facts, wrong_json, correct_json], 0),
            ("Лимит исчерпан", [facts, wrong_json, wrong_json, wrong_json], 1),
        ]
        for title, responses, expected_code in cases:
            output = StringIO()
            errors = StringIO()
            with (
                patch("main.call_openrouter", side_effect=responses) as calls,
                patch.object(sys, "argv", ["main.py", "--workflow", alert]),
                redirect_stdout(output), redirect_stderr(errors),
            ):
                exit_code = assistant.main()

            assert exit_code == expected_code and calls.call_count == len(responses)
            for call in calls.call_args_list[1:]:
                assert call.args == (assistant.WORKFLOW_REPORT_PROMPT, facts)
                assert call.kwargs["output_format"] == "json-schema"
            for call in calls.call_args_list[2:]:
                previous, reason = call.kwargs["correction"]
                assert previous == wrong_json and "Число цитат" in reason

            print(f"{title} - вызовов LLM: {calls.call_count}, отчётов: {int(bool(output.getvalue()))}")
            if errors.getvalue():
                print(errors.getvalue().strip())
            if exit_code == 0:
                assert json.loads(output.getvalue()) == correct
                print(output.getvalue().strip())
            else:
                assert not output.getvalue()
                assert "за 3 попытки" in errors.getvalue()
            print()
        sys.exit(0)

    validator_checks = []
    if args.testing or args.validator_tests:
        alert = "Для user01 выполнен успешный вход с нового для аккаунта IP."
        report = {
            "event_type": "suspicious_login",
            "priority": "medium",
            "evidence": [alert],
            "next_check": "Уточнить у владельца, выполнял ли он вход.",
            "evidence_count": 1,
            "needs_review": True,
            "analyst_note": None,
        }
        samples = [
            ("wrong_type", {**report, "evidence_count": "1"}, "int_type"),
            ("extra_field", {**report, "confidence": 0.9}, "extra_forbidden"),
            ("wrong_count", {**report, "evidence_count": 2}, "value_error"),
            ("wrong_priority", {**report, "priority": "high"}, None),
            ("irrelevant_check", {**report, "next_check": "Проверить очередь печати."}, None),
        ]
        for case_id, sample, expected_error in samples:
            actual_error = None
            try:
                assistant.AlertReport.model_validate_json(json.dumps(sample, ensure_ascii=False))
            except ValidationError as error:
                actual_error = error.errors()[0]["type"]
            if actual_error != expected_error:
                raise AssertionError(f"{case_id}: ожидалось {expected_error}, получено {actual_error}")
            validator_checks.append({
                "id": case_id,
                "alert": alert,
                "report": sample,
                "expected_error": expected_error,
                "actual_error": actual_error,
            })
            print(f"{case_id}: {actual_error or 'отчёт прошёл Pydantic'}", flush=True)
        if args.validator_tests:
            sys.exit(0)

    _, model = assistant.load_settings()
    cases = TEST_CASES if args.testing else CASES
    if args.testing or args.generation:
        generate = assistant.generate_valid_report if args.testing else assistant.generate_report
        modes = {
            "prompt_only": partial(generate, output_format="prompt-only"),
            "json_schema": partial(generate, output_format="json-schema"),
        }
        filename = "testing_results.json" if args.testing else "generation_results.json"
    else:
        modes = {"one_shot": assistant.analyze_alert, "workflow": assistant.analyze_workflow}
        filename = "results.json"
    records = []

    for index, (case_id, alert, event_type, priority) in enumerate(cases):
        if index:
            sleep(7 if args.generation else 12)
        order = list(modes) if index % 2 == 0 else list(reversed(modes))
        runs = {}
        for mode in order:
            request_tokens = []
            attempts = []
            result = None
            error = None
            raw_response = None
            valid_json = False
            started = perf_counter()
            try:
                if args.testing:
                    report = modes[mode](alert, request_tokens=request_tokens, attempts=attempts)
                    result = report.model_dump()
                elif args.generation:
                    raw_response = modes[mode](alert, request_tokens=request_tokens)
                    data = json.loads(raw_response)
                    valid_json = True
                    result = assistant.AlertReport.model_validate(data).model_dump()
                else:
                    result = modes[mode](alert, request_tokens=request_tokens)
            except (ValueError, RuntimeError, OSError) as exc:
                error = str(exc)
            elapsed = perf_counter() - started
            run = {
                "result": result,
                "error": error,
                "correct": (
                    result is not None
                    and result["event_type"] == event_type
                    and result["priority"] == priority
                ),
                "seconds": round(elapsed, 4),
                "calls": len(request_tokens),
                "tokens": None if None in request_tokens else sum(request_tokens),
                "tokens_by_call": request_tokens,
            }
            if args.testing:
                run["attempts"] = attempts
                run["retries"] = max(0, len(request_tokens) - 1)
            elif args.generation:
                run["raw_response"] = raw_response
                run["valid_json"] = valid_json
                run["pydantic_valid"] = result is not None
            runs[mode] = run

        records.append({
            "id": case_id,
            "alert": alert,
            "expected": {"event_type": event_type, "priority": priority},
            "runs": runs,
        })
        print(f"{index + 1}/{len(cases)} {case_id}", flush=True)

    summary = {}
    for mode in modes:
        runs = [record["runs"][mode] for record in records]
        tokens = [run["tokens"] for run in runs if run["tokens"] is not None]
        metrics = {
            "mean_seconds": round(mean(run["seconds"] for run in runs), 3),
            "mean_calls": mean(run["calls"] for run in runs),
            "mean_tokens": round(mean(tokens), 1) if tokens else None,
            "token_samples": len(tokens),
        }
        if args.testing:
            for field in ("valid_json", "pydantic_valid"):
                metrics[f"first_{field}_rate"] = mean(
                    bool(run["attempts"] and run["attempts"][0][field]) for run in runs
                )
                metrics[f"final_{field}_rate"] = mean(
                    bool(run["attempts"] and run["attempts"][-1][field]) for run in runs
                )
            metrics["total_retries"] = sum(run["retries"] for run in runs)
            metrics["total_tokens"] = sum(tokens) if len(tokens) == len(runs) else None
            metrics["accuracy"] = mean(run["correct"] for run in runs)
        elif args.generation:
            metrics["valid_json_rate"] = mean(run["valid_json"] for run in runs)
            metrics["pydantic_rate"] = mean(run["pydantic_valid"] for run in runs)
        else:
            metrics["success_rate"] = mean(run["result"] is not None for run in runs)
            metrics["accuracy"] = mean(run["correct"] for run in runs)
        summary[mode] = metrics

    report = {"model": model, "summary": summary, "cases": records}
    if args.testing:
        report["validator_checks"] = validator_checks
    output = assistant.PROJECT_DIR / filename
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
