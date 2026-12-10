import argparse
import json
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from statistics import mean
from time import perf_counter, sleep
from unittest.mock import patch

from main import (
    AlertReport,
    analyze_alert,
    analyze_workflow,
    generate_report,
    generate_valid_report,
    load_settings,
)


CASES = [
    (
        "login_new_ip",
        "Для user01 зафиксировано 5 неудачных попыток входа. "
        "Затем выполнен успешный вход в тот же аккаунт с нового IP.",
        "suspicious_login", "medium",
    ),
    (
        "login_denied",
        "В 02:10 выполнен успешный вход в user02. Владелец аккаунта сообщил, "
        "что в это время не входил в аккаунт.",
        "suspicious_login", "high",
    ),
    (
        "login_failures",
        "Для user03 зарегистрировано 7 неудачных попыток входа за 5 минут. "
        "Успешных входов в журнале нет.",
        "failed_attempts", "medium",
    ),
    (
        "login_vpn",
        "Для user04 отмечено 6 неудачных попыток входа, затем успешный вход с нового IP. "
        "Владелец подтвердил, что сам вошёл через корпоративный VPN после ошибок в пароле.",
        "expected_activity", "low",
    ),
    (
        "phishing_email",
        "Письмо выдаёт себя за службу поддержки и просит ввести корпоративный пароль "
        "на сайте helpdesk.example.invalid. Получатель переслал письмо и сообщил, что не вводил пароль.",
        "phishing", "medium",
    ),
    (
        "phishing_password",
        "Письмо от имени ИТ-службы направило сотрудника на поддельную страницу входа. "
        "Сотрудник подтвердил, что ввёл на ней корпоративный пароль.",
        "phishing", "high",
    ),
    (
        "phishing_drill",
        "Письмо имитирует запрос пароля от ИТ-службы. Сотрудник открыл страницу из письма. "
        "Команда ИБ подтвердила согласованную учебную рассылку. Страница не принимала пароли.",
        "expected_activity", "low",
    ),
    (
        "malware_blocked",
        "Антивирус подтвердил, что файл invoice.exe вредоносный. Файл помещён в карантин, "
        "запуск заблокирован.",
        "malware", "medium",
    ),
    (
        "malware_executed",
        "Антивирус подтвердил вредоносность файла update.exe на ws-07. "
        "Журнал процессов подтверждает, что этот файл запустился до обнаружения.",
        "malware", "high",
    ),
    (
        "malware_unknown",
        "Система мониторинга отметила необычное имя файла report.exe. "
        "В приложенном отчёте отсутствуют вердикт антивируса и сведения о запуске.",
        "insufficient_data", "unknown",
    ),
]


def run_case(analyze, alert: str, event_type: str, priority: str, *, generation: bool = False) -> dict:
    request_tokens = []
    result = None
    error = None
    raw_response = None
    valid_json = False
    started = perf_counter()
    try:
        response = analyze(alert, request_tokens=request_tokens)
        if generation:
            raw_response = response
            data = json.loads(raw_response)
            valid_json = True
            result = AlertReport.model_validate(data).model_dump()
        else:
            result = response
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
    if generation:
        run["raw_response"] = raw_response
        run["valid_json"] = valid_json
        run["pydantic_valid"] = result is not None
    return run


def summarize(runs: list[dict], *, generation: bool = False) -> dict:
    tokens = [run["tokens"] for run in runs if run["tokens"] is not None]
    summary = {
        "mean_seconds": round(mean(run["seconds"] for run in runs), 3),
        "mean_calls": mean(run["calls"] for run in runs),
        "mean_tokens": round(mean(tokens), 1) if tokens else None,
        "token_samples": len(tokens),
    }
    if generation:
        summary["valid_json_rate"] = mean(run["valid_json"] for run in runs)
        summary["pydantic_rate"] = mean(run["pydantic_valid"] for run in runs)
    else:
        summary["success_rate"] = mean(run["result"] is not None for run in runs)
        summary["accuracy"] = mean(run["correct"] for run in runs)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Сравнение режимов разбора алертов.")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--generation", action="store_true", help="сравнить Prompt-only и JSON Schema")
    modes.add_argument("--retry-demo", action="store_true", help="показать повторы на заданных ответах")
    args = parser.parse_args()

    if args.retry_demo:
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

        print("Исправление после первого повтора", flush=True)
        with patch("main.call_openrouter", side_effect=[wrong_json, correct_json]) as calls:
            report = generate_valid_report(alert, output_format="json-schema")
            print(f"Ответ принят после {calls.call_count} попыток.", flush=True)
            print(report.model_dump_json(indent=2), flush=True)

        print("Ошибка сохраняется после двух повторов", flush=True)
        with patch("main.call_openrouter", return_value=wrong_json) as calls:
            try:
                generate_valid_report(alert, output_format="prompt-only")
            except RuntimeError as error:
                print(f"Всего попыток: {calls.call_count}. {error}", flush=True)
            else:
                raise AssertionError("Ожидалась ошибка валидации.")
        return

    _, model = load_settings()
    started_at = datetime.now(timezone.utc).isoformat()
    if args.generation:
        modes = {
            "prompt_only": partial(generate_report, output_format="prompt-only"),
            "json_schema": partial(generate_report, output_format="json-schema"),
        }
    else:
        modes = {"one_shot": analyze_alert, "workflow": analyze_workflow}
    records = []

    for index, (case_id, alert, event_type, priority) in enumerate(CASES):
        if index:
            sleep(7 if args.generation else 12)
        order = list(modes) if index % 2 == 0 else list(reversed(modes))
        runs = {
            mode: run_case(modes[mode], alert, event_type, priority, generation=args.generation)
            for mode in order
        }
        records.append({
            "id": case_id,
            "alert": alert,
            "expected": {"event_type": event_type, "priority": priority},
            "runs": runs,
        })
        print(f"{index + 1}/{len(CASES)} {case_id}", flush=True)

    summary = {
        mode: summarize([record["runs"][mode] for record in records], generation=args.generation)
        for mode in modes
    }
    report = {"model": model, "started_at": started_at, "summary": summary, "cases": records}
    output = Path(__file__).with_name("generation_results.json" if args.generation else "results.json")
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
