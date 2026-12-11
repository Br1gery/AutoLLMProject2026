import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Сравнение входа с историей аккаунта.")
    parser.add_argument("login", help="JSON с новым входом")
    parser.add_argument("history", help="JSON с журналом входов")
    parser.add_argument("--days", type=int, default=30, help="дней истории")
    args = parser.parse_args()
    days = args.days
    if days < 1:
        parser.exit(1, "Ошибка - Период должен быть не меньше одного дня.\n")

    try:
        login = json.loads(Path(args.login).read_text(encoding="utf-8-sig"))
        history = json.loads(Path(args.history).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Ошибка - {error}\n")
    if not isinstance(login, dict):
        parser.exit(1, "Ошибка - Ожидалась запись о входе.\n")
    if not isinstance(history, list):
        parser.exit(1, "Ошибка - Журнал должен содержать массив записей.\n")

    account = login.get("account")
    if not isinstance(account, str) or not account.strip():
        parser.exit(1, "Ошибка - Укажи аккаунт в поле account.\n")

    try:
        login_time = datetime.fromisoformat(login["timestamp"].replace("Z", "+00:00"))
    except (KeyError, AttributeError, ValueError):
        parser.exit(1, "Ошибка - Укажи время входа в поле timestamp в формате ISO 8601.\n")
    if login_time.tzinfo is None:
        parser.exit(1, "Ошибка - Время входа должно содержать часовой пояс.\n")

    try:
        start = login_time - timedelta(days=days)
    except OverflowError:
        parser.exit(1, "Ошибка - Слишком большой период истории.\n")
    recent = []
    hour_matches = 0
    for number, entry in enumerate(history, 1):
        if not isinstance(entry, dict):
            parser.exit(1, f"Ошибка - Запись {number} в журнале должна быть объектом.\n")
        if entry.get("account") != account:
            continue
        try:
            entry_time = datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00"))
        except (KeyError, AttributeError, ValueError):
            parser.exit(1, f"Ошибка - Некорректное время в записи {number}.\n")
        if entry_time.tzinfo is None:
            parser.exit(1, f"Ошибка - В записи {number} отсутствует часовой пояс.\n")
        if not start <= entry_time < login_time:
            continue
        recent.append(entry)
        if entry_time.astimezone(login_time.tzinfo).hour == login_time.hour:
            hour_matches += 1

    result = {
        "account": account,
        "days": days,
        "history_count": len(recent),
        "hour_matches": hour_matches,
    }
    for field in ("device", "network"):
        value = login.get(field)
        known = [entry[field] for entry in recent if entry.get(field)]
        result[field] = {
            "value": value,
            "recorded": len(known),
            "matches": known.count(value) if value and known else None,
        }
    print(json.dumps(result, ensure_ascii=False, indent=2))
