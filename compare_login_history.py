import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path


def compare_login_history(login_file: Path, history_file: Path, days: int = 30) -> dict:
    if days < 1:
        raise ValueError("Период должен быть не меньше одного дня.")

    login = json.loads(login_file.read_text(encoding="utf-8-sig"))
    history = json.loads(history_file.read_text(encoding="utf-8-sig"))
    if not isinstance(login, dict):
        raise ValueError("Ожидалась запись о входе.")
    if not isinstance(history, list):
        raise ValueError("Журнал должен содержать массив записей.")

    account = login.get("account")
    if not isinstance(account, str) or not account.strip():
        raise ValueError("Укажи аккаунт в поле account.")

    try:
        login_time = datetime.fromisoformat(login["timestamp"].replace("Z", "+00:00"))
    except (KeyError, AttributeError, ValueError):
        raise ValueError("Укажи время входа в поле timestamp в формате ISO 8601.")
    if login_time.tzinfo is None:
        raise ValueError("Время входа должно содержать часовой пояс.")

    try:
        start = login_time - timedelta(days=days)
    except OverflowError:
        raise ValueError("Слишком большой период истории.")
    recent = []
    hour_matches = 0
    for number, entry in enumerate(history, 1):
        if not isinstance(entry, dict):
            raise ValueError(f"Запись {number} в журнале должна быть объектом.")
        if entry.get("account") != account:
            continue
        try:
            entry_time = datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00"))
        except (KeyError, AttributeError, ValueError):
            raise ValueError(f"Некорректное время в записи {number}.")
        if entry_time.tzinfo is None:
            raise ValueError(f"В записи {number} отсутствует часовой пояс.")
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
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Сравнение входа с историей аккаунта.")
    parser.add_argument("login", help="JSON с новым входом")
    parser.add_argument("history", help="JSON с журналом входов")
    parser.add_argument("--days", type=int, default=30, help="дней истории")
    args = parser.parse_args()
    try:
        result = compare_login_history(Path(args.login), Path(args.history), args.days)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Ошибка - {error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
