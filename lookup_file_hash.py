import argparse
import json
import os
import re
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Поиск отчёта VirusTotal по SHA-256.")
    parser.add_argument("sha256", help="хеш файла")
    sha256 = parser.parse_args().sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        parser.exit(1, "Ошибка - Укажи SHA-256 из 64 шестнадцатеричных символов.\n")

    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    env_file = Path(__file__).with_name(".env")
    if not api_key and env_file.is_file():
        try:
            lines = env_file.read_text(encoding="utf-8-sig").splitlines()
        except (OSError, UnicodeError) as error:
            parser.exit(1, f"Ошибка - {error}\n")
        for line in lines:
            name, _, value = line.partition("=")
            if name.strip() == "VIRUSTOTAL_API_KEY":
                api_key = value.strip().strip("\"'").strip()
    if not api_key:
        parser.exit(1, "Ошибка - Укажи VIRUSTOTAL_API_KEY в .env.\n")

    request = Request(f"https://www.virustotal.com/api/v3/files/{sha256}")
    request.add_unredirected_header("x-apikey", api_key)
    try:
        with urlopen(request, timeout=15) as response:
            data = json.load(response)
    except HTTPError as error:
        if error.fp is not None:
            error.close()
        if error.code == 404:
            print(json.dumps({"status": "not_found", "sha256": sha256}, indent=2))
            parser.exit(0)
        if error.code == 429:
            parser.exit(1, "Ошибка - Достигнут лимит запросов VirusTotal (429).\n")
        parser.exit(1, f"Ошибка - VirusTotal вернул HTTP {error.code}.\n")
    except (OSError, HTTPException):
        parser.exit(1, "Ошибка - Не удалось получить ответ от VirusTotal.\n")
    except (UnicodeError, json.JSONDecodeError):
        parser.exit(1, "Ошибка - VirusTotal вернул невалидный JSON.\n")

    try:
        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats") or {}
        timestamp = attributes.get("last_analysis_date")
        analysis_date = None
        if timestamp is not None:
            analysis_date = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        result = {
            "status": "found",
            "sha256": sha256,
            "malicious": stats.get("malicious"),
            "suspicious": stats.get("suspicious"),
            "last_analysis_at": analysis_date,
        }
    except (AttributeError, KeyError, TypeError, ValueError, OSError, OverflowError):
        parser.exit(1, "Ошибка - VirusTotal вернул ответ неожиданного формата.\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
