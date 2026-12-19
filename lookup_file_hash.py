import argparse
import json
import os
import re
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def lookup_file_hash(sha256: str) -> dict:
    sha256 = sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("Укажи SHA-256 из 64 шестнадцатеричных символов.")

    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    env_file = Path(__file__).with_name(".env")
    if not api_key and env_file.is_file():
        lines = env_file.read_text(encoding="utf-8-sig").splitlines()
        for line in lines:
            name, _, value = line.partition("=")
            if name.strip() == "VIRUSTOTAL_API_KEY":
                api_key = value.strip().strip("\"'").strip()
    if not api_key:
        raise ValueError("Укажи VIRUSTOTAL_API_KEY в .env.")

    request = Request(f"https://www.virustotal.com/api/v3/files/{sha256}")
    request.add_unredirected_header("x-apikey", api_key)
    try:
        with urlopen(request, timeout=15) as response:
            data = json.load(response)
    except HTTPError as error:
        if error.fp is not None:
            error.close()
        if error.code == 404:
            return {"status": "not_found", "sha256": sha256}
        if error.code == 429:
            raise ValueError("Достигнут лимит запросов VirusTotal (429).")
        raise ValueError(f"VirusTotal вернул HTTP {error.code}.")
    except (OSError, HTTPException):
        raise ValueError("Не удалось получить ответ от VirusTotal.")
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("VirusTotal вернул невалидный JSON.")

    try:
        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats") or {}
        timestamp = attributes.get("last_analysis_date")
        analysis_date = None
        if timestamp is not None:
            analysis_date = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        return {
            "status": "found",
            "sha256": sha256,
            "malicious": stats.get("malicious"),
            "suspicious": stats.get("suspicious"),
            "last_analysis_at": analysis_date,
        }
    except (AttributeError, KeyError, TypeError, ValueError, OSError, OverflowError):
        raise ValueError("VirusTotal вернул ответ неожиданного формата.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Поиск отчёта VirusTotal по SHA-256.")
    parser.add_argument("sha256", help="хеш файла")
    args = parser.parse_args()
    try:
        result = lookup_file_hash(args.sha256)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Ошибка - {error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
