import argparse
import json
from email import policy
from email.parser import BytesHeaderParser
from pathlib import Path


def check_email_headers(eml: Path, corporate_domains: list[str]) -> dict:
    trusted = {domain.strip().lower().rstrip(".") for domain in corporate_domains if domain.strip()}
    if not trusted or "" in trusted:
        raise ValueError("Укажи корпоративные домены.")

    with eml.open("rb") as file:
        message = BytesHeaderParser(policy=policy.default).parse(file)

    domains = {}
    headers_with_errors = []
    for name in ("From", "Reply-To"):
        try:
            headers = message.get_all(name, [])
            addresses = [address for header in headers for address in header.addresses]
        except (IndexError, ValueError):
            domains[name] = set()
            headers_with_errors.append(name)
            continue
        domains[name] = {
            address.domain.lower().rstrip(".") for address in addresses if address.domain
        }
        if (
            len(headers) > 1
            or (name == "From" and not headers)
            or (headers and not domains[name])
            or any(header.defects for header in headers)
        ):
            headers_with_errors.append(name)

    from_domains = domains["From"]
    reply_to_domains = domains["Reply-To"]
    return {
        "from_domains": sorted(from_domains),
        "reply_to_domains": sorted(reply_to_domains),
        "from_external_domains": sorted(from_domains - trusted),
        "reply_to_external_domains": sorted(reply_to_domains - trusted),
        "reply_to_differs": (
            from_domains != reply_to_domains
            if from_domains and reply_to_domains and not headers_with_errors else None
        ),
        "headers_with_errors": headers_with_errors,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Проверка доменов в заголовках письма.")
    parser.add_argument("eml", help="путь к файлу .eml")
    parser.add_argument("domains", nargs="+", help="корпоративные домены")
    args = parser.parse_args()

    try:
        result = check_email_headers(Path(args.eml), args.domains)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Ошибка - {error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
