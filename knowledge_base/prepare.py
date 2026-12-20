import json
import re
from pathlib import Path


BASE = Path(__file__).resolve().parent
MAX_LENGTH = 800


if __name__ == "__main__":
    documents = sorted(BASE.glob("*.md"))
    if not documents:
        raise SystemExit("В knowledge_base нет документов Markdown.")

    chunks = []
    for path in documents:
        text = path.read_text(encoding="utf-8-sig").strip()
        header, *sections = re.split(r"^##[ \t]+", text, flags=re.MULTILINE)
        if not header.startswith("# ") or not sections:
            raise SystemExit(f"{path.name} - нужны заголовок # и разделы ##.")

        title, *lines = header.splitlines()
        sources = [line.strip() for line in lines if line.strip()]
        if not title[2:].strip() or any(not url.startswith(("https://", "http://")) for url in sources):
            raise SystemExit(f"{path.name} - до первого раздела допустимы только название и ссылки.")

        number = 0
        for section in sections:
            heading, _, body = section.partition("\n")
            if not heading.strip() or not body.strip():
                raise SystemExit(f"{path.name} - пустой раздел {heading}.")

            body = body.strip()
            while body:
                end = MAX_LENGTH
                if len(body) > MAX_LENGTH:
                    window = body[:MAX_LENGTH + 1]
                    for boundary in (r"\n\s*\n", r"(?<=[.!?])\s", r"\s"):
                        breaks = list(re.finditer(boundary, window))
                        if breaks:
                            end = breaks[-1].start()
                            break
                number += 1
                chunks.append({
                    "id": f"{path.stem}-{number}",
                    "document": path.name,
                    "title": title[2:].strip(),
                    "section": heading.strip(),
                    "sources": sources,
                    "text": body[:end].strip(),
                })
                body = body[end:].lstrip()

    with (BASE / "chunks.jsonl").open("w", encoding="utf-8", newline="\n") as output:
        for chunk in chunks:
            output.write(json.dumps(chunk, ensure_ascii=False) + "\n")
    print(f"Документов - {len(documents)}, фрагментов - {len(chunks)}.")
