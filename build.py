#!/usr/bin/env python3
"""Build the passphrase-locked itinerary page (index.html) from a fresh read of the Google Doc.

The repo and its GitHub Pages site are public, so nothing readable is stored here:
index.html holds only AES-GCM ciphertext (key = PBKDF2-SHA256 of the passphrase).
The previous itinerary is recovered by decrypting index.html, to report what changed.

  ITIN_PASSPHRASE=... python3 build.py --from RAW.json   # RAW.json: {"modifiedTime","title","fileContent"}
                                                          # from the Drive connector; keep it OUTSIDE the repo
  ITIN_PASSPHRASE=... python3 build.py --rebuild          # re-encrypt current data after a template change
  ITIN_PASSPHRASE=... python3 build.py --rebuild --extras X.json
      # set tile add-ons (notes, map pop-ups) kept INSIDE the encrypted data and carried over on every
      # sync: [{"date":"YYYY-MM-DD","match":"<text in tile title>","notesTitle","notes":[...],
      #         "mapLabel","mapCaption","mapAlt","mapFile":"/path/outside/repo.jpg"}]
Confirmation/order numbers are shown in full: they exist only inside the encrypted page.
"""
import base64
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = Path(__file__).parent
SALT_FILE = ROOT / "salt.txt"   # not secret; fixed so devices that unlocked once stay unlocked after updates
ITER = 1_000_000
MARK = re.compile(r"const BLOB=(\{.*?\});//BLOB", re.S)


def clean(s: str) -> str:
    # The doc export escapes markdown punctuation (\#, \~, \!, \[, 1\.) and bolds with **.
    s = re.sub(r"\\+([^\w\s]|_)", r"\1", s)
    s = s.replace("**", "").replace("*", "")  # bold and italic markers
    return re.sub(r"\s+", " ", s).strip()


def split_steps(desc: str):
    """'1. foo 2. bar 3. baz' -> ['foo', 'bar', 'baz'] when the text starts with '1. '."""
    if not desc.startswith("1. "):
        return None
    parts, n, rest = [], 1, desc[3:]
    while True:
        m = re.search(rf"\s{n + 1}\. (?=[A-Z])", rest)
        if not m:
            parts.append(rest.strip())
            return parts if len(parts) > 1 else None
        parts.append(rest[: m.start()].strip())
        rest, n = rest[m.end():], n + 1


def parse(md: str):
    days, day = [], None
    for raw in md.splitlines():
        line = raw.strip()
        if line.startswith("#"):
            text = clean(line.lstrip("#"))
            if not text:
                continue
            left, _, sub = text.partition(" — ")
            m = re.match(r"(Day\s*\d+)\s*:\s*(.+)", left)
            date_iso = None
            label, date_txt = (m.group(1), m.group(2)) if m else (left, "")
            try:
                date_iso = dt.datetime.strptime(date_txt.strip(), "%A, %B %d, %Y").date().isoformat()
            except ValueError:
                pass
            day = {"label": label, "dateText": date_txt.strip(), "date": date_iso,
                   "title": sub.strip(), "notes": [], "items": []}
            days.append(day)
        elif day is None:
            continue
        elif re.match(r"[-*]\s", line) or (line and not line.startswith("|") and clean(line)):
            # bullets and plain paragraphs under a day heading become day notes ("Label: text")
            body = line[2:] if re.match(r"[-*]\s", line) else line
            m = re.match(r"\s*\*\*([^*]{1,40}?):\*\*\s*(.*)", body)
            if m:  # "**Label:** text" -> keep bold inside text as \x01...\x02 for the page to render
                rest = re.sub(r"\*\*(.+?)\*\*", "\x01\\1\x02", m.group(2))
                day["notes"].append({"label": clean(m.group(1)), "text": clean(rest)})
                continue
            text = clean(body)
            k, sep, v = text.partition(":")
            if sep and len(k) < 30:
                day["notes"].append({"label": k.strip(), "text": v.strip()})
            else:
                day["notes"].append({"label": "", "text": text})
        elif line.startswith("|"):
            cells = [clean(c) for c in line.strip("|").split("|")]
            if len(cells) < 3 or not any(cells) or re.fullmatch(r":?-+:?", cells[0] or "-"):
                continue
            if cells[0].lower() == "time" and cells[1].lower() in ("excursion", "activity"):
                continue
            time, title, desc = cells[0], cells[1], " | ".join(cells[2:])
            key = f"{day['date'] or day['label']}|{time}|{title}"
            day["items"].append({
                "id": hashlib.sha1(key.encode()).hexdigest()[:10],
                "time": time, "title": title, "desc": desc, "steps": split_steps(desc),
            })
    return [d for d in days if d["items"] or d["notes"]]


def b64(b): return base64.b64encode(b).decode()


def key(passphrase: str) -> bytes:
    if not SALT_FILE.exists():
        SALT_FILE.write_text(os.urandom(16).hex() + "\n")
    salt = bytes.fromhex(SALT_FILE.read_text().strip())
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(passphrase.encode()), salt


def encrypt(data: dict, passphrase: str) -> dict:
    k, salt = key(passphrase)
    iv = os.urandom(12)
    ct = AESGCM(k).encrypt(iv, json.dumps(data, ensure_ascii=False).encode(), None)
    return {"v": 1, "iter": ITER, "salt": b64(salt), "iv": b64(iv), "ct": b64(ct)}


def decrypt_current(passphrase: str):
    page = ROOT / "index.html"
    m = page.exists() and MARK.search(page.read_text())
    if not m:
        return None
    blob = json.loads(m.group(1))
    k, _ = key(passphrase)
    pt = AESGCM(k).decrypt(base64.b64decode(blob["iv"]), base64.b64decode(blob["ct"]), None)
    return json.loads(pt)


def diff(old, new):
    def flat(d):
        return {it["id"]: (day["label"], it["time"], it["title"], it["desc"])
                for day in d["days"] for it in day["items"]}
    a, b = flat(old), flat(new)
    out = [f"+ added   {b[i][0]} {b[i][1]} {b[i][2]}" for i in b if i not in a]
    out += [f"- removed {a[i][0]} {a[i][1]} {a[i][2]}" for i in a if i not in b]
    out += [f"~ details {b[i][0]} {b[i][1]} {b[i][2]}" for i in b if i in a and a[i] != b[i]]
    on = {d["label"]: (d["title"], d["notes"]) for d in old["days"]}
    out += [f"~ day heading/notes {d['label']}" for d in new["days"] if on.get(d["label"]) != (d["title"], d["notes"])]
    return out


def main():
    pw = os.environ.get("ITIN_PASSPHRASE")
    if not pw:
        sys.exit("Set ITIN_PASSPHRASE")
    old = decrypt_current(pw)
    if "--from" in sys.argv:
        raw = json.loads(Path(sys.argv[sys.argv.index("--from") + 1]).read_text())
        days = parse(raw["fileContent"])
        dates = [d["date"] for d in days if d["date"]]
        new = {"title": clean(raw.get("title", "")), "docModified": raw.get("modifiedTime"),
               "range": [min(dates), max(dates)] if dates else None, "days": days}
        if old:
            changes = diff(old, new) + (["~ title"] if old.get("title") != new["title"] else [])
            if not changes:
                print("Doc content unchanged; index.html left as is.")
                return
            print("Doc content CHANGED:\n  " + "\n  ".join(changes))
        data = new
        data["extras"] = (old or {}).get("extras", [])
    elif "--rebuild" in sys.argv and old:
        data = old
    else:
        sys.exit("Use --from RAW.json, or --rebuild when index.html exists")
    if "--extras" in sys.argv:
        ex = json.loads(Path(sys.argv[sys.argv.index("--extras") + 1]).read_text())
        for x in ex:
            f = x.pop("mapFile", None)
            if f:
                x["map"] = "data:image/jpeg;base64," + b64(Path(f).read_bytes())
        data["extras"] = ex
    for x in data.get("extras", []):
        hit = [it["title"] for d in data["days"] if d["date"] == x["date"]
               for it in d["items"] if x["match"].lower() in it["title"].lower()]
        print(f"extra '{x['match']}' on {x['date']}: " + (", ".join(hit) or "NO MATCHING TILE (not shown)"))
    if not data["days"]:
        sys.exit("Parsed 0 days: doc layout changed? Not writing.")
    blob = json.dumps(encrypt(data, pw))
    tpl = (ROOT / "template.html").read_text()
    (ROOT / "index.html").write_text(tpl.replace("const BLOB=null;//BLOB", f"const BLOB={blob};//BLOB"))
    assert decrypt_current(pw) == data
    n = sum(len(d["items"]) for d in data["days"])
    print(f"Built encrypted index.html: {len(data['days'])} days, {n} items (doc modified {data['docModified']})")


if __name__ == "__main__":
    main()
