"""
Assignment #8 - Process a memory dump and extract all relevant strings
Name: Your Name
Date: YYYY-MM-DD
Assignment: 8

Goal (short): Read a memory dump in chunks, find Emails / URLs / Generic words / Malware names, count them, and export one CSV.
"""

import os, re, csv

# ---- Settings ----
FILE_PATH = r"C:\Users\사용자\Desktop\CYBV473\assignment-8-extract-words-main\assignment-8-extract-words-main\dumps\memdump.bin"  # <- change this
CHUNK = 1024 * 1024   # 1MB
OVERLAP = 1024        # to catch matches across boundaries
OUT_CSV = os.path.join("docs", "memdump_results.csv")

# ---- Regex ----
# Keep patterns simple and readable (similar to course samples)
EMAIL_RE = re.compile(b"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
URL_RE   = re.compile(b"(?:https?|ftp)://[^\s\"'<>]+", re.IGNORECASE)
# Generic words: base guide was [a-zA-Z]{5,15}; allow a bit wider to catch useful tokens
WORD_RE  = re.compile(b"[A-Za-z]{5,30}")
# Malware (basic families + simple variants)
MAL_RE   = re.compile(
    b"\b("
    b"Beagle|"
    b"Mydoom(?:\.[A-Za-z0-9]+){0,2}|"
    b"Korgo(?:\s*Worm)?|"
    b"Linux\.Ramen\.Worm|"
    b"Trojan|"
    b"Backdoor"
    b")\b", re.IGNORECASE)

# ---- Counters ----
emails  = {}
urls    = {}
words   = {}
malware = {}

# small helper
def add(d, k):
    try:
        d[k] += 1
    except KeyError:
        d[k] = 1

# ---- Read & Extract (chunked with overlap) ----
os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)

tail = b""
with open(FILE_PATH, "rb") as f:
    while True:
        block = f.read(CHUNK)
        if not block:
            # process whatever is left in tail (end of file)
            buf = tail
            # scan the whole tail
            for m in EMAIL_RE.findall(buf): add(emails, m.lower())
            for m in URL_RE.findall(buf):   add(urls, m)
            for m in MAL_RE.findall(buf):   add(malware, m)
            for m in WORD_RE.findall(buf):  add(words, m.lower())
            break

        buf = tail + block
        # process everything except the last OVERLAP bytes to avoid double-counting
        scan = buf if OVERLAP == 0 else buf[:-OVERLAP]

        for m in EMAIL_RE.findall(scan): add(emails, m.lower())
        for m in URL_RE.findall(scan):   add(urls, m)
        for m in MAL_RE.findall(scan):   add(malware, m)
        for m in WORD_RE.findall(scan):  add(words, m.lower())

        tail = buf[-OVERLAP:] if OVERLAP else b""

# ---- Build CSV rows ----
rows = []
for k, v in emails.items():  rows.append((k, b"Email",    v))
for k, v in urls.items():    rows.append((k, b"URL",      v))
for k, v in malware.items(): rows.append((k, b"Malware",  v))
for k, v in words.items():   rows.append((k, b"Generic",  v))

# Sort by Frequency desc, then Content asc
rows.sort(key=lambda r: (-r[2], r[0]))

# ---- Write CSV ----
with open(OUT_CSV, "w", newline="", encoding="utf-8") as csvfile:
    w = csv.writer(csvfile)
    w.writerow(["Content", "Type", "Frequency"])
    for content, typ, freq in rows:
        try:
            ctext = content.decode("utf-8")
        except Exception:
            ctext = content.decode("latin-1", errors="replace")
        w.writerow([ctext, typ.decode("ascii"), freq])

print(f"[+] Results written to {OUT_CSV}")
