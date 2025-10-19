"""
Assignment #8 - Process a memory dump and extract all relevant strings
Name: wontae kim
Date: 2025-10-19
Assignment: 8

Goal: Read a memory dump in chunks, find Emails / URLs / Generic words / Malware names, count them, and export one CSV.
"""
import os, re, csv                                # os: path and folder management / re: regular expressions / csv: write results to file

# ---- File Paths ----
INPUT_PATH = r"C:\Users\사용자\Desktop\CYBV473\assignment-8-extract-words-main\assignment-8-extract-words-main\dumps\memdump.bin"  # input binary dump
OUTPUT_DIR = r"C:\Users\사용자\Desktop\CYBV473\assignment-8-extract-words-main\assignment-8-extract-words-main\docs"              # folder for output files
OUTPUT_CSV = r"C:\Users\사용자\Desktop\CYBV473\assignment-8-extract-words-main\assignment-8-extract-words-main\docs\memdump_results.csv"  # output CSV file

os.makedirs(OUTPUT_DIR, exist_ok=True)            # create the docs folder if it does not exist / no error if it already exists

# ---- Regular Expressions ----

EMAIL_RE = re.compile(                            # email pattern (byte string)
b"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}", re.IGNORECASE)     # ignore case / '\\.' means a literal dot

URL_RE = re.compile(b"(?:https?|ftp)://\\S+", re.IGNORECASE)       # URL pattern / '\\S+' = one or more non-space characters

WORD_RE = re.compile(b"\\b[A-Za-z]{5,15}\\b")     # generic word (5–15 letters) / '\\b' = word boundary

# Malware names (base keywords + optional variant like .A or .Gen)
malware_keywords = (
    b"(?:Beagle|Mydoom|Korgo\\s*Worm|Linux\\.Ramen\\.Worm|(?:Win[\\s-]*32\\s+)?Trojan|Backdoor)"
)
variant_tail = b"(?:\\.[A-Za-z0-9_-]{1,6})?"      # allows optional tail like '.A' or '.Gen'

MAL_RE = re.compile(malware_keywords + variant_tail, re.IGNORECASE)  # combined pattern / non-capturing groups → findall returns bytes
# --------------------------------------------------------------------

emails, urls, words, malware = {}, {}, {}, {}     # dictionaries to count each type of result

def add(d, k):                                    # add an item to a dictionary / unify duplicates to lowercase
    k = k.lower()                                 # convert byte string to lowercase
    d[k] = d.get(k, 0) + 1                        # if not found, start from 0, otherwise +1 / uses dict.get(key, default)

# ---- Read the Binary File ----
if not os.path.exists(INPUT_PATH):                # check if input file exists
    raise SystemExit(f"[!] File not found: {INPUT_PATH}")  # stop program and print path if not found

with open(INPUT_PATH, "rb") as f:                 # open file in binary mode ('rb')
    data = f.read()                               # read all bytes into a variable

# ---- Apply Regex and Count Matches ----
for m in EMAIL_RE.findall(data): add(emails, m)   # count all email matches
for m in URL_RE.findall(data): add(urls, m)       # count all URL matches
for m in WORD_RE.findall(data): add(words, m)     # count all generic words
for m in MAL_RE.findall(data): add(malware, m)    # count all malware matches (now returns bytes)

# ---- Combine All Results ----
rows = []                                         # empty list to store final results
rows += [(k, "Email", v) for k, v in emails.items()]
rows += [(k, "URL", v) for k, v in urls.items()]
rows += [(k, "Malware", v) for k, v in malware.items()]
rows += [(k, "Generic", v) for k, v in words.items()]

# ---- Bytes to String Helper ----
def b2s(x):                                       # convert bytes to readable string
    return x.decode("utf-8", errors="replace")    # invalid bytes are replaced with '�' to avoid crash

# ---- Sorting Rule ----
def sorting_rule(row):                            # define custom sort rule
    frequency = row[2]                            # first key: frequency (descending)
    content_bytes = row[0]                        # second key: content bytes
    content_text = b2s(content_bytes)             # convert to readable string
    return (-frequency, content_text)             # sort by (-freq) then alphabetically by text

rows.sort(key=sorting_rule)                       # sort the list of results

# ---- Write Results to CSV ----
with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as file:  # open CSV file in write mode
    writer = csv.writer(file)                     # create a CSV writer
    writer.writerow(["Content", "Type", "Frequency"])  # write header row
    for content_bytes, kind, count in rows:       # loop through results
        content_text = b2s(content_bytes)         # convert bytes to string for CSV
        writer.writerow([content_text, kind, count])  # write each row

print(f"Done! Saved to: {OUTPUT_CSV}")            # print confirmation message
