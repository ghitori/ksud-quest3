#!/usr/bin/env python3
"""Update roms.tsv from the cocaine.trade Quest 3 firmware table."""
from __future__ import annotations

import argparse
import csv
import html
import sys
import time
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

PAGE_URL = "https://cocaine.trade/Quest_3_firmware"
BASELINE_BUILD = "51943020036500520"
FIELDS = [
    "build_id",
    "release",
    "version",
    "runtime_version",
    "build_date",
    "fingerprint",
    "sha256",
    "url",
]
UA = "Mozilla/5.0 (ksud-quest3 rom list updater)"


class FirmwareTableParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.in_tbody = False
        self.in_tr = False
        self.in_td = False
        self.url = ""
        self.cell = ""
        self.cells: list[str] = []
        self.rows: list[list] = []

    def close_cell(self):
        if self.in_td:
            self.cells.append(self.cell.strip())
            self.in_td = False
            self.cell = ""

    def close_row(self):
        self.close_cell()
        if self.in_tr and self.cells:
            self.rows.append([self.cells, self.url])
        self.in_tr = False
        self.cells = []
        self.url = ""

    def handle_starttag(self, tag, attrs):
        if tag == "tbody":
            self.in_tbody = True
        elif tag == "tr" and self.in_tbody:
            self.close_row()
            self.in_tr = True
        elif tag == "td" and self.in_tr:
            self.close_cell()
            self.in_td = True
            self.cell = ""
        elif tag == "a" and self.in_tr and self.in_td and not self.cells:
            href = dict(attrs).get("href", "")
            if href:
                self.url = html.unescape(href).replace(" ", "%20")

    def handle_data(self, data):
        if self.in_td:
            self.cell += data

    def handle_endtag(self, tag):
        if tag == "td" and self.in_td:
            self.close_cell()
        elif tag == "tr" and self.in_tr:
            self.close_row()
        elif tag == "tbody":
            self.close_row()
            self.in_tbody = False

    def finish(self):
        self.close_row()


def fetch_page(url: str) -> str:
    last = None
    for attempt in range(5):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.read().decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(2 + attempt * 2)
    raise RuntimeError(f"failed to fetch {url}: {last}")


def parse_rows(page: str) -> list[dict]:
    parser = FirmwareTableParser()
    parser.feed(page)
    parser.finish()
    rows = []
    for cells, url in parser.rows:
        if len(cells) < 7:
            continue
        build_id = cells[0].strip()
        if not (len(build_id) == 17 and build_id.isdigit()):
            continue
        if int(build_id) < int(BASELINE_BUILD):
            continue
        if not url:
            url = f"https://files.cocaine.trade/firmware/meta/Quest%203/q3_{build_id}.zip"
        rows.append(
            {
                "build_id": build_id,
                "release": cells[1],
                "version": cells[2],
                "runtime_version": cells[3],
                "build_date": cells[4],
                "fingerprint": cells[5],
                "sha256": cells[6],
                "url": url,
            }
        )
    if not rows:
        raise RuntimeError("no Quest 3 firmware rows parsed")
    rows.sort(key=lambda r: int(r["build_id"]), reverse=True)
    return rows


def render_tsv(rows: list[dict]) -> str:
    from io import StringIO

    buf = StringIO()
    writer = csv.DictWriter(
        buf, fieldnames=FIELDS, delimiter="\t", lineterminator="\n"
    )
    writer.writeheader()
    for row in rows:
        writer.writerow({field: row.get(field, "") for field in FIELDS})
    return buf.getvalue()


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--roms", default=str(root / "roms.tsv"))
    ap.add_argument("--url", default=PAGE_URL)
    args = ap.parse_args()

    page = fetch_page(args.url)
    page_rows = parse_rows(page)
    path = Path(args.roms)
    old = path.read_text() if path.exists() else ""
    existing = {}
    if old:
        with path.open(newline="") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                bid = row.get("build_id", "").strip()
                if bid:
                    existing[bid] = {field: row.get(field, "") for field in FIELDS}
    old_ids = set(existing)
    merged = dict(existing)
    for row in page_rows:
        merged[row["build_id"]] = row
    rows = sorted(merged.values(), key=lambda r: int(r["build_id"]), reverse=True)
    content = render_tsv(rows)
    if old == content:
        print(f"[*] roms.tsv unchanged ({len(rows)} builds)")
        return 0
    path.write_text(content)
    new_ids = [r["build_id"] for r in page_rows if r["build_id"] not in old_ids]
    print(f"[+] updated {path} with {len(rows)} builds")
    if new_ids:
        print("[+] new builds:", ", ".join(new_ids))
    return 0


if __name__ == "__main__":
    sys.exit(main())
