#!/usr/bin/env python3
"""
Microsoft Edge download forensics.

Reads the download history from a Chromium-based Edge "History" SQLite
database and builds a timeline with HTML, JSON and CSV reports.

Edge keeps its download history in:
    %LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\<Profile>\\History

The database is opened from a temporary copy, read-only, so the evidence file
(and any -wal / -journal file next to it) is never modified.
"""

import argparse
import csv
import html
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

# Chromium/WebKit timestamps: microseconds since 1601-01-01 UTC.
WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# components/download/public/common/download_interrupt_reason_values.h
INTERRUPT_REASONS = {
    0: "NONE",
    1: "FILE_FAILED",
    2: "FILE_ACCESS_DENIED",
    3: "FILE_NO_SPACE",
    5: "FILE_NAME_TOO_LONG",
    6: "FILE_TOO_LARGE",
    7: "FILE_VIRUS_INFECTED",
    10: "FILE_TRANSIENT_ERROR",
    11: "FILE_BLOCKED",
    12: "FILE_SECURITY_CHECK_FAILED",
    13: "FILE_TOO_SHORT",
    14: "FILE_HASH_MISMATCH",
    15: "FILE_SAME_AS_SOURCE",
    20: "NETWORK_FAILED",
    21: "NETWORK_TIMEOUT",
    22: "NETWORK_DISCONNECTED",
    23: "NETWORK_SERVER_DOWN",
    24: "NETWORK_INVALID_REQUEST",
    30: "SERVER_FAILED",
    31: "SERVER_NO_RANGE",
    33: "SERVER_BAD_CONTENT",
    34: "SERVER_UNAUTHORIZED",
    35: "SERVER_CERT_PROBLEM",
    36: "SERVER_FORBIDDEN",
    37: "SERVER_UNREACHABLE",
    38: "SERVER_CONTENT_LENGTH_MISMATCH",
    39: "SERVER_CROSS_ORIGIN_REDIRECT",
    40: "USER_CANCELED",
    41: "USER_SHUTDOWN",
    50: "CRASH",
}

# components/history/core/browser/download_constants / download_database.cc
DOWNLOAD_STATES = {
    0: "IN_PROGRESS",
    1: "COMPLETE",
    2: "CANCELLED",
    3: "INTERRUPTED",  # legacy value
    4: "INTERRUPTED",
}

# components/download/public/common/download_danger_type.h (stored values)
DANGER_TYPES = {
    0: "NOT_DANGEROUS",
    1: "DANGEROUS_FILE",
    2: "DANGEROUS_URL",
    3: "DANGEROUS_CONTENT",
    4: "MAYBE_DANGEROUS_CONTENT",
    5: "UNCOMMON_CONTENT",
    6: "USER_VALIDATED",
    7: "DANGEROUS_HOST",
    8: "POTENTIALLY_UNWANTED",
}

# Columns we read when present. Older and newer Edge builds differ, so the
# query is built from whatever the database actually has.
WANTED_COLUMNS = [
    "id", "guid", "current_path", "target_path", "start_time", "end_time",
    "received_bytes", "total_bytes", "state", "danger_type",
    "interrupt_reason", "opened", "last_access_time", "referrer",
    "site_url", "tab_url", "tab_referrer_url", "mime_type",
    "original_mime_type", "by_ext_id", "by_ext_name",
]


def webkit_to_datetime(value: Optional[int]) -> Optional[datetime]:
    """Convert a WebKit timestamp to an aware UTC datetime (0 or None -> None)."""
    if not value:
        return None
    try:
        return WEBKIT_EPOCH + timedelta(microseconds=int(value))
    except (OverflowError, ValueError, TypeError):
        return None


def describe(table: Dict[int, str], code: Optional[int]) -> str:
    if code is None:
        return ""
    return table.get(code, f"UNKNOWN_{code}")


class HistoryParser:
    """Extracts downloads from an Edge History database without modifying it."""

    def __init__(self, db_path: str):
        self.db_path = db_path

    def _copy_to_temp(self) -> str:
        tmp_dir = tempfile.mkdtemp(prefix="edge_history_")
        dst = os.path.join(tmp_dir, "History")
        shutil.copy2(self.db_path, dst)
        # Copy the WAL / journal too, so uncommitted rows are visible in the copy.
        for suffix in ("-wal", "-journal"):
            side = self.db_path + suffix
            if os.path.exists(side):
                shutil.copy2(side, dst + suffix)
        return dst

    @staticmethod
    def _columns(conn: sqlite3.Connection, table: str) -> List[str]:
        return [row[1] for row in conn.execute(f"PRAGMA table_info({table})")]

    def extract_downloads(self) -> List[Dict]:
        if not os.path.isfile(self.db_path):
            raise FileNotFoundError(f"History database not found: {self.db_path}")

        copy_path = self._copy_to_temp()
        try:
            conn = sqlite3.connect(copy_path)
            try:
                return self._read(conn)
            finally:
                conn.close()
        finally:
            shutil.rmtree(os.path.dirname(copy_path), ignore_errors=True)

    def _read(self, conn: sqlite3.Connection) -> List[Dict]:
        available = self._columns(conn, "downloads")
        if not available:
            raise ValueError("No 'downloads' table: is this an Edge/Chromium History file?")
        cols = [c for c in WANTED_COLUMNS if c in available]

        chains = self._url_chains(conn)

        downloads = []
        for row in conn.execute(f"SELECT {', '.join(cols)} FROM downloads ORDER BY start_time"):
            rec = dict(zip(cols, row))
            chain = chains.get(rec.get("id"), [])
            downloads.append({
                "download_id": rec.get("id"),
                "guid": rec.get("guid"),
                # The URL actually fetched is the last entry in the redirect chain.
                "url": chain[-1] if chain else rec.get("tab_url"),
                "url_chain": chain,
                "referrer": rec.get("referrer"),
                "tab_url": rec.get("tab_url"),
                "site_url": rec.get("site_url"),
                "file_path": rec.get("target_path") or rec.get("current_path"),
                "current_path": rec.get("current_path"),
                "start_time": webkit_to_datetime(rec.get("start_time")),
                "end_time": webkit_to_datetime(rec.get("end_time")),
                "last_access_time": webkit_to_datetime(rec.get("last_access_time")),
                "received_bytes": rec.get("received_bytes"),
                "total_bytes": rec.get("total_bytes"),
                "state": describe(DOWNLOAD_STATES, rec.get("state")),
                "danger_type": describe(DANGER_TYPES, rec.get("danger_type")),
                "interrupt_reason": rec.get("interrupt_reason") or 0,
                "interrupt_text": describe(INTERRUPT_REASONS, rec.get("interrupt_reason") or 0),
                "opened": bool(rec.get("opened")) if "opened" in rec else None,
                "mime_type": rec.get("mime_type"),
                "by_extension": rec.get("by_ext_name") or rec.get("by_ext_id") or None,
            })
        return downloads

    def _url_chains(self, conn: sqlite3.Connection) -> Dict[int, List[str]]:
        if not self._columns(conn, "downloads_url_chains"):
            return {}
        chains: Dict[int, List[str]] = {}
        for dl_id, _idx, url in conn.execute(
                "SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index"):
            chains.setdefault(dl_id, []).append(url)
        return chains


class TimelineBuilder:
    """Turns download records into start / end / last-opened events."""

    EVENT_FIELDS = (
        ("start_time", "download_start"),
        ("end_time", "download_end"),
        ("last_access_time", "file_last_opened_from_browser"),
    )

    def __init__(self):
        self.events: List[Dict] = []

    def add_downloads(self, downloads: List[Dict], source: str):
        for dl in downloads:
            for field, event_type in self.EVENT_FIELDS:
                if dl.get(field):
                    self.events.append({
                        "timestamp": dl[field],
                        "event_type": event_type,
                        "source": source,
                        "data": dl,
                    })

    def build_timeline(self) -> List[Dict]:
        return sorted(self.events, key=lambda e: e["timestamp"])


def _jsonable(obj):
    if isinstance(obj, datetime):
        return obj.isoformat()
    return str(obj)


class ReportGenerator:
    def __init__(self, timeline: List[Dict], downloads: List[Dict]):
        self.timeline = timeline
        self.downloads = downloads

    def generate_json(self, path: str):
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"downloads": self.downloads, "timeline": [
                {k: v for k, v in e.items() if k != "data"} | {"download_id": e["data"]["download_id"]}
                for e in self.timeline
            ]}, f, indent=2, default=_jsonable)

    def generate_csv(self, path: str):
        fields = ["timestamp", "event_type", "download_id", "url", "file_path", "state",
                  "danger_type", "interrupt_text", "received_bytes", "total_bytes",
                  "referrer", "tab_url", "mime_type", "source"]
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for e in self.timeline:
                d = e["data"]
                w.writerow({
                    "timestamp": e["timestamp"].isoformat(),
                    "event_type": e["event_type"],
                    "source": e["source"],
                    **{k: d.get(k) for k in fields if k in d},
                })

    def generate_html(self, path: str):
        esc = lambda v: html.escape("" if v is None else str(v))  # noqa: E731
        rows = []
        for e in self.timeline:
            d = e["data"]
            flagged = d["state"] != "COMPLETE" or d["danger_type"] not in ("", "NOT_DANGEROUS")
            rows.append(
                f'<tr class="{"flag" if flagged else ""}">'
                f'<td class="ts">{esc(e["timestamp"].strftime("%Y-%m-%d %H:%M:%S.%f UTC"))}</td>'
                f'<td>{esc(e["event_type"])}</td><td>{esc(d["url"])}</td>'
                f'<td>{esc(d["file_path"])}</td><td>{esc(d["state"])}</td>'
                f'<td>{esc(d["danger_type"])}</td><td>{esc(d["interrupt_text"])}</td></tr>'
            )
        complete = sum(1 for d in self.downloads if d["state"] == "COMPLETE")
        doc = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Edge download forensics report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 20px; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
th, td {{ border: 1px solid #ddd; padding: 6px; text-align: left; word-break: break-all; }}
th {{ background: #f2f2f2; }} .ts {{ font-family: monospace; white-space: nowrap; }}
tr.flag {{ background: #fff4e5; }}
</style></head><body>
<h1>Edge download forensics report</h1>
<p>Generated {esc(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))}</p>
<p>Downloads: {len(self.downloads)} &middot; complete: {complete} &middot;
not complete: {len(self.downloads) - complete} &middot; timeline events: {len(self.timeline)}</p>
<table><tr><th>Timestamp (UTC)</th><th>Event</th><th>URL</th><th>File path</th>
<th>State</th><th>Danger type</th><th>Interrupt reason</th></tr>
{''.join(rows)}
</table></body></html>"""
        with open(path, "w", encoding="utf-8") as f:
            f.write(doc)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Microsoft Edge download forensics")
    ap.add_argument("--history", required=True, help="Path to an Edge 'History' SQLite database")
    ap.add_argument("--output", default="edge_downloads", help="Output file prefix")
    ap.add_argument("--format", choices=["html", "json", "csv", "all"], default="all")
    args = ap.parse_args(argv)

    try:
        downloads = HistoryParser(args.history).extract_downloads()
    except (FileNotFoundError, ValueError, sqlite3.DatabaseError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    tb = TimelineBuilder()
    tb.add_downloads(downloads, "edge_history")
    timeline = tb.build_timeline()
    print(f"Found {len(downloads)} downloads, {len(timeline)} timeline events")

    rg = ReportGenerator(timeline, downloads)
    for fmt, fn in (("html", rg.generate_html), ("json", rg.generate_json), ("csv", rg.generate_csv)):
        if args.format in (fmt, "all"):
            out = f"{args.output}.{fmt}"
            fn(out)
            print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
