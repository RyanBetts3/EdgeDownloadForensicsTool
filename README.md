# Edge Download Forensics Tool

Builds a download timeline from a Microsoft Edge (Chromium) `History` database and writes HTML, JSON and CSV reports.

## What it reads

Edge keeps download history in:

```
%LOCALAPPDATA%\Microsoft\Edge\User Data\<Profile>\History
```

From the `downloads` and `downloads_url_chains` tables the tool pulls, for each download:

- the final URL fetched (last entry in the redirect chain) and the full chain
- referrer, tab URL and site URL
- target and current file paths
- start, end and last-opened times (WebKit microseconds since 1601, converted to UTC)
- received and total bytes, state, danger type and interrupt reason (decoded from Chromium's values)
- MIME type, whether the file was opened, and any extension that started it

## Evidence handling

The database is copied to a temporary folder (with any `-wal` or `-journal` file) and parsed from the copy, so the original is never opened or changed. Work on a forensic copy of the profile anyway.

## Usage

```
python3 edge_forensics.py --history /path/to/History --output case01 --format all
```

`--format` takes `html`, `json`, `csv` or `all` (default). Outputs are `case01.html`, `case01.json` and `case01.csv`. The HTML report highlights downloads that did not complete or carry a danger type.

Requires Python 3.9+ and only the standard library.

## Limitations

- Edge only stores what Chromium stores: cleared history, InPrivate sessions and deleted profiles leave nothing in this database.
- Last-opened time only covers files opened from the browser's download UI.
- Correlate with other artefacts (`$MFT`, `$UsnJrnl`, `Zone.Identifier` streams, SmartScreen logs) before drawing conclusions.
