"""KEV Watch

Compares a CSV software inventory against the CISA Known Exploited
Vulnerabilities (KEV) catalog and writes CSV and HTML reports that show
which products need attention first.

Author: Michael Gonzalez
Course: CYB333 Security Automation, National University
"""

import argparse
import csv
import html
import json
import logging
import re
import sys
import time
from datetime import date, datetime
from pathlib import Path
from urllib.request import Request, urlopen

# Public CISA feed. No API key is needed, so nothing secret is stored here.
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
REPORT_DIR = BASE_DIR / "reports"
LOG_DIR = BASE_DIR / "logs"
CACHE_FILE = DATA_DIR / "kev_catalog.json"
LOG_FILE = LOG_DIR / "kev_watch.log"

INVENTORY_COLUMNS = ["hostname", "vendor", "product", "version"]
CATALOG_FIELDS = ["cveID", "vendorProject", "product", "vulnerabilityName",
                  "requiredAction", "dueDate"]
REPORT_COLUMNS = ["hostname", "vendor", "product", "version", "cve_id",
                  "vulnerability_name", "required_action", "due_date",
                  "status", "ransomware_use"]

MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024   # the real file is only a few MB
IGNORED_WORDS = {"inc", "corp", "corporation", "llc", "ltd", "co", "company",
                 "the"}
# Inventory names that differ from the way CISA writes the product
ALIASES = {"chrome": "chromium"}

logger = logging.getLogger("kev_watch")


def setup_logging(log_file=LOG_FILE):
    """Send log messages to the console and to a log file."""
    log_file = Path(log_file)
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logger.setLevel(logging.INFO)
    for old in list(logger.handlers):
        old.close()
        logger.removeHandler(old)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    for handler in (logging.FileHandler(log_file, encoding="utf-8"),
                    logging.StreamHandler()):
        handler.setFormatter(formatter)
        logger.addHandler(handler)


def download_catalog(url=KEV_URL, dest=CACHE_FILE, timeout=30, retries=3):
    """Download the catalog and save it to dest. Returns True on success.

    The file is checked before it is saved so a bad download can never
    replace a good cached copy.
    """
    if not url.lower().startswith("https://"):
        logger.error("Refusing to download from a non-HTTPS address")
        return False

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    request = Request(
        url, headers={
            "User-Agent": "KEV-Watch/1.0 (student project)"})

    for attempt in range(1, retries + 1):
        try:
            logger.info(
                "Downloading KEV catalog (attempt %d of %d)",
                attempt,
                retries)
            with urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise OSError(
                        "unexpected HTTP status %s" %
                        response.status)
                raw = response.read(MAX_DOWNLOAD_BYTES + 1)
            if len(raw) > MAX_DOWNLOAD_BYTES:
                raise ValueError("download is larger than expected")

            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data.get("vulnerabilities"), list):
                raise ValueError("JSON has no vulnerabilities list")

            temp_file = dest.with_suffix(".tmp")
            temp_file.write_bytes(raw)
            temp_file.replace(dest)
            logger.info("Saved catalog with %d entries (version %s)",
                        len(data["vulnerabilities"]),
                        data.get("catalogVersion", "unknown"))
            return True
        except (OSError, ValueError) as error:
            # OSError covers URLError, HTTPError and timeouts, ValueError
            # covers bad JSON
            logger.warning("Download failed: %s", error)
            if attempt < retries:
                time.sleep(2 * attempt)
    return False


def load_catalog(path):
    """Read the catalog file and return the list of vulnerability entries."""
    path = Path(path)
    try:
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, ValueError) as error:
        raise ValueError("Could not read catalog %s (%s)" % (path, error))

    entries = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError("Catalog %s has no vulnerabilities list" % path)

    good = []
    for entry in entries:
        if isinstance(entry, dict) and all(entry.get(f)
                                           for f in CATALOG_FIELDS):
            good.append(entry)
        else:
            logger.warning("Skipped a catalog entry with missing fields")
    return good


def load_inventory(path):
    """Read the CSV inventory and return a list of dictionaries."""
    path = Path(path)
    try:
        file = open(path, newline="", encoding="utf-8-sig")
    except OSError as error:
        raise ValueError("Could not open inventory %s (%s)" % (path, error))

    with file:
        reader = csv.DictReader(file)
        if reader.fieldnames is None:
            raise ValueError("Inventory file is empty")
        reader.fieldnames = [name.strip().lower()
                             for name in reader.fieldnames]
        missing = [c for c in INVENTORY_COLUMNS if c not in reader.fieldnames]
        if missing:
            raise ValueError(
                "Inventory is missing columns " +
                ", ".join(missing))

        items = []
        for number, row in enumerate(reader, start=2):
            row = {key: (value or "").strip()
                   for key, value in row.items() if key}
            if not row.get("vendor") or not row.get("product"):
                logger.warning(
                    "Skipped inventory line %d (empty vendor or product)",
                    number)
                continue
            items.append(row)
    return items


def normalize(text):
    """Lowercase a name and drop punctuation and company words."""
    words = re.sub(r"[^a-z0-9]+", " ", str(text).lower()).split()
    words = [ALIASES.get(w, w) for w in words if w not in IGNORED_WORDS]
    return " ".join(words)


def names_match(first, second):
    """True if two names are equal or one holds the other as whole words."""
    a, b = normalize(first), normalize(second)
    if not a or not b:
        return False
    if a == b:
        return True
    return (" %s " % a) in (" %s " % b) or (" %s " % b) in (" %s " % a)


def status_for(due_date, today=None):
    """Return text that says whether a due date has passed."""
    today = today or date.today()
    try:
        due = datetime.strptime(due_date, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return "Unknown"
    days = (due - today).days
    if days < 0:
        return "OVERDUE by %d days" % -days
    if days == 0:
        return "Due today"
    return "Due in %d days" % days


def match_inventory(inventory, catalog, today=None):
    """Compare every inventory item with every catalog entry.

    The catalog does not list affected versions, so a match means the
    product has a known exploited vulnerability and the version still
    has to be checked against the vendor advisory.
    """
    prepared = [(v, normalize(v["vendorProject"]), normalize(v["product"]))
                for v in catalog]
    matches = []
    for item in inventory:
        for vuln, _vendor, _product in prepared:
            if (names_match(item["vendor"], vuln["vendorProject"])
                    and names_match(item["product"], vuln["product"])):
                matches.append({
                    "hostname": item.get("hostname", ""),
                    "vendor": item["vendor"],
                    "product": item["product"],
                    "version": item.get("version", ""),
                    "cve_id": vuln["cveID"],
                    "vulnerability_name": vuln["vulnerabilityName"],
                    "required_action": vuln["requiredAction"],
                    "due_date": vuln["dueDate"],
                    "status": status_for(vuln["dueDate"], today),
                    "ransomware_use": vuln.get(
                        "knownRansomwareCampaignUse", "Unknown"),
                })
    # most urgent (earliest due date) first
    matches.sort(key=lambda m: (m["due_date"], m["hostname"], m["cve_id"]))
    return matches


def safe_cell(value):
    """Stop spreadsheets from running a cell that starts like a formula."""
    value = str(value)
    if value and value[0] in "=+-@\t\r\n":
        return "'" + value
    return value


def write_csv_report(matches, path):
    """Write the matches to a CSV file."""
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=REPORT_COLUMNS)
        writer.writeheader()
        for match in matches:
            writer.writerow(
                {key: safe_cell(match[key]) for key in REPORT_COLUMNS})


def write_html_report(matches, path, inventory_count):
    """Write the matches to a simple HTML page."""
    hosts = {m["hostname"] for m in matches}
    overdue = sum(1 for m in matches if m["status"].startswith("OVERDUE"))
    ransomware = sum(1 for m in matches if m["ransomware_use"] == "Known")

    rows = []
    for m in matches:
        css = "overdue" if m["status"].startswith("OVERDUE") else ""
        cells = "".join("<td>%s</td>" %
                        html.escape(str(m[key])) for key in REPORT_COLUMNS)
        rows.append('<tr class="%s">%s</tr>' % (css, cells))
    headers = "".join("<th>%s</th>" % html.escape(c.replace("_", " ").title())
                      for c in REPORT_COLUMNS)

    page = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>KEV Watch Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 24px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
th, td {{ border: 1px solid #bbb; padding: 6px; text-align: left;
  vertical-align: top; }}
th {{ background: #1f3a5f; color: white; }}
tr.overdue td {{ background: #fde8e8; }}
</style>
</head>
<body>
<h1>KEV Watch Report</h1>
<p>Generated {generated}. Inventory items checked {inventory_count}.
Matches found {total} across {host_count} hosts. Overdue {overdue}.
Linked to ransomware campaigns {ransomware}.</p>
<p>The catalog does not list affected versions, so check each version
against the vendor advisory.</p>
<table>
<tr>{headers}</tr>
{rows}
</table>
</body>
</html>
""".format(generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
           inventory_count=inventory_count, total=len(matches),
           host_count=len(hosts), overdue=overdue, ransomware=ransomware,
           headers=headers, rows="\n".join(rows))
    Path(path).write_text(page, encoding="utf-8")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Match a software inventory against the CISA KEV catalog.")
    parser.add_argument("--inventory", default=str(BASE_DIR / "inventory.csv"),
                        help="CSV with hostname, vendor, product, version")
    parser.add_argument("--catalog-file",
                        help="use this local catalog JSON, no download")
    parser.add_argument("--offline", action="store_true",
                        help="skip the download, use the saved catalog copy")
    parser.add_argument("--output-dir", default=str(REPORT_DIR),
                        help="folder for the CSV and HTML reports")
    parser.add_argument("--timeout", type=int, default=30,
                        help="download timeout in seconds")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    setup_logging()
    logger.info("KEV Watch started")

    # Step 1, decide which catalog file to use
    if args.catalog_file:
        catalog_path = Path(args.catalog_file)
        logger.info("Using local catalog file %s", catalog_path)
    elif args.offline:
        catalog_path = CACHE_FILE
        logger.info("Offline mode, using saved catalog copy")
    elif download_catalog(timeout=args.timeout):
        catalog_path = CACHE_FILE
    elif CACHE_FILE.exists():
        logger.warning(
            "Using the older saved catalog copy because the download failed")
        catalog_path = CACHE_FILE
    else:
        logger.error(
            "No catalog available. Check the internet connection "
            "and try again")
        return 1

    # Step 2, load both files
    try:
        catalog = load_catalog(catalog_path)
        inventory = load_inventory(args.inventory)
    except ValueError as error:
        logger.error("%s", error)
        return 1
    logger.info("Loaded %d catalog entries and %d inventory items",
                len(catalog), len(inventory))

    # Step 3, match and write the reports
    matches = match_inventory(inventory, catalog)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = date.today().isoformat()
    csv_path = output_dir / ("kev_report_%s.csv" % stamp)
    html_path = output_dir / ("kev_report_%s.html" % stamp)
    try:
        write_csv_report(matches, csv_path)
        write_html_report(matches, html_path, len(inventory))
    except OSError as error:
        logger.error("Could not write the reports (%s)", error)
        return 1

    overdue = sum(1 for m in matches if m["status"].startswith("OVERDUE"))
    logger.info("Found %d matches, %d overdue", len(matches), overdue)
    logger.info("Reports saved to %s and %s", csv_path, html_path)
    logger.info("KEV Watch finished")
    return 0


if __name__ == "__main__":
    sys.exit(main())
