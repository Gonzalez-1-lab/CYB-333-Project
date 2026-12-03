# KEV Watch

KEV Watch is a Python script I wrote for CYB333 Security Automation. It checks a list of installed software against the CISA Known Exploited Vulnerabilities (KEV) catalog, which lists vulnerabilities that attackers are already using, and then writes a CSV report and an HTML report so the most urgent fixes are easy to see. It also keeps a log of every run and can be scheduled to run each day on Windows.

The tool downloads the catalog as JSON, reads your inventory from a CSV file, and matches the two by vendor and product name. Each match shows the CVE, the vulnerability name, the action CISA requires, the due date, whether that date has passed, and whether the vulnerability is known to be used in ransomware attacks. Results are sorted with the earliest due date first. If the download fails the script retries three times and then falls back to the last saved copy of the catalog.

## Requirements

You need Python 3.9 or newer and an internet connection for the live download. The script only uses the Python standard library, so there is nothing to install with pip. No API key is needed because the catalog is public. I developed it in an Anaconda environment named secauto on Windows.

## Setup and usage

Clone the repository, open Anaconda Prompt, and move into the kev_watch folder.

```
conda activate secauto
cd path\to\cyb333-security-automation\kev_watch
```

To try it without internet, run it on the included sample catalog.

```
python kev_watch.py --catalog-file sample_data/sample_kev.json
```

To run it with the real catalog and the sample inventory, use the plain command.

```
python kev_watch.py
```

The reports are saved in the reports folder as kev_report_YYYY-MM-DD.csv and kev_report_YYYY-MM-DD.html, the log is saved to logs/kev_watch.log, and the last downloaded catalog is kept in data/. Open the HTML report in a browser to read it.

You can point the script at your own inventory and change a few settings with options.

```
python kev_watch.py --inventory my_inventory.csv
python kev_watch.py --offline
python kev_watch.py --output-dir C:\kev_reports --timeout 60
```

The --offline option skips the download and uses the saved catalog, and --timeout sets how many seconds to wait for the download (30 by default).

## Inventory format

The inventory is a CSV file whose first row has the column names hostname, vendor, product, and version, as in the included inventory.csv.

```
hostname,vendor,product,version
WS-001,Microsoft,Windows,10 22H2
SRV-WEB01,Apache,Log4j2,2.14.1
```

## Running it every day

Open run_kev_watch.bat and make sure the path to python.exe matches your secauto environment, then create the scheduled task from Command Prompt.

```
schtasks /create /tn "KEV Watch Daily" /tr "C:\path\to\kev_watch\run_kev_watch.bat" /sc daily /st 08:00
schtasks /run /tn "KEV Watch Daily"
```

The second command starts the task right away so you can check that the log file and reports were created.

## Tests

The unit tests cover name matching, due date status, file loading, download errors, and the report output, and they run without internet.

```
python -m unittest discover tests
```

## Limitations

The KEV catalog does not list affected versions, so a match means the product has a known exploited vulnerability and not that your exact version is affected. Check the version against the vendor advisory before acting on a result. Product names that CISA writes very differently from the inventory can be missed, and the ALIASES dictionary in kev_watch.py can be extended for those. The CSV report adds an apostrophe in front of cells that start with a formula character, but OWASP says this is not fully reliable if the file is saved and reopened in Excel, so open the reports to read them and do not edit and resave them.

## Files

kev_watch.py is the main program, inventory.csv is a sample inventory, sample_data/sample_kev.json is a small simplified catalog for offline testing and is not the real catalog, tests/test_kev_watch.py holds the unit tests, and run_kev_watch.bat is what Task Scheduler runs.

## Author

Michael Gonzalez, CYB333 Security Automation, National University. Data comes from the CISA Known Exploited Vulnerabilities catalog at https://www.cisa.gov/known-exploited-vulnerabilities-catalog.
