# Server Log Analyzer 📊

A Python utility to parse Apache/Nginx access logs and generate a statistical report. Identifies top visitors, HTTP status codes (errors), and bot traffic.

*Una utility Python per analizzare i log di accesso Apache/Nginx e generare un report statistico. Identifica i visitatori top, i codici di stato HTTP (errori) e il traffico bot.*

## Features / Caratteristiche

- **Fast Parsing**: Uses Regex to process compliant Combined Log Format files.
- **Bot Detection**: Identifies crawlers by User-Agent.
- **Security Check**: Quickly spots 404/403 errors and top IPs.

## Usage / Utilizzo

```bash
python log_analyzer.py sample_access.log
```

## Example Output

```text
========================================
 SERVER LOG ANALYSIS REPORT
========================================
Total Requests: 5
Bot Traffic:    2 requests

STATUS CODES:
- 200: 3
- 403: 1
- 404: 1
```
