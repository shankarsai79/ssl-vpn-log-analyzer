# Sample Report Summary

Command:

```bash
python -m src.cli --input sample_logs/ssl_vpn_access.log --output report.json
```

Expected terminal output:

```text
SSL-VPN Log Analyzer Report
Total events processed: 20
Total alerts generated: 14
High severity alerts: 2
Medium severity alerts: 9
Low severity alerts: 1
Report written to: report.json
```

The exact number of alerts can vary if rule thresholds are changed.
