# Task 3: Threat Hunt in DNS Logs

Ghatpath Coach Lines DNS threat hunt (16–22 November 2026).

## Contents
- `starter/dnshunt.py` — fixed helpers (all 8 tests pass)
- `findings.csv` — full findings list
- `blocklist.txt` — domains to block
- `detections.md` — H1, H2, H3 detection rules
- `HUNT-REPORT.md` — full hunt report
- `analysis.py` / `details.py` — scripts used to produce the numbers

## How to rerun
```bash
python starter/test_dnshunt.py -v
python analysis.py
python tools/check_hunt.py
