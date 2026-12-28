# Detection Rules — Ghatpath DNS Threat Hunt

## Rule 1 — H1 Beaconing (Periodic Call-Home)

**Logic:** For each hostname + registered domain pair over a 24h window, calculate intervals between queries. Alert if ≥20 queries, median gap ≥60s, ≥75% of gaps within ±25% of median, and domain is not on the allow-list.

**Thresholds:** `count >= 20`, `median_gap_s >= 60`, `regularity >= 0.75`.

**Allow-list:** `ghatpath.example` (kiosks), `gcl.internal` (printers), `camvault.example` (NVRs), `vaultbox.example` (file server), plus domains in `known_services.csv`.

**Pseudo-code:**
```python
for (host, domain), times in groupby(clean):
    if len(times) >= 20:
        gaps = diff(times)
        med = median(gaps)
        reg = share(abs(g - med) <= 0.25 * med)
        if med >= 60 and reg >= 0.75 and domain not in ALLOWLIST:
            alert(host, domain)