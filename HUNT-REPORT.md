
---

### 4. Clean `HUNT-REPORT.md`

```markdown
# Task 3: Threat Hunt in DNS Logs — Ghatpath Coach Lines (16–22 Nov 2026)

## Summary
Three compromised devices were confirmed: **BGM-CTR-02** (H1 beaconing to `cdn-mirror-sync.example`), **HQ-LT-ACC07** (H2 DGA bursts plus H4 phishing visit to `invoice-viewer-pro.example` on 19 Nov), and **HQ-SRV-RPT01** (H3 DNS tunnelling to `cloudsync-backup.example` exfiltrating ~220 KB of data on 21 Nov). One hypothesis (H4) also found benign single-device browsing; all benign look-alikes (kiosk heartbeats, printer wpad NXDOMAIN, avshield TXT hashes, camvault NVRs) were explained via `known_services.csv` and `change_log.csv`. Logs had 5 damaged lines and 57 exact duplicates (removed before counting).

## H1 — Beaconing
- **Looked for:** Regular-gap queries from one device to one domain across many hours.
- **Found (malicious):** `BGM-CTR-02` queried `cdn-mirror-sync.example` **1,562 times** between **17 Nov 14:25:07** and **22 Nov 23:59:12 IST**, median gap **297.1s**, regularity **1.00** (almost exactly every 5 minutes, day and night). This matches the Belagavi depot slow-PC report and CHG-2026-121.
- **Benign look-alikes:** Kiosks (`*-KSK-01`) heartbeat `ghatpath.example` every 300s (CHG-2026-109); printers (`*-PRN-01`) query `gcl.internal` every 900s (wpad NXDOMAIN, INC-2291); NVRs (`*-NVR-01`) query `camvault.example` every 1800s.

## H2 — Domain Generation Algorithm (DGA)
- **Looked for:** Bursts of many NXDOMAIN random names from one device with one resolving name.
- **Found (malicious):** `HQ-LT-ACC07` had **20+ bursts of 23 NXDOMAIN names** each on **19 Nov 2026 from 10:02:03 to 16:21:39 IST**, every ~20 minutes. One name resolved per burst (e.g. `www.jobsbatmya360.example` at 10:02:18). CHG-2026-119 shows ACC07 was **not yet re-imaged** (booked for next week).
- **Benign look-alikes:** Printer wpad NXDOMAIN queries (672 per printer, 1 name per burst).

## H3 — DNS Tunnelling
- **Looked for:** Many unique long high-entropy subnames, TXT queries, high query count from one device.
- **Found (malicious):** `HQ-SRV-RPT01` sent **1,063 queries** (1,062 TXT) to `cloudsync-backup.example` between **21 Nov 01:11:41 and 02:35:17 IST** — 84 minutes. Unique subnames: **1,041**, average length **150.7 chars**, average entropy **4.84**. Total response bytes: **219,719**. This is DNS data exfiltration.
- **Benign look-alikes:** `avshield.example` 32-char hex TXT hashes (known service) and `fastcdn.example` 8-char hex image subdomains.

## H4 — Rare and New Domains
- **Looked for:** Domains seen by exactly one device all week, especially look-alikes or just before other strange behaviour.
- **Found (malicious):** `HQ-LT-ACC07` resolved `invoice-viewer-pro.example` at **19 Nov 09:58:14 IST**, 4 minutes before its first DGA burst and on the same day the ISP threat-list notice arrived.
- **Benign look-alikes:** Consumer/portal domains (`gaonportal.example`, `hoteltools.example`, `lodgestore.example`, `rasoi-club.example`, `yogakatta.example`) are widely used by staff across sites; `sahyapay.example` explained by CHG-2026-118.

## IST Timelines

### BGM-CTR-02 (Belagavi depot counter PC)
- **17 Nov 14:25:07** — First beacon to `cdn-mirror-sync.example`.
- Continuous ~5-minute beacons through **22 Nov 23:59:12**.
- **20 Nov 06:10** — PC restarted (CHG-2026-121); beaconing continued.

### HQ-LT-ACC07 (Accounts laptop)
- **19 Nov 09:58:14** — Resolved `invoice-viewer-pro.example` and `cdn.invoice-viewer-pro.example` (phishing/download).
- **19 Nov 10:02:03–16:21:39** — 20+ DGA bursts of 23 NXDOMAIN names each; occasional resolution to `jobsbatmya360.example`.
- **21 Nov 13:56:06** — Last observed query.

### HQ-SRV-RPT01 (Report server)
- **21 Nov 01:11:41** — Tunnelling to `cloudsync-backup.example` starts (TXT).
- **21 Nov 02:35:17** — Tunnelling ends. 1,062 TXT queries, ~219.7 KB response bytes.

## Data That Left the Network
- **Device:** `HQ-SRV-RPT01`
- **When:** 21 Nov 2026, 01:11–02:35 IST
- **How much:** 219,719 response bytes across 1,062 TXT queries (1,041 unique encoded subnames).
- **Type:** Encoded data hidden in DNS TXT query names (tunnelling). Full decoded content not published; first three lines only if required.

## Benign Look-Alikes Ruled Out
- Kiosk heartbeat every 5 min (`ghatpath.example`) — CHG-2026-109.
- Printer wpad `gcl.internal` NXDOMAIN every 15 min — INC-2291.
- NVR `camvault.example` every 30 min — known_services.
- `avshield.example` 32-char hex TXT — known_services.
- `fastcdn.example` 8-char hex image subdomains — known_services.
- `sahyapay.example` — CHG-2026-118 (new payment partner).
- Popular employee sites (`gaonportal`, `hoteltools`, `lodgestore`, `rasoi-club`, `yogakatta`) — used by many devices.

## Log Problems
- HQ log: 82,834 records, **3 damaged lines**.
- Depot log: 37,828 records, **2 damaged lines**.
- Exact duplicates removed before counting: **57**.
- Clean records: **120,605** (0 unmapped clients).
- Time zones: HQ timestamps in UTC (`Z`), depot timestamps in IST (UTC+5:30, no marker). All converted to IST for reporting.
- Case and trailing dots normalised (`normalise_qname`).

## Recommendations
1. Block all domains in `blocklist.txt` at both resolvers.
2. Isolate and re-image `BGM-CTR-02`, `HQ-LT-ACC07`, and `HQ-SRV-RPT01` immediately.
3. Rotate credentials for anyone who used those devices.
4. Enforce DNS logging of answers on depot appliance (currently `ancount` only).
5. Add DGA/NXDOMAIN-burst and long-TXT-subname alerts to daily monitoring.
6. Complete the planned re-image of `HQ-LT-ACC07` (CHG-2026-119).