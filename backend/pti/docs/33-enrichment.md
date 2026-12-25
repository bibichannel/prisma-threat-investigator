# Enrichment

Enrichment answers "is this indicator known to be bad?" by asking public threat-intel sources about the IPs,
domains, URLs and file hashes of a case. The result appears next to each indicator in the case details. The code is
in `backend/pti/enrich.py` and `backend/pti/sources.py`.

## Sources

| Source | Looks up | Needs a key |
| --- | --- | --- |
| VirusTotal | IP, domain, URL, hash | Yes |
| AbuseIPDB | IP | Yes |
| AlienVault OTX | IP, domain, URL, hash | No (key optional) |
| URLhaus (abuse.ch) | URL, domain, IP, hash | Yes (abuse.ch Auth-Key) |
| ThreatFox (abuse.ch) | URL, domain, IP, hash | Yes (abuse.ch Auth-Key) |
| MalwareBazaar (abuse.ch) | hash | Yes (abuse.ch Auth-Key) |
| GreyNoise Community (on demand only) | IP | No (key optional) |
| Shodan InternetDB | IP | No |
| RDAP (registration) | domain, IP | No |
| IPinfo Lite | IP | Yes |

Enter keys in Settings, or set environment variables `PTI_KEY_VIRUSTOTAL`, `PTI_KEY_ABUSEIPDB`, `PTI_KEY_OTX`,
`PTI_KEY_ABUSECH`, `PTI_KEY_GREYNOISE`, `PTI_KEY_IPINFO`. A source without its key is skipped.

Each answer is reduced to a verdict (malicious, suspicious, harmless or unknown) plus a short detail, such as the
number of engines that flagged it or a domain registered less than 30 days ago. The indicator shows the worst
verdict across sources.

## When it runs

- **Automatically after each import** (if turned on in Settings): the indicators of **P1 and P2** cases only. P3
  cases are noise by definition and would waste quota.
- **On demand** from any case, including P3, with "Refresh (ignore cache)" to skip the cache.

The background run handles up to 300 indicators, in this order: P1 before P2, allowed before blocked traffic, then
hashes, URLs, domains, IPs (most specific first). Indicators that already have a fresh answer from every background
source are left out, so the next run continues with the rest. Failed lookups are retried after the indicators that
were never checked. A run starts after an import or from Settings, not by itself on the next day.

**GreyNoise is on demand only.** Its free tier allows 25 lookups a day, too few for a background run: a handful of
IPs would get an answer and the rest would not. When a case deserves it, open the case and press "Enrich now"; an AI
run on the case asks it too. No GreyNoise line on an indicator means it was not asked, not that the IP is clean.

## Quotas and cache

- Answers are cached for 7 days, so the same indicator is not looked up twice in a week.
- The background run is paced for free tiers and uses at most 80% of each source's daily quota (for example
  VirusTotal 500, AbuseIPDB 1000 per day), leaving the rest for manual lookups.

Only public indicators are sent, never user names or internal addresses: see
[What enrichment sends](#docs/data/what-enrichment-sends). Behind a proxy that inspects HTTPS, see
[TLS verification](#docs/settings/tls-verification).
