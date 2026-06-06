# IP Threat Intelligence Tool

A Python-based threat intelligence tool that aggregates data from multiple security APIs to assess the risk level of any IP address. Built to automate the manual OSINT triage process a SOC analyst performs when investigating suspicious IPs.

## Features

- Multi-source correlation across 4 APIs
- Automated HIGH / MEDIUM / LOW risk scoring
- SQLite caching to avoid redundant API calls
- Interactive Streamlit dashboard with visualizations

## Architecture

![Architecture Diagram](Images/Architecture%20Diagram.png)

## Data Sources

| Source | What it provides | Cost |
|--------|----------------|------|
| AbuseIPDB | Abuse confidence score, report count | Free API |
| VirusTotal | Vendor detections, reputation score | Free API |
| IPinfo Lite | ASN, organization, geolocation | Free API |
| Shodan InternetDB | Open ports, hostnames, CPEs | Free, no key |

## Risk Scoring Logic

**AbuseIPDB**
- Confidence >= 80 → +3 points
- Confidence >= 40 → +2 points
- Confidence >= 10 → +1 point
- Report count > 100 (if confidence > 0) → +1 point

**VirusTotal**
- Malicious >= 10 → +3 points
- Malicious >= 5 → +2 points
- Malicious >= 1 → +1 point
- Suspicious >= 3 → +1 point
- Reputation < -10 → +1 point

**Risk Thresholds**
- Total >= 5 → **HIGH RISK**
- Total >= 2 → **MEDIUM RISK**
- Total < 2 → **LOW RISK**


## Demo

### 8.8.8.8  Low Risk
![](Images/8.8.8.8_1.png)
![](Images/8.8.8.8_2.png)

### 45.83.64.1  Medium Risk (security researcher, ambiguous)
![](Images/45.83.64.1_1.png)
![](Images/45.83.64.1_2.png)

### 194.165.16.11  High Risk (bulletproof hosting, malicious)
![](Images/194.165.16.11_1.png)
![](Images/194.165.16.11_2.png)



## Design Decisions

**DB-first caching** 

 Every API response is stored in SQLite on the first query. 
Subsequent lookups hit the local database instead of the API, which serves two purposes: 
it avoids hitting rate limits when analyzing the same IP multiple times, and makes the 
Streamlit dashboard load instantly for previously analyzed IPs without making any network calls.

**InternetDB over paid Shodan** 

The original design used the Shodan host API, which worked 
during initial testing with well-known IPs like 8.8.8.8 but returned 403 errors for most 
other IPs. Investigation revealed the free Shodan tier ("oss" plan) has zero query credits 
and only allows lookups on a small set of publicly indexed IPs. Switched to Shodan's 
InternetDB endpoint (internetdb.shodan.io) which is completely free, requires no API key, 
and returns open ports, hostnames, CPEs, and vulnerabilities for any IP without restriction.

**Multi-source correlation over single source** 

Relying on a single API produces incomplete 
or misleading verdicts. The 45.83.64.1 case demonstrates this clearly: AbuseIPDB scores it 
0/100 with zero reports, which alone would suggest a clean IP. However, VirusTotal flags it 
with 11 malicious vendor detections and a reputation score of -54. The reason is that 
45.83.64.1 belongs to Alpha Strike Labs GmbH, a legitimate security research firm whose 
scanning activity gets flagged by vendor engines but not reported to AbuseIPDB by the 
community. A single-source tool would either wrongly clear it or wrongly block it. The 
multi-source scoring produces MEDIUM RISK, which accurately reflects the ambiguity and 
prompts further investigation rather than a hard decision.

**Separation of CLI and dashboard** 

 The tool is split into two components intentionally. 
The CLI script handles all data collection and caching, while the Streamlit dashboard is 
read-only against the local database. This means the dashboard never makes API calls 
directly, keeping rate limit management in one place and making the dashboard fast and 
predictable regardless of network conditions.

## API Keys Required

| API | Free Tier | Link |
|-----|-----------|------|
| AbuseIPDB | 1000 checks/day | [abuseipdb.com](https://abuseipdb.com) |
| VirusTotal | 500 lookups/day | [virustotal.com](https://virustotal.com) |
| IPinfo Lite | Unlimited | [ipinfo.io](https://ipinfo.io) |
| Shodan InternetDB | No key needed | [internetdb](https://internetdb.shodan.io/) |

## Setup

1. Clone the repo
2. Install dependencies: `pip install -r requirements.txt`
3. Install [Ollama](https://ollama.com) and pull the model: `ollama pull llama3.2:3b`
4. Copy `.env.example` to `.env` and add your API keys
5. Run CLI: `python threat_intel.py <IP>`
6. Run dashboard: `streamlit run dashboard.py`

## Tech Stack

| Category | Technology |
|----------|------------|
| Language | Python 3 |
| Database | SQLite3 |
| Dashboard | Streamlit, Plotly |
| HTTP Requests | Requests |
| Data Processing | Pandas |
| Environment Variables | python-dotenv |