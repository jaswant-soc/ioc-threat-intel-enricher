🛡️ Multi-Source SOC Threat Intel Enricher (v2.0)

A production-ready Python CLI correlation engine built for L3 SOC Analysts to eliminate single-vendor bias during incident triage. Automatically queries VirusTotal v3, AbuseIPDB, and Shodan to correlate malware hits, abuse confidence scores, ISP metadata, and exposed open ports into a unified risk verdict.

✨ Why Multi-Source Correlation?

Relying on a single threat intel feed leads to false positives or missed C2 infrastructure. This engine cross-correlates three distinct intelligence layers:
1. VirusTotal v3: Malware & C2 detection consensus across 70+ security vendors + geolocation.
2. AbuseIPDB: Real-time crowd-sourced brute-force/scanning confidence score (0–100%) + ISP attribution.
3. Shodan: Attack surface context (open ports & exposed services) to distinguish benign scanners from malicious hosts.

🚀 Quick Start


1. Clone & Install

bash
git clone https://github.com/jaswant-soc/ioc-threat-intel-enricher.git
cd ioc-threat-intel-enricher
pip install -r requirements.txt
Use code with caution.

2. Run in Zero-Config Demo Mode

bash
python enricher.py
Use code with caution.

3. Run with Live API Keys

bash
export VT_API_KEY="your_vt_key"
export ABUSE_API_KEY="your_abuseipdb_key"
export SHODAN_API_KEY="your_shodan_key"
python enricher.py -i sample_iocs.txt -o enriched_report.json
Use code with caution.

📊 Sample Correlated Output

json
[
    {
        "ioc": "185.220.101.4",
        "verdict": "CRITICAL_BLOCK",
        "vt_malicious": 4,
        "country": "RU",
        "abuse_score": 88,
        "isp": "Bulletproof Hosting Ltd",
        "open_ports": [22, 80, 443, 8080]
    }
]
Use code with caution.
