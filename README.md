🛡️ IOC Threat Intel Enricher

A lightweight, production-ready Python CLI tool built for L3 SOC Analysts to automate bulk enrichment of suspicious IP addresses using the VirusTotal v3 API. Eliminates repetitive manual lookups during incident triage and exports structured JSON reports.

✨ Key Features

• Bulk IOC Processing: Reads multiple IP addresses from a flat file (sample_iocs.txt) and enriches them sequentially.
• Built-In Demo Mode: Runs out-of-the-box without an API key (DEMO_SIMULATION) for safe testing and CI verification.
• Production Resilience: Handles HTTP 429 rate limits, network timeouts (10s), and request exceptions gracefully without crashing.
• Zero Hardcoded Secrets: Reads VT_API_KEY securely from environment variables.

🚀 Quick Start


1. Clone & Install Dependencies

bash
git clone https://github.com/jaswant-soc/ioc-threat-intel-enricher.git
cd ioc-threat-intel-enricher
pip install -r requirements.txt
Use code with caution.

2. Run in Demo Mode (No API Key Required)

bash
python enricher.py
Use code with caution.

3. Run with Live VirusTotal API Key

bash
export VT_API_KEY="your_virustotal_api_key"
python enricher.py -i sample_iocs.txt -o enriched_report.json
Use code with caution.

📊 Sample JSON Output

json
[
    {
        "ioc": "185.220.101.4",
        "malicious": 3,
        "suspicious": 1,
        "country": "RU",
        "verdict": "HIGH_RISK",
        "mode": "DEMO_SIMULATION"
    }
]
Use code with caution.
