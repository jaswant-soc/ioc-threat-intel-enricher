import os
import csv
import json
import time
import argparse
import requests

# API Key ko hamesha environment variable se uthayein (Kabhi hardcoded na rakhein)
VT_API_KEY = os.getenv("VT_API_KEY", "DEMO_KEY")
VT_IP_URL = "https://virustotal.com{}"

def check_ip_virustotal(ip_address: str) -> dict:
    """Ek IP address ko VirusTotal API v3 se enrich karta hai."""
    if VT_API_KEY == "DEMO_KEY":
        # Demo mode: bina API key ke bhi recruiter/user tool ka output test kar sake
        return {
            "ioc": ip_address,
            "malicious": 3 if ip_address.startswith("185.") else 0,
            "suspicious": 1,
            "country": "RU" if ip_address.startswith("185.") else "US",
            "verdict": "HIGH_RISK" if ip_address.startswith("185.") else "CLEAN",
            "mode": "DEMO_SIMULATION"
        }

    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(VT_IP_URL.format(ip_address), headers=headers, timeout=10)
        if response.status_code == 200:
            stats = response.json()["data"]["attributes"]["last_analysis_stats"]
            country = response.json()["data"]["attributes"].get("country", "Unknown")
            malicious = stats.get("malicious", 0)
            return {
                "ioc": ip_address,
                "malicious": malicious,
                "suspicious": stats.get("suspicious", 0),
                "country": country,
                "verdict": "HIGH_RISK" if malicious >= 3 else "CLEAN",
                "mode": "LIVE_API"
            }
        elif response.status_code == 429:
            return {"ioc": ip_address, "error": "Rate limit exceeded (HTTP 429)"}
        else:
            return {"ioc": ip_address, "error": f"HTTP {response.status_code}"}
    except requests.exceptions.RequestException as e:
        return {"ioc": ip_address, "error": str(e)}

def main():
    parser = argparse.ArgumentParser(description="Bulk IOC Threat Intel Enricher for SOC Analysts")
    parser.add_argument("-i", "--input", default="sample_iocs.txt", help="Path to IOC list file")
    parser.add_argument("-o", "--output", default="enriched_report.json", help="Output JSON report path")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        sample_ips = ["8.8.8.8", "185.220.101.4", "1.1.1.1"]
        with open(args.input, "w") as f:
            f.write("\n".join(sample_ips))

    with open(args.input, "r") as f:
        iocs = [line.strip() for line in f if line.strip()]

    results = []
    for ip in iocs:
        print(f"[*] Enriching IOC: {ip}...")
        results.append(check_ip_virustotal(ip))
        time.sleep(1)  # Free API rate limit (4 requests/min) se bachne ke liye

    with open(args.output, "w") as out:
        json.dump(results, out, indent=4)
    print(f"[+] Done! Report saved to {args.output}")

if __name__ == "__main__":
    main()
