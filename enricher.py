import os
import csv
import json
import time
import argparse
import requests

# Environment variables se teeno API keys uthayein (Zero hardcoded secrets)
VT_API_KEY = os.getenv("VT_API_KEY", "DEMO_KEY")
ABUSE_API_KEY = os.getenv("ABUSE_API_KEY", "DEMO_KEY")
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "DEMO_KEY")

def check_virustotal(ip: str) -> dict:
    if VT_API_KEY == "DEMO_KEY":
        return {"vt_malicious": 4 if ip.startswith("185.") else 0, "country": "RU" if ip.startswith("185.") else "US"}
    try:
        r = requests.get(f"https://virustotal.com{ip}", headers={"x-apikey": VT_API_KEY}, timeout=10)
        if r.status_code == 200:
            attr = r.json()["data"]["attributes"]
            return {"vt_malicious": attr["last_analysis_stats"].get("malicious", 0), "country": attr.get("country", "Unknown")}
        return {"vt_error": f"HTTP {r.status_code}"}
    except requests.exceptions.RequestException as e:
        return {"vt_error": str(e)}

def check_abuseipdb(ip: str) -> dict:
    if ABUSE_API_KEY == "DEMO_KEY":
        return {"abuse_score": 88 if ip.startswith("185.") else 0, "isp": "Bulletproof Hosting Ltd" if ip.startswith("185.") else "Google LLC"}
    try:
        r = requests.get(
            "https://abuseipdb.com",
            headers={"Key": ABUSE_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            timeout=10
        )
        if r.status_code == 200:
            data = r.json()["data"]
            return {"abuse_score": data.get("abuseConfidenceScore", 0), "isp": data.get("isp", "Unknown")}
        return {"abuse_error": f"HTTP {r.status_code}"}
    except requests.exceptions.RequestException as e:
        return {"abuse_error": str(e)}

def check_shodan(ip: str) -> dict:
    if SHODAN_API_KEY == "DEMO_KEY":
        return {"open_ports": [22, 80, 443, 8080] if ip.startswith("185.") else}
    try:
        r = requests.get(f"https://shodan.io{ip}?key={SHODAN_API_KEY}", timeout=10)
        if r.status_code == 200:
            return {"open_ports": r.json().get("ports", [])}
        return {"shodan_error": f"HTTP {r.status_code}"}
    except requests.exceptions.RequestException as e:
        return {"shodan_error": str(e)}

def correlate_verdict(vt: dict, abuse: dict) -> str:
    """Multi-source correlation logic to minimize false positives."""
    vt_hits = vt.get("vt_malicious", 0)
    abuse_score = abuse.get("abuse_score", 0)
    if vt_hits >= 3 or abuse_score >= 75:
        return "CRITICAL_BLOCK"
    elif vt_hits >= 1 or abuse_score >= 25:
        return "SUSPICIOUS_INVESTIGATE"
    return "CLEAN_BENIGN"

def main():
    parser = argparse.ArgumentParser(description="Multi-Source L3 SOC Threat Intel Enricher (VT + AbuseIPDB + Shodan)")
    parser.add_argument("-i", "--input", default="sample_iocs.txt", help="Input file with IPs")
    parser.add_argument("-o", "--output", default="enriched_report.json", help="Output JSON file")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        with open(args.input, "w") as f:
            f.write("8.8.8.8\n185.220.101.4\n1.1.1.1\n")

    with open(args.input, "r") as f:
        iocs = [line.strip() for line in f if line.strip()]

    final_report = []
    for ip in iocs:
        print(f"[*] Correlating 3 Intel Feeds for: {ip}...")
        vt_data = check_virustotal(ip)
        abuse_data = check_abuseipdb(ip)
        shodan_data = check_shodan(ip)
        verdict = correlate_verdict(vt_data, abuse_data)

        record = {"ioc": ip, "verdict": verdict, **vt_data, **abuse_data, **shodan_data}
        final_report.append(record)
        time.sleep(1)

    with open(args.output, "w") as out:
        json.dump(final_report, out, indent=4)
    print(f"[+] Multi-Source Correlation Complete! Saved to {args.output}")

if __name__ == "__main__":
    main()
