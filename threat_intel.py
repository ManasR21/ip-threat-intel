import sqlite3
import requests
import json
from datetime import datetime
import sys
import os
import re
import time
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Get API keys from environment
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY")
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_KEY")
IPINFO_KEY = os.getenv("IPINFO_KEY")

def is_valid_ip(ip):
    """Validate IPv4 address format"""
    pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if not re.match(pattern, ip):
        return False
    parts = ip.split('.')
    for part in parts:
        if int(part) < 0 or int(part) > 255:
            return False
    return True

def get_ip_address():
    """Get IP address from user input with validation"""
    if len(sys.argv) > 1:
        ip = sys.argv[1]
    else:
        ip = input("Enter IP address to analyze: ").strip()
    
    if not is_valid_ip(ip):
        print(f"Invalid IP address: {ip}. Using default 8.8.8.8")
        return "8.8.8.8"
    return ip if ip else "8.8.8.8"

def retry_on_rate_limit(max_retries=2):
    """Decorator to retry on rate limit"""
    def decorator(func):
        def wrapper(*args, **kwargs):
            for attempt in range(max_retries):
                result = func(*args, **kwargs)
                if result is not None:
                    return result
                if attempt < max_retries - 1:
                    print(f"Rate limited. Retry {attempt + 1}/{max_retries} after 60s...")
                    time.sleep(60)
            return None
        return wrapper
    return decorator

@retry_on_rate_limit(max_retries=2)
def query_abuseipdb(conn, cursor, ip):
    """Query AbuseIPDB table first, then API if not found"""
    cursor.execute("""
        SELECT abuse_confidence_score, total_reports,
               datetime(query_timestamp, 'localtime'), 'database'
        FROM abuse_reports 
        WHERE ip_address = ?
    """, (ip,))
    result = cursor.fetchone()
    
    if result:
        return result
    
    print(f"\nIP {ip} not found in AbuseIPDB database. Fetching from API...")
    try:
        response = requests.get(
            url="https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            timeout=30
        )
        
        if response.status_code == 429:
            print("AbuseIPDB rate limit hit. Will retry.")
            return None
        elif response.status_code == 200:
            data = response.json()["data"]
            
            cursor.execute("SELECT 1 FROM abuse_reports WHERE ip_address = ?", (ip,))
            if cursor.fetchone():
                cursor.execute("""
                    SELECT abuse_confidence_score, total_reports,
                           datetime(query_timestamp, 'localtime'), 'database'
                    FROM abuse_reports WHERE ip_address = ?
                """, (ip,))
                return cursor.fetchone()
            
            cursor.execute("""INSERT INTO abuse_reports 
                           (ip_address, abuse_confidence_score, total_reports) 
                           VALUES (?, ?, ?)""",
                           (ip, data["abuseConfidenceScore"], data["totalReports"]))
            conn.commit()
            
            return (data["abuseConfidenceScore"], data["totalReports"],
                    datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 'api')
        else:
            print(f"AbuseIPDB API error: Status {response.status_code}")
            return None
    except requests.exceptions.Timeout:
        print("AbuseIPDB API timeout")
        return None
    except Exception as e:
        print(f"AbuseIPDB API error: {e}")
        return None

@retry_on_rate_limit(max_retries=2)
def query_virustotal(conn, cursor, ip):
    """Query VirusTotal table first, then API if not found"""
    cursor.execute("""
        SELECT malicious, suspicious, harmless, undetected, reputation,
               datetime(query_timestamp, 'localtime'), 'database'
        FROM virustotal_reports 
        WHERE ip_address = ?
    """, (ip,))
    result = cursor.fetchone()
    
    if result:
        return result
    
    print(f"\nIP {ip} not found in VirusTotal database. Fetching from API...")
    try:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {"accept": "application/json", "x-apikey": VIRUSTOTAL_KEY}
        response = requests.get(url, headers=headers, timeout=30)
        
        if response.status_code == 429:
            print("VirusTotal rate limit hit. Will retry.")
            return None
        elif response.status_code == 200:
            data = response.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            
            cursor.execute("SELECT 1 FROM virustotal_reports WHERE ip_address = ?", (ip,))
            if cursor.fetchone():
                cursor.execute("""
                    SELECT malicious, suspicious, harmless, undetected, reputation,
                           datetime(query_timestamp, 'localtime'), 'database'
                    FROM virustotal_reports WHERE ip_address = ?
                """, (ip,))
                return cursor.fetchone()
            
            cursor.execute("""INSERT INTO virustotal_reports 
                           (ip_address, malicious, suspicious, harmless, undetected, reputation) 
                           VALUES (?, ?, ?, ?, ?, ?)""",
                           (ip, stats["malicious"], stats["suspicious"],
                            stats["harmless"], stats["undetected"],
                            data["data"]["attributes"]["reputation"]))
            conn.commit()
            
            return (stats["malicious"], stats["suspicious"], stats["harmless"],
                    stats["undetected"], data["data"]["attributes"]["reputation"],
                    datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 'api')
        else:
            print(f"VirusTotal API error: Status {response.status_code}")
            return None
    except requests.exceptions.Timeout:
        print("VirusTotal API timeout")
        return None
    except Exception as e:
        print(f"VirusTotal API error: {e}")
        return None

@retry_on_rate_limit(max_retries=2)
def query_ipinfo(conn, cursor, ip):
    """Query IPinfo table first, then API if not found"""
    cursor.execute("""
        SELECT asn, as_name, as_domain, country, country_code, continent, continent_code,
               datetime(query_timestamp, 'localtime'), 'database'
        FROM ipinfo_reports
        WHERE ip_address = ?
    """, (ip,))
    result = cursor.fetchone()

    if result:
        return result

    print(f"\nIP {ip} not found in IPinfo database. Fetching from API...")
    try:
        url = f"https://api.ipinfo.io/lite/{ip}?token={IPINFO_KEY}"
        response = requests.get(url, timeout=30)

        if response.status_code == 429:
            print("IPinfo rate limit hit. Will retry.")
            return None
        elif response.status_code == 200:
            data = response.json()

            cursor.execute("SELECT 1 FROM ipinfo_reports WHERE ip_address = ?", (ip,))
            if cursor.fetchone():
                cursor.execute("""
                    SELECT asn, as_name, as_domain, country, country_code, continent, continent_code,
                           datetime(query_timestamp, 'localtime'), 'database'
                    FROM ipinfo_reports WHERE ip_address = ?
                """, (ip,))
                return cursor.fetchone()

            cursor.execute("""INSERT INTO ipinfo_reports
                           (ip_address, asn, as_name, as_domain, country, country_code, continent, continent_code)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                           (ip, data.get("asn"), data.get("as_name"), data.get("as_domain"),
                            data.get("country"), data.get("country_code"),
                            data.get("continent"), data.get("continent_code")))
            conn.commit()

            return (data.get("asn"), data.get("as_name"), data.get("as_domain"),
                    data.get("country"), data.get("country_code"),
                    data.get("continent"), data.get("continent_code"),
                    datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 'api')
        else:
            print(f"IPinfo API error: Status {response.status_code}")
            return None
    except requests.exceptions.Timeout:
        print("IPinfo timeout")
        return None
    except Exception as e:
        print(f"IPinfo error: {e}")
        return None

def query_internetdb(conn, cursor, ip):
    """Query InternetDB table first, then API if not found. No key needed."""
    cursor.execute("""
        SELECT ports, hostnames, cpes, vulns
        FROM internetdb_reports
        WHERE ip_address = ?
    """, (ip,))
    result = cursor.fetchone()

    if result:
        return result + ('database',)

    print(f"\nIP {ip} not found in InternetDB. Fetching from API...")
    try:
        url = f"https://internetdb.shodan.io/{ip}"
        response = requests.get(url, timeout=30)

        if response.status_code == 200:
            data = response.json()
            ports_str = ",".join(str(p) for p in data.get("ports", []))
            hostnames_str = ",".join(data.get("hostnames", [])) or None
            cpes_str = ",".join(data.get("cpes", [])) or None
            vulns_str = ",".join(data.get("vulns", [])) or None

            cursor.execute("SELECT 1 FROM internetdb_reports WHERE ip_address = ?", (ip,))
            if cursor.fetchone():
                cursor.execute("""
                    SELECT ports, hostnames, cpes, vulns
                    FROM internetdb_reports WHERE ip_address = ?
                """, (ip,))
                return cursor.fetchone() + ('database',)

            cursor.execute("""INSERT INTO internetdb_reports
                           (ip_address, ports, hostnames, cpes, vulns)
                           VALUES (?, ?, ?, ?, ?)""",
                           (ip, ports_str, hostnames_str, cpes_str, vulns_str))
            conn.commit()

            return (ports_str, hostnames_str, cpes_str, vulns_str, 'api')

        elif response.status_code == 404:
            print(f"InternetDB: no data for {ip}")
            return None
        else:
            print(f"InternetDB error: Status {response.status_code}")
            return None
    except requests.exceptions.Timeout:
        print("InternetDB timeout")
        return None
    except Exception as e:
        print(f"InternetDB error: {e}")
        return None

def calculate_risk(abuse_data, vt_data):
    """Calculate overall risk verdict from available data"""
    score = 0
    reasons = []

    if abuse_data:
        abuse_score = abuse_data[0]
        total_reports = abuse_data[1]
        if abuse_score >= 80:
            score += 3
            reasons.append(f"abuse confidence {abuse_score}/100")
        elif abuse_score >= 40:
            score += 2
            reasons.append(f"moderate abuse confidence {abuse_score}/100")
        elif abuse_score >= 10:
            score += 1
            reasons.append(f"low abuse confidence {abuse_score}/100")
        if abuse_score > 0 and total_reports > 100:
            score += 1
            reasons.append(f"{total_reports} abuse reports")

    if vt_data:
        malicious = vt_data[0]
        suspicious = vt_data[1]
        reputation = vt_data[4]
        if malicious >= 10:
            score += 3
            reasons.append(f"{malicious} malicious vendor detections")
        elif malicious >= 5:
            score += 2
            reasons.append(f"{malicious} malicious vendor detections")
        elif malicious >= 1:
            score += 1
            reasons.append(f"{malicious} malicious vendor detections")
        if suspicious >= 3:
            score += 1
            reasons.append(f"{suspicious} suspicious detections")
        if reputation < -10:
            score += 1
            reasons.append(f"poor reputation score ({reputation})")

    if score >= 5:
        verdict = "HIGH RISK"
        verdict_symbol = "🔴"
    elif score >= 2:
        verdict = "MEDIUM RISK"
        verdict_symbol = "🟡"
    else:
        verdict = "LOW RISK"
        verdict_symbol = "🟢"

    return verdict, verdict_symbol, reasons

def print_report(ip, abuse_data, vt_data, ipinfo_data, internetdb_data):
    """Print clean report"""
    
    print("\n" + "="*80)
    print(f"THREAT INTELLIGENCE REPORT")
    print(f"Target IP: {ip}")
    print(f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*80)

    # Risk Verdict
    verdict, verdict_symbol, reasons = calculate_risk(abuse_data, vt_data)
    print(f"\nRISK VERDICT: {verdict_symbol}  {verdict}")
    if reasons:
        print(f"Reasons: {', '.join(reasons)}")
    print("-" * 80)

    # IPinfo Section
    print("\nIPINFO REPORT")
    print("-" * 80)
    if ipinfo_data:
        asn, as_name, as_domain, country, country_code, continent, continent_code, timestamp, source = ipinfo_data
        print(f"Status: Data Found ({source})")
        print(f"ASN: {asn if asn else 'Not available'}")
        print(f"Organization: {as_name if as_name else 'Not available'}")
        print(f"Domain: {as_domain if as_domain else 'Not available'}")
        print(f"Country: {country if country else 'Not available'} ({country_code if country_code else 'N/A'})")
        print(f"Continent: {continent if continent else 'Not available'} ({continent_code if continent_code else 'N/A'})")
        print(f"Timestamp: {timestamp}")
    else:
        print("Status: No data found")

    # AbuseIPDB Section
    print("\nABUSEIPDB REPORT")
    print("-" * 80)
    if abuse_data:
        score, total_reports, timestamp, source = abuse_data
        print(f"Status: Data Found ({source})")
        print(f"Abuse Confidence Score: {score}/100")
        print(f"Total Reports: {total_reports}")
        print(f"Timestamp: {timestamp}")
    else:
        print("Status: No data found")
    
    # VirusTotal Section
    print("\nVIRUSTOTAL REPORT")
    print("-" * 80)
    if vt_data:
        malicious, suspicious, harmless, undetected, reputation, timestamp, source = vt_data
        print(f"Status: Data Found ({source})")
        print(f"Malicious: {malicious}")
        print(f"Suspicious: {suspicious}")
        print(f"Harmless: {harmless}")
        print(f"Undetected: {undetected}")
        print(f"Reputation Score: {reputation}")
        print(f"Timestamp: {timestamp}")
    else:
        print("Status: No data found")

    # InternetDB Section
    print("\nINTERNETDB REPORT (Shodan)")
    print("-" * 80)
    if internetdb_data:
        ports_str, hostnames_str, cpes_str, vulns_str, source = internetdb_data
        print(f"Status: Data Found ({source})")

        if ports_str:
            ports_list = ports_str.split(',')
            display_ports = ', '.join(ports_list[:10])
            if len(ports_list) > 10:
                display_ports += f"... and {len(ports_list) - 10} more"
            print(f"Open Ports: {display_ports}")
        else:
            print("Open Ports: None detected")

        print(f"Hostnames: {hostnames_str if hostnames_str else 'None detected'}")
        print(f"CPEs: {cpes_str if cpes_str else 'None detected'}")

        if vulns_str:
            print(f"Vulnerabilities: {vulns_str}")
        else:
            print("Vulnerabilities: None detected")
    else:
        print("Status: No data found")
    
    print("\n" + "="*80 + "\n")

def create_tables(cursor):
    """Create all necessary tables if they don't exist"""
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS abuse_reports (
            ip_address TEXT PRIMARY KEY,
            abuse_confidence_score INTEGER,
            total_reports INTEGER,
            query_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS virustotal_reports (
            ip_address TEXT PRIMARY KEY,
            malicious INTEGER,
            suspicious INTEGER,
            harmless INTEGER,
            undetected INTEGER,
            reputation INTEGER,
            query_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ipinfo_reports (
            ip_address TEXT PRIMARY KEY,
            asn TEXT,
            as_name TEXT,
            as_domain TEXT,
            country TEXT,
            country_code TEXT,
            continent TEXT,
            continent_code TEXT,
            query_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS internetdb_reports (
            ip_address TEXT PRIMARY KEY,
            ports TEXT,
            hostnames TEXT,
            cpes TEXT,
            vulns TEXT,
            query_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

if __name__ == "__main__":
    try:
        conn = sqlite3.connect("threat_intel.db")
        cursor = conn.cursor()
        create_tables(cursor)
        conn.commit()
    except sqlite3.Error as e:
        print(f"Error connecting to database: {e}")
        sys.exit(1)
    
    ip = get_ip_address()
    
    abuse_data = query_abuseipdb(conn, cursor, ip)
    vt_data = query_virustotal(conn, cursor, ip)
    ipinfo_data = query_ipinfo(conn, cursor, ip)
    internetdb_data = query_internetdb(conn, cursor, ip)
    
    print_report(ip, abuse_data, vt_data, ipinfo_data, internetdb_data)
    
    conn.commit()
    conn.close()