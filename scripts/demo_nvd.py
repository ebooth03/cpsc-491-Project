
from datetime import datetime, timezone
from nvd.nvd_client import NVDClient

print("=== USE CASE 5: PULL CVE/NIST DATA VIA API ===")
print("Timestamp:", datetime.now(timezone.utc).isoformat())
print("Searching for Apache HTTP Server 2.4.49...\n")

client = NVDClient(timeout=45)
data = client.search_cves("Apache HTTP Server", "2.4.49")

if data is None:
    print("FAIL: NVD API request unsuccessful")
else:
    results = client.parse_cves(data)
    print("CVE records retrieved:", len(results))

    match = next(
        (cve for cve in results if cve["cve_id"] == "CVE-2021-41773"),
        None
    )

    if match:
        print("\nCVE ID:", match["cve_id"])
        print("CVSS Score:", match["cvss_score"])
        print("Severity:", match["severity"])
        print("Description:", match["description"])

        for software in match["affected_software"]:
            if "apache:http_server:2.4.49" in software["cpe"]:
                print("Affected Software:", software["cpe"])

        print("\nPASS: Live NVD lookup successful")
    else:
        print("FAIL: Expected CVE not found")
