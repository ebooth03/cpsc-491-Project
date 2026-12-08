"""The browser CVE endpoint should translate NVD records and errors safely."""

from fastapi.testclient import TestClient

from app.main import app
from nvd.nvd_client import NVDClient

client = TestClient(app)


def test_cves_lookup_returns_parsed_data(monkeypatch):
    def fake_search(self, software, version=None):
        assert software == "Apache HTTP Server"
        assert version == "2.4.49"
        return {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-41773",
                        "descriptions": [{"lang": "en", "value": "Example path traversal"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                            ]
                        },
                        "configurations": [],
                    }
                }
            ]
        }

    monkeypatch.setattr(NVDClient, "search_cves", fake_search)
    response = client.get("/cves", params={"software": "Apache HTTP Server", "version": "2.4.49"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["count"] == 1
    assert payload["cves"][0]["cve_id"] == "CVE-2021-41773"
    assert payload["cves"][0]["cvss_score"] == 9.8
    assert payload["cves"][0]["severity"] == "CRITICAL"


def test_cves_lookup_reports_nvd_outage(monkeypatch):
    monkeypatch.setattr(NVDClient, "search_cves", lambda self, software, version=None: None)
    response = client.get("/cves", params={"software": "Apache"})
    assert response.status_code == 503


def test_cves_lookup_rejects_blank_software():
    response = client.get("/cves", params={"software": "   "})
    assert response.status_code == 422
