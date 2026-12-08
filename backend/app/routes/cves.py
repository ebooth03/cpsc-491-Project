"""Read-only NIST CVE keyword lookup for the web dashboard."""

from fastapi import APIRouter, HTTPException, Query

from nvd.nvd_client import NVDClient

router = APIRouter(prefix="/cves", tags=["cves"])


@router.get("")
def lookup_cves(
    software: str = Query(..., min_length=1, max_length=100),
    version: str = Query("", max_length=50),
):
    """Search NVD by product name/version; results are not verified scan findings."""
    software = software.strip()
    version = version.strip()
    if not software:
        raise HTTPException(status_code=422, detail="Software name is required.")

    client = NVDClient(timeout=45)
    response = client.search_cves(software, version or None)
    if response is None:
        raise HTTPException(
            status_code=503,
            detail="The NIST NVD API is unavailable right now. Please retry shortly.",
        )

    cves = client.parse_cves(response)
    return {
        "query": {"software": software, "version": version},
        "count": len(cves),
        "cves": cves,
    }
