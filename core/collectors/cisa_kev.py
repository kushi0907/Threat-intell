import requests
from core.ontology import init_ontology, upsert_object, upsert_link

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def collect_cisa_kev(limit: int = 50) -> int:
    """
    Fetches CISA Known Exploited Vulnerabilities and writes
    CVE, Product, and Vendor objects + relationships into the Ontology.
    Returns the number of CVEs ingested.
    """
    init_ontology()

    resp = requests.get(CISA_KEV_URL, timeout=15)
    resp.raise_for_status()
    vulns = resp.json().get("vulnerabilities", [])

    # Sort newest first and cap to keep initial ingestion fast
    vulns = sorted(vulns, key=lambda v: v.get("dateAdded", ""), reverse=True)[:limit]

    count = 0
    for v in vulns:
        cve_id = v.get("cveID")
        if not cve_id:
            continue

        vendor = (v.get("vendorProject") or "Unknown").strip()
        product = (v.get("product") or "Unknown").strip()
        vendor_id = f"vendor:{vendor.lower().replace(' ', '_')}"
        product_id = f"product:{vendor.lower()}:{product.lower()}".replace(" ", "_")

        # 1. Upsert CVE object
        upsert_object(
            obj_id=cve_id,
            obj_type="CVE",
            name=cve_id,
            source="CISA_KEV",
            risk_score=8.5,
            properties={
                "summary": v.get("vulnerabilityName", ""),
                "date_added": v.get("dateAdded", ""),
                "due_date": v.get("dueDate", ""),
                "required_action": v.get("requiredAction", ""),
                "ransomware_campaign": v.get("knownRansomwareCampaignUse", "Unknown"),
            },
        )

        # 2. Upsert Vendor & Product objects
        upsert_object(
            obj_id=vendor_id,
            obj_type="Vendor",
            name=vendor,
            source="CISA_KEV",
        )
        upsert_object(
            obj_id=product_id,
            obj_type="Product",
            name=product,
            source="CISA_KEV",
            properties={"vendor": vendor},
        )

        # 3. Link CVE -> Product -> Vendor
        upsert_link(cve_id, product_id, "AFFECTS", confidence=1.0)
        upsert_link(product_id, vendor_id, "OWNED_BY", confidence=1.0)
        count += 1

    return count
