"""Retrieve CVE-specific records and analyst-preserved advisory passages."""

import json


# OT remediation practice, summarised by the project (not quotations) so the
# advisor applies OT patching and compensating-control norms, not IT habits.
OT_STANDARD_GUIDANCE = [
    {
        "source": "NIST SP 800-82r3",
        "type": "ot_standard_summary",
        "text": "Project summary, not a quotation: in OT, test patches before deployment "
        "(with the vendor or in a test environment) because updates can affect process "
        "availability and safety. When a patch cannot be applied promptly, use compensating "
        "controls such as network segmentation, restricted remote access and increased monitoring.",
    },
    {
        "source": "IEC 62443-2-3",
        "type": "ot_standard_summary",
        "text": "Project summary, not a quotation: apply patches the product supplier has "
        "qualified for the system, test them at the asset owner, and deploy them in a planned "
        "maintenance window with a current backup and a rollback plan.",
    },
    {
        "source": "IEC 62443-3-3",
        "type": "ot_standard_summary",
        "text": "Project summary, not a quotation: separate the control system into zones joined "
        "by controlled conduits (SR 5.1 network segmentation) and allow access only to "
        "identified, authenticated and authorised users (SR 1.1, SR 2.1).",
    },
]


def retrieve(cur, cve_id, asset, fallback_description=""):
    """Rank preserved CVE-specific advisory passages and label every source type.

    Analyst-preserved text is evidence supplied by a reviewer, not independent
    verification. Plant policy is identified separately from external standards."""
    cur.execute("SELECT * FROM cve_source_records WHERE cve_id=%s", (cve_id,))
    row = cur.fetchone()
    context = []
    if row:
        record = row["record"]
        context.append(
            {
                "source": row["source_url"],
                "text": record["description"],
                "type": "retrieved_nvd_record",
                "content_hash": row["content_hash"],
                "last_modified": record.get("nvd_last_modified"),
            }
        )
    elif fallback_description:
        context.append(
            {
                "source": "https://nvd.nist.gov/vuln/detail/" + cve_id,
                "text": fallback_description,
                "type": "local_cve_corpus",
            }
        )
    cur.execute(
        "SELECT source_url,title,content,reviewer,content_hash,created_at FROM advisory_documents WHERE cve_id=%s ORDER BY id DESC LIMIT 20",
        (cve_id,),
    )
    documents = [dict(d) for d in cur.fetchall()]
    if documents:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.metrics.pairwise import cosine_similarity

        query = (
            " ".join(str(asset.get(k) or "") for k in ("vendor", "product", "firmware", "service"))
            + " patch remediation mitigation"
        )
        vectorizer = TfidfVectorizer(stop_words="english")
        matrix = vectorizer.fit_transform([query] + [d["content"] for d in documents])
        scores = cosine_similarity(matrix[0], matrix[1:]).ravel()
        for i in sorted(range(len(documents)), key=lambda i: scores[i], reverse=True)[:3]:
            d = documents[i]
            context.append(
                {
                    "source": d["source_url"],
                    "title": d["title"],
                    "text": d["content"][:12000],
                    "type": "analyst_preserved_advisory",
                    "reviewer": d["reviewer"],
                    "content_hash": d["content_hash"],
                }
            )
    context.extend(OT_STANDARD_GUIDANCE)
    context.append(
        {
            "source": "caveot://plant-policy/maintenance",
            "type": "project_plant_policy",
            "text": "OT changes require a tested maintenance window, process-owner approval, rollback preparation, and reviewed segmentation. Do not permanently disable plant devices. This is project policy, not a quotation from an external standard.",
        }
    )
    return context


def _number(value):
    """Rows loaded via to_jsonb turn 8.0 into 8; compare numbers by value."""
    from decimal import Decimal

    if isinstance(value, (float, Decimal)) and value == int(value):
        return int(value)
    return float(value) if isinstance(value, Decimal) else value


def fingerprint(cur, asset, cve, rules):
    """Bind advice to asset facts, applicability, source freshness and active rules.

    Changes invalidate approval eligibility even when a cached summary exists."""
    import hashlib

    cur.execute(
        "SELECT content_hash,fetched_at FROM cve_source_records WHERE cve_id=%s", (cve["cve_id"],)
    )
    source = cur.fetchone()
    cur.execute(
        "SELECT content_hash FROM advisory_documents WHERE cve_id=%s ORDER BY content_hash",
        (cve["cve_id"],),
    )
    docs = [r["content_hash"] for r in cur.fetchall()]
    from Remediation.source_records import is_current

    stable = {
        "asset": {
            k: _number(asset.get(k))
            for k in (
                "id",
                "vendor",
                "product",
                "firmware",
                "zone",
                "criticality",
                "service",
                "encrypted",
                "days_since_patch",
                "firmware_eol",
                "identity_verified",
                "firmware_verified",
                "evidence_status",
                "inventory_status",
            )
        },
        "cve": {
            k: _number(cve.get(k))
            for k in ("cve_id", "cvss", "applicability", "applicability_evidence")
        },
        "source_hash": source["content_hash"] if source else None,
        "source_current": is_current(source) if source else None,
        "advisories": docs,
        "rules": sorted((dict(r) for r in rules), key=lambda r: r["rule_name"]),
    }
    return hashlib.sha256(json.dumps(stable, sort_keys=True, default=str).encode()).hexdigest()
