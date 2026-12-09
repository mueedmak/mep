"""Retrieve CVE-specific records and analyst-preserved advisory passages."""

import json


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
    context.append(
        {
            "source": "caveot://plant-policy/maintenance",
            "type": "project_plant_policy",
            "text": "OT changes require a tested maintenance window, process-owner approval, rollback preparation, and reviewed segmentation. Do not permanently disable plant devices. This is project policy, not a quotation from an external standard.",
        }
    )
    return context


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
            k: asset.get(k)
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
            k: cve.get(k) for k in ("cve_id", "cvss", "applicability", "applicability_evidence")
        },
        "source_hash": source["content_hash"] if source else None,
        "source_current": is_current(source) if source else None,
        "advisories": docs,
        "rules": sorted((dict(r) for r in rules), key=lambda r: r["rule_name"]),
    }
    return hashlib.sha256(json.dumps(stable, sort_keys=True, default=str).encode()).hexdigest()
