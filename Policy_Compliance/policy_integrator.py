"""Compatibility entry point for the shared deterministic policy service."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import psycopg2
from policy_service import run_checks

from common.pipeline_paths import DB_CONFIG


class PolicyComplianceIntegrator:
    """Small wrapper so older scripts can run the deterministic policy checks with one call."""
    def run_compliance_check(self):
        """Run the policy rules for every device and print how many were checked."""
        with psycopg2.connect(**DB_CONFIG) as conn:
            results = run_checks(conn)
        print(f"Checked {len(results)} assets with deterministic rules")
        return True


if __name__ == "__main__":
    PolicyComplianceIntegrator().run_compliance_check()
