# Policy compliance

The eight deterministic plant policy rules, analyst policy reviews, and the ML policy assistant. Page: Policy.

| File | What it does |
|---|---|
| `analyze_dataset.py` | Offline analysis of the policy training dataset. |
| `policy_engine.py` | The 8 deterministic plant policy rules; each returns PASS, FAIL, UNKNOWN or NOT_APPLICABLE per device. |
| `policy_gatekeeper.py` | Checks AI remediation advice against plant policy and blocks unsafe advice (e.g. permanently disabling a device). |
| `policy_integrator.py` | Compatibility entry point for the shared deterministic policy service. |
| `policy_model_trainer.py` | Trains the ML policy assistant model (offline, one-time). |
| `policy_predictor.py` | ML policy assistant: predicts a compliance label with an explanation (advisory only; the 8 rules decide). |
| `policy_preprocessor.py` | Prepares the policy dataset for training (encoding and scaling). |
| `policy_reviews.py` | Separate, append-only analyst decisions tied to policy evidence snapshots. |
| `policy_service.py` | One transaction-backed evaluator for manual and monitoring checks. |

See [PROJECT_STRUCTURE.md](../PROJECT_STRUCTURE.md) for how this folder fits into the whole system.
