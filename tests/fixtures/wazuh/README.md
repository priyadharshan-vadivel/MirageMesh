Captured Wazuh active-response stdin messages (one `*.json` per message), copied from the decoy host's
`/var/log/mirage-mesh/ar-capture/` after a live run (T14 step "capture"). `tests/pipeline/test_ar_contract.py`
runs them through the real pipeline and compares their shape with the stand-in. Empty until the lab has run.
