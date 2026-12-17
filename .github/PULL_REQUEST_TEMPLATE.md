## Summary
- What changed and why?

## Checklist
- [ ] Core gateway modules (`gateway.py`, `adapters.py`, `config.py`, `policy.py`, `guardrails.py`, `http_pool.py`) remain Python stdlib-only
- [ ] Added/updated tests (true positive + true negative for any new detection rule)
- [ ] `python tests/test_security.py -v` passes
- [ ] `python tests/test_policy_and_arch.py -v` passes
- [ ] No internal IPs, secrets, or private framework references included
