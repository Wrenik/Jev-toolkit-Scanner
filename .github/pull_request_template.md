## What and why

## Checklist
- [ ] `python -m pytest` passes offline (`JEV_JUDGE=fake`)
- [ ] New behaviour has a test; a bug fix has a regression test that fails without the fix
- [ ] A new rule is a *shape*, not a copy of one example, and has `should_match` / `should_not` examples
- [ ] I did not tune on a held-out set I report numbers for (write a new set instead)
- [ ] Documentation claims stay measured (what was tested, how many cases, the limits)
- [ ] Examples are inert (canary strings, `.invalid` hosts), no real secrets
