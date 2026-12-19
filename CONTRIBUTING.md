# Contributing to LeakLynx

Thanks for helping LeakLynx catch more leaked secrets.

## Adding a detection rule

1. Add one `Rule(...)` entry in `leaklynx/patterns.py` with the provider's
   documented credential format.
2. Add a test in `tests/test_leaklynx.py` using a **fake** fixture value.
   Never commit a real secret, even a revoked one.
3. Run `pytest -q` and `python -m leaklynx . --no-color`.

## Guidelines

- Zero runtime dependencies. Pure Python 3.10+ standard library only.
- Redacted output by default. A change must never print a full secret
  unless the user passed `--show-secrets`.
- Prefer precise formats over broad patterns; false positives kill trust.
- Keep the terminal output colourful, readable and honest.

## Reporting false positives

Open an issue with the rule name, the shape of the value (redacted), and
the file type. Do not paste real credentials.
