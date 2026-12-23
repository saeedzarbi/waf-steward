# Contributing to waf-steward

Thanks for your interest in improving waf-steward. Bug reports, format samples, documentation
fixes and code changes are all welcome.

## Before you share any data

waf-steward is used on WAF logs and policies, which often contain card numbers, national IDs,
IBANs, session cookies and internal host names.

- **Never attach real logs, policies or reports** to issues or pull requests.
- Mask files first with `waf-steward mask <file>` and **review the result by hand**. Masking is
  pattern-based and cannot catch every kind of sensitive data.
- Prefer a small, synthetic reproduction. The generator in
  [`examples/generate_fixtures.py`](examples/generate_fixtures.py) is a good starting point.
- Report security vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## Development setup

```bash
git clone https://github.com/saeedzarbi/waf-steward.git
cd waf-steward
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pre-commit install   # optional but recommended
```

Python 3.10 or newer is required.

## Checks

Run the same checks as CI before opening a pull request:

```bash
ruff check src tests examples
ruff format --check src tests examples
pytest --cov=waf_steward
bash scripts/quickstart.sh
python examples/generate_fixtures.py && git diff --exit-code -- examples/
# optional, requires Docker:
# bash labs/modsecurity-crs/scripts/up.sh && python labs/modsecurity-crs/scripts/validate.py
# docker compose -f labs/modsecurity-crs/compose.evolution.yaml up -d --build
# python labs/modsecurity-crs/scripts/evolve.py
```

## Guidelines

- **Deterministic first.** Anything that rules can decide must be decided in code. AI is an
  optional layer behind `waf_steward.ai.Advisor`, and its output is always re-validated.
- **Read-only.** Do not add code that writes to a WAF device.
- **Narrow proposals.** Proposals must stay scoped to a specific signature/violation, parameter
  and URL. Changes to the validator in `proposals.py` need tests.
- **Mask every output.** New report fields must go through the masking layer.
- **Formats.** If you add support for a log or policy format, add a synthetic fixture and
  document the field names and assumptions in [`docs/formats.md`](docs/formats.md).
- **Adapters.** Implement `BaseWAFAdapter`, register the engine, and keep vendor-specific
  proposal logic inside that adapter. See [`docs/adapters.md`](docs/adapters.md).
- **Lab fixtures.** New ModSecurity samples must come from
  [`labs/modsecurity-crs`](labs/modsecurity-crs/README.md), be sanitized, and be reviewed
  for secrets. Do not change labels to hide a failing case.
- **No deployable bypasses.** Exclusion support stays review-only until installed-policy
  verification and staging regression evidence exist.
- Add tests for new behaviour and keep the existing ones green.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages
  (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`, `build:`).

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make your change with tests and documentation.
3. Fill in the pull request template.
4. Wait for CI to pass; a maintainer will review.

## Reporting bugs and requesting features

Use the issue templates. For false positive findings or unsupported formats, use the dedicated
"False positive / format report" template, which asks only for masked or synthetic data.

By contributing, you agree that your contributions are licensed under the Apache License 2.0 and
that you follow the [Code of Conduct](CODE_OF_CONDUCT.md).
