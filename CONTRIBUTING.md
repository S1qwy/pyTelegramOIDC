# Contributing to pyTelegramOIDC

## Set up a checkout

Use Python 3.10–3.14. Run these commands from the repository root.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

On Windows PowerShell, activate the environment with `.\.venv\Scripts\Activate.ps1` in place of `source .venv/bin/activate`.

The distribution is called `pyTelegramOIDC`. Import it as `teleoidc`.

## Test a change

The test suite runs offline. You can run it without a bot or a Telegram account.

```sh
python -m pytest -q
python -m pytest --cov=teleoidc --cov-report=term-missing
python -m ruff check .
python -m ruff format --check .
python -m mypy teleoidc
```

Use `python -m ruff format .` to apply formatting. To run tests matching a keyword, use a filter such as `python -m pytest -k nonce`.

For changes to login or verification, cover both a successful login and the case that should fail. Use generated test keys, synthetic claims and `httpx.MockTransport` for HTTP responses. Keep real credentials, callback URLs with codes, session cookies and user data out of fixtures and issue reports.

## Check packaging

Start with an empty `dist/` directory and build both the source archive and wheel.

```sh
python -m build
python -m twine check --strict dist/*
```

[CI](.github/workflows/ci.yml) installs the wheel in a fresh virtual environment. It checks dependencies, imports the public client, compares `teleoidc.__version__` with the distribution metadata and checks the `py.typed` marker.

## Open a pull request

Describe the user-visible change and the tests you ran. For a bug fix, include a minimal reproduction with dummy data. If a method signature, return type or exception changes, update the relevant example and document what existing callers need to change.

## Release to PyPI

1. Set the version in `teleoidc/_version.py` and add a matching `## X.Y.Z` section to `CHANGELOG.md`. Update the examples and [Wiki](https://github.com/S1qwy/pyTelegramOIDC/wiki) alongside API changes.
2. Merge the reviewed commit into `main` and wait for CI. Confirm the distributions build and the tag does not exist.
3. From that commit, create a signed tag with `git tag -s vX.Y.Z -m "pyTelegramOIDC X.Y.Z"`. Pushing that tag with `git push origin vX.Y.Z` triggers a public release.

[Publish](.github/workflows/publish.yml) checks the tag against the history of `main` and reruns CI. The build job matches the distribution filenames to the tag and uploads the wheel, source archive and release notes together. Only the PyPI job gets an OIDC token. The project trusts `S1qwy/pyTelegramOIDC`, workflow `publish.yml`, environment `pypi`. That environment permits version tags only.

The last job verifies both SHA-256 digests on PyPI and attaches the same files to the GitHub release. If only that last step fails, rerun the failed job. Check existing files on PyPI before retrying an interrupted upload. PyPI filenames cannot be reused.
