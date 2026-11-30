# Member B security engine

The engine is integrated into PDFGuard. Follow the [project README](README.md) to set up the full app on macOS or Windows. The [engine guide](docs/security_engine.md) documents the rule weights, worker isolation, platform differences and evaluation boundaries.

From the repository root on this Mac, use the existing environment to run the standalone engine checks:

```bash
./.venv/bin/python -m pytest -q tests/test_engine.py tests/test_indicators.py tests/test_decompression.py tests/test_security_additional.py
./.venv/bin/python -m tools.evaluate
```

For integrated assessment evidence, use `./.venv/bin/python -m evaluation --out reports --samples`. This tests the real API, case storage and engine with temporary accounts. The backend calls `backend.security_engine.safe_parser.safe_analyze_pdf` on a server-generated staged path. The call returns metadata, the file hash, structural findings and scoring evidence.
