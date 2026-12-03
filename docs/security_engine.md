# PDFGuard security engine 1.1

The API stages the upload, checks the caller's permissions and invokes `safe_analyze_pdf` with the generated path and current rule version. The worker reads at most 10 MiB of input, inspects PDF structure, and returns a bounded JSON result. The API checks the file digest and scoring configuration before storing the evidence.

## Parser controls and their limits

| Control | Enforcement | Evidence |
|---|---|---|
| Input validation | Extension, header, size, strict PDF parsing, bounded traversal (depth 30, 10,000 objects, 2,000 findings) | T1, T2 and T-final in the evaluation |
| Stream processing | Content streams are left encoded during object inspection. Internal pypdf decoding runs under a 2 MiB cumulative per-stream decoding-work budget and per-codec limits. External JBIG2 decoding is disabled. The separate optional Flate helper also limits expansion to 100×. | T3 includes accepted and refused pypdf decoder operations |
| Process isolation | A fresh worker handles each scan. The parent controls elapsed time, samples RSS and bounds the JSON reply to 4 MiB. | T5 worker timeout, subsequent successful upload and API failure tests |
| macOS confinement | The worker loads the approved input and parser libraries before entering the system computation-only sandbox. Parsing begins only if macOS accepts the profile. The separate OS test checks that the confined worker cannot read or modify a local marker or connect to a loopback listener. | `test_mac_worker_denies_file_access_and_loopback` |
| Safe storage and rendering | SQLite holds case evidence. Raw uploads stay in private staging outside the web root. Browser evidence uses text nodes. Exports include selected case metadata and the content hash. | API upload, case export and Chrome workflow tests |

The RSS check is sampled. Per-stream budgets do not bound all allocations across an entire document. The macOS profile uses a deprecated system interface. If confinement is unavailable or the worker is already in an incompatible sandbox, the Mac worker fails closed. Windows and Linux require the restricted Docker worker described in the README. The worker checks its privilege and mount settings before analysis. Use instructor-approved fixtures for the demonstration.

## Indicators and scoring

The engine traverses reachable structures and entries in the standard cross-reference table. Each finding records its name, location and reason. Each indicator type contributes its configured weight once. The score is capped at 100. Initial weights are listed below.

| Indicator | Weight | Indicator | Weight |
|---|---:|---|---:|
| JavaScript action | 25 | JS entry | 20 |
| Launch | 45 | OpenAction | 25 |
| EmbeddedFile | 20 | Additional actions | 20 |
| RichMedia | 20 | XFA | 10 |
| SubmitForm action | 30 | | |

The default medium threshold is 30 and the high threshold is 70. A file with a single harmless attachment scores 20 and displays the finding. An encrypted file gets an encrypted status, no risk score and a manual review recommendation. The dated analysis results, engine version, rule versions, thresholds and reasons support comparisons after a rerun. An upgrade appends newly introduced weights to the current configuration and records the change while preserving prior versions and administrator customizations.

## Verification and responsible use

From the integrated environment, run the test and evaluation commands in the [README](../README.md). The evaluator generates harmless, labeled training samples and records input, expected behavior, actual results and evidence for T1–T5 and T-final. It reports indicator and document errors separately. Use the current integrated report for assessment. The older `evaluation_sample.json` records an earlier engine-only run.

Record instructor approval for shared samples. Use synthetic identities in metadata and exports. A score describes matches to configured rules on the inspected structures. Coverage of this small corpus cannot establish detection accuracy on real-world files. The [threat model](threat_model.md) describes the application boundaries, threats, mitigations and residual risks.
