# CryptoGuard

CryptoGuard is a local, rule-based static analyzer for Python source. Its
scanner reports selected cryptographic API risks and configuration patterns
without executing the inspected application. A recursive project scanner
reports findings per file and in a project-wide summary.

The repository includes a Visual Studio Code extension for running the
existing Python workspace scanner and displaying its findings.

## Current scope

The Python engine provides single-source analysis through `scan_code()` and
recursive project analysis through `engine.project_scanner`. Findings include
a rule ID, issue, severity, source line when available, evidence, and
remediation where implemented. The scanner is heuristic and AST-based for
most cryptographic rules; hardcoded-password assignment detection (CG001)
uses a regular expression.

### Implemented rules

| Rule | Current coverage |
| --- | --- |
| CG000 | Python syntax errors in scanned source. |
| CG001 | Potential hardcoded password assignments. |
| CG002 | AES-ECB, AES-CBC configuration and IV review, CBC IV reuse suspicion, and AES-GCM nonce/authentication review. |
| CG003 | MD5 use through supported `hashlib` and PyCryptodome APIs. |
| CG004 | SHA-1 use through supported `hashlib` and PyCryptodome APIs. |
| CG005 | PyCryptodome DES cipher construction. |
| CG006 | PyCryptodome DES3 and supported `TripleDES` construction. |
| CG007 | PyCryptodome ARC4 and supported `ARC4` construction. |
| CG008 | Python `random` APIs used in identifiable cryptographic contexts. |
| CG009 | Literal string/bytes values used as AES keys. |
| CG010 | Literal string/bytes values used as AES IVs or nonces. |
| CG011 | Identifiable cryptographic keys reaching selected file, logging, configuration, or serialization sinks. |
| CG012 | Statically known invalid AES key lengths, small RSA generation sizes, and selected weak ECC curves. |
| CG013 | Potential same-identifier AES-CBC/HMAC key reuse, including simple aliases. |
| CG014 | Fast hashes used in password contexts and selected weak static password-hashing parameters. |
| CG015 | Tested RSA/ECC padding, hash, and signature-verification misuse patterns. |
| CG016 | Selected authenticated-decryption, MAC-comparison, and PyCryptodome PBKDF2 misuse patterns. |

These are targeted checks, not a complete cryptographic audit. The specific
APIs and static patterns covered by each rule are limited to what is implemented
and tested in the engine.

## Repository layout

```text
engine/
  scanner.py                 Single-source scanner and finding formatter
  project_scanner.py         Recursive Python project scanner and CLI
  extension_bridge.py        JSON bridge used by the VS Code extension
  remediation.py             Finding-linked explanations and recommendations
  test_scanner.py            Scanner rule regression tests
  test_project_scanner.py    Project-scanner regression tests
  test_remediation.py        Remediation mapping and safety tests
src/
  extension.ts               VS Code workspace-audit command
  audit.ts                   Python bridge and report validation/rendering
  test/
    extension.test.ts        Extension integration tests
.vscode/                     VS Code launch, task, settings, recommendations
package.json                 Extension manifest and npm scripts
package-lock.json            Locked npm development dependencies
tsconfig.json                TypeScript compiler configuration
eslint.config.mjs            ESLint configuration
.vscodeignore                VS Code extension packaging exclusions
CHANGELOG.md                 Extension changelog
```

Generated files such as `out/`, `node_modules/`, Python bytecode, and test
caches are not source files and are excluded by `.gitignore`.

## Requirements and installation

### Python scanner

The engine uses Python standard-library modules (`ast`, `re`,
`collections.Counter`, `argparse`, `pathlib`, `unittest`, and `tempfile`).
There is no Python dependency manifest and no third-party Python package is
required to run the scanner or its tests. The analyzer recognizes selected
cryptography/PyCryptodome APIs from source; it does not import those libraries
to analyze a project.

Run the recursive scanner from the repository root:

```powershell
python -m engine.project_scanner .
```

Direct script execution is also supported:

```powershell
python engine\project_scanner.py .
```

Additional directory names can be excluded with repeated `--exclude` options:

```powershell
python -m engine.project_scanner . --exclude generated --exclude vendor
```

The project scanner excludes common environment, VCS, editor, cache, build,
and dependency directories by default. It prints per-file findings and an
aggregate summary. Its exit code is `1` when findings exist and `0` when none
are found.

Run the Python tests:

```powershell
python -m unittest discover -s engine -p "test*.py" -v
```

The single-source API is available by importing `scan_code` from
`engine.scanner`. The module does not currently provide a command-line
interface for scanning an individual file.

### VS Code extension

The extension development toolchain is declared in `package.json` and locked
by `package-lock.json`. The manifest declares a VS Code engine range of
`^1.150.0`; its npm dependencies are development/build/test tooling, not
runtime dependencies. Install them and compile with:

```powershell
npm ci
npm run compile
```

Run linting with `npm run lint`. `npm test` runs the extension tests inside
the VS Code test host and may download a VS Code test instance. In VS Code,
run **CryptoGuard: Audit Workspace** from the Command Palette. For a
multi-root workspace, the active editor's folder is selected when possible;
otherwise choose one folder explicitly. The audit never scans sibling roots.
The cancellable progress notification reports per-file scanning progress.
**CryptoGuard: Navigate to Finding** opens a finding's available source line,
and **CryptoGuard: Filter Findings by Severity** filters the displayed static
findings. Stale, missing, or out-of-workspace locations are not opened.

The extension invokes `engine.extension_bridge`, which uses the existing
unified project scanner and emits finding-linked remediation advice. Advice
includes an explanation, recommendation applicability/confidence, and a
template only when its library and context are sufficiently known. It does
not modify project files. Finding severity and remediation confidence are
separate. FIPS 203 traceability is retained; static recommendations do not
establish FIPS compliance or module validation.

The output separates static findings from dynamic-analysis availability,
execution state, coverage, and unassessed behavior. Dynamic execution is only
reported as available when the engine detects a verified isolation backend;
the static command does not request or start dynamic execution. With the
current backend configuration, dynamic execution is unavailable and runtime
observations are empty.

The extension discovers Python 3 using `py -3` then `python` on Windows, and
`python3` then `python` on other platforms. Set `cryptoguard.pythonPath` to an
interpreter executable when discovery is unsuitable. No findings do not prove
that a workspace is secure or FIPS compliant. No runtime observation is not
evidence of safety, and unsupported APIs or unexecuted paths remain
unassessed. Dynamic execution is not enabled or invoked by this command.

## Remediation foundation

`engine.remediation` maps normalized audit findings to finding-specific
explanations and conservative recommendations. It covers the existing
algorithm, AES configuration, randomness, hardcoded-secret, key-exposure,
key-strength, key-reuse, password-KDF, RSA/ECC, and ML-KEM findings where
evidence supports an explanation. AES mode, source API, password-KDF details,
and FIPS 203 requirement identifiers are used when present; missing or
conflicting context results in manual review rather than a guessed code sample.
The current display-only Python examples are limited to recognized Python
`random` APIs and explicitly identified PyCryptodome AES-GCM or
`cryptography` AESGCM APIs. Other libraries, unknown APIs, and unreported
package versions do not receive a library-specific code template.

Each advice record identifies an unapplied proposal, its imports, assumptions,
compatibility notes, migration considerations, and remaining manual decisions.
The validator checks proposal structure, finding/API applicability, declared
imports and API calls, Python syntax, likely secret-shaped assignments, and
preservation of the original finding and FIPS 203 references. It does not
execute templates or project code, and syntax or structural validation does
not prove cryptographic correctness, security, or production readiness. The
extension never applies recommendations to source files.

## Current limitations

- Static analysis cannot establish runtime behavior, actual key equality,
  entropy, exploitability, or whether dynamic values are secure.
- Alias and data-flow tracking is intentionally limited; unsupported APIs and
  unresolved dynamic parameters may not be reported.
- Some rules are context-sensitive heuristics and require human review.
- The project scanner currently scans Python files only.
- The VS Code extension scans Python files only, and the engine remains a
  heuristic static analyzer rather than a complete cryptographic audit.
- VS Code extension-host tests exercise the declared minimum VS Code version
  1.150.0; this is not a certification of future VS Code releases. The engine
  does not declare a separate Python minimum or certify future Python versions.

## Future plans

Potential future work includes expanding the set of individually validated
library/version-specific templates and user-directed remediation workflows.
Interactive diffs, approval, and source modification remain reserved for
Phase 7. ML-KEM/FIPS 203 recommendations remain implementation guidance and
do not establish validation or compliance.
