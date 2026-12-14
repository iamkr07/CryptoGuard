# CryptoGuard

CryptoGuard is a local, rule-based static analyzer for Python source. Its
scanner reports selected cryptographic API risks and configuration patterns
without executing the inspected application. A recursive project scanner
reports findings per file and in a project-wide summary.

The repository also contains a Visual Studio Code extension scaffold. The
current extension is the generated “Hello World” sample and is not yet
connected to the Python scanner.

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
  test_scanner.py            Scanner rule regression tests
  test_project_scanner.py    Project-scanner regression tests
src/
  extension.ts               VS Code extension scaffold (Hello World)
  test/
    extension.test.ts        Extension-host sample test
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

### VS Code extension scaffold

The extension development toolchain is declared in `package.json` and locked
by `package-lock.json`. The manifest declares a VS Code engine range of
`^1.150.0`; its npm dependencies are development/build/test tooling, not
runtime dependencies. Install them and compile with:

```powershell
npm ci
npm run compile
```

Run linting with `npm run lint`. `npm test` uses the VS Code extension test
runner and may download a VS Code test instance. The extension currently
registers only `cryptoguard.helloWorld`; it does not invoke or display Python
scanner results.

## Current limitations

- Static analysis cannot establish runtime behavior, actual key equality,
  entropy, exploitability, or whether dynamic values are secure.
- Alias and data-flow tracking is intentionally limited; unsupported APIs and
  unresolved dynamic parameters may not be reported.
- Some rules are context-sensitive heuristics and require human review.
- The project scanner currently scans Python files only.
- The VS Code extension is a scaffold and is not integrated with the scanner.
- Minimum supported Python and VS Code versions have not been independently
  validated beyond the versions declared/configured in this repository.

## Future plans

Potential future work includes extending the analyzer to post-quantum
cryptography and ML-KEM (standardized as FIPS 203), including static checks for
library/API selection and configuration where reliable. This analysis is
planned and is not implemented in the current rules.
