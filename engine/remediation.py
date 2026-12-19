"""Finding-linked explanations and conservative remediation guidance."""

import ast
from copy import deepcopy
from collections.abc import Mapping

try:
    from .audit_finding import redact_sensitive_text
except ImportError:
    from audit_finding import redact_sensitive_text


_REMEDIATION_TEMPLATES = {
    "python_secure_random": {
        "language": "python",
        "code": "import secrets\n\nrandom_value = secrets.token_bytes(32)",
        "assumptions": [
            "The value is security-sensitive and 32 bytes is appropriate.",
            "This standard-library example does not establish FIPS validation.",
        ],
        "required_imports": ["secrets"],
        "compatible_rule_ids": ["CG008"],
        "compatible_modes": [],
        "compatible_apis": [
            "random.random",
            "random.randint",
            "random.randrange",
            "random.choice",
        ],
        "required_api_calls": ["secrets.token_bytes"],
        "properties_preserved": ["Security-sensitive random bytes from secrets"],
        "compatibility": (
            "Python standard-library secrets API; availability is tied to "
            "the Python runtime, not an external package version."
        ),
        "migration_considerations": [
            "Preserve the expected value length and downstream encoding.",
            "This example does not establish an approved RBG or FIPS validation.",
        ],
        "manual_decisions": [
            "Confirm that the value is security-sensitive and that 32 bytes "
            "matches the consuming API's requirements."
        ],
    },
    "python_secure_randbits": {
        "language": "python",
        "code": "import secrets\n\nrandom_value = secrets.randbits(bit_count)",
        "assumptions": [
            "bit_count is the same positive integer passed to random.getrandbits.",
            "The surrounding code expects an int rather than a bytes value.",
            "This standard-library API does not establish FIPS validation.",
        ],
        "required_imports": ["secrets"],
        "compatible_rule_ids": ["CG008"],
        "compatible_modes": [],
        "compatible_apis": ["random.getrandbits"],
        "required_api_calls": ["secrets.randbits"],
        "properties_preserved": [
            "The result remains an int with the requested number of random bits.",
            "The original bit-count argument is preserved.",
        ],
        "compatibility": (
            "Python 3.6+ standard-library secrets.randbits API. The target "
            "Python version is not detected. An automatic source edit "
            "requires an explicit, unshadowed secrets import; this example "
            "does not add one."
        ),
        "migration_considerations": [
            "The generated edit changes only the random source and leaves the integer bit count unchanged.",
            "Review downstream serialization and application protocol requirements.",
        ],
        "manual_decisions": [
            "Confirm that the consuming code expects an integer and that the bit count is appropriate.",
        ],
    },
    "pycryptodome_aes_gcm": {
        "language": "python",
        "code": (
            "from Crypto.Cipher import AES\n"
            "from Crypto.Random import get_random_bytes\n"
            "\n"
            "def encrypt_gcm(key: bytes, plaintext: bytes):\n"
            "    nonce = get_random_bytes(16)\n"
            "    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)\n"
            "    ciphertext, tag = cipher.encrypt_and_digest(plaintext)\n"
            "    return nonce, ciphertext, tag\n"
            "\n"
            "def decrypt_gcm(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes):\n"
            "    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)\n"
            "    return cipher.decrypt_and_verify(ciphertext, tag)"
        ),
        "assumptions": [
            "Install and use a supported PyCryptodome release; this code is not a dependency declaration.",
            "The caller supplies a securely managed AES key of a supported length.",
            "Nonce uniqueness for each key and safe key storage remain application responsibilities.",
            "The caller must store and retrieve the returned nonce and tag with the ciphertext.",
            "The caller must handle tag-verification failures and never use unauthenticated plaintext.",
        ],
        "required_imports": [
            "Crypto.Cipher",
            "Crypto.Random",
        ],
        "compatible_rule_ids": ["CG002", "CG016"],
        "compatible_modes": ["ECB", "GCM"],
        "compatible_apis": ["Crypto.Cipher.AES.new"],
        "required_api_calls": [
            "AES.new",
            "get_random_bytes",
            "cipher.encrypt_and_digest",
            "cipher.decrypt_and_verify",
        ],
        "compatibility": (
            "PyCryptodome AES-GCM APIs only. The package version is not "
            "available in static finding metadata; verify the installed "
            "supported release and API documentation."
        ),
        "migration_considerations": [
            "Define a versioned storage format for nonce, ciphertext, and tag.",
            "Existing ciphertext requires coordinated encryption/decryption migration.",
        ],
        "manual_decisions": [
            "Select nonce lifecycle/storage and key-management policies.",
            "Handle authentication failures without using returned plaintext.",
        ],
        "properties_preserved": [
            "AES-GCM authenticated encryption",
            "Authentication-tag verification before plaintext is returned",
        ],
    },
    "cryptography_aes_gcm": {
        "language": "python",
        "code": (
            "import os\n"
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "\n"
            "def encrypt_gcm(key: bytes, plaintext: bytes, associated_data=None):\n"
            "    nonce = os.urandom(12)\n"
            "    aesgcm = AESGCM(key)\n"
            "    ciphertext_and_tag = aesgcm.encrypt(nonce, plaintext, associated_data)\n"
            "    return nonce, ciphertext_and_tag\n"
            "\n"
            "def decrypt_gcm(key: bytes, nonce: bytes, ciphertext_and_tag: bytes, associated_data=None):\n"
            "    aesgcm = AESGCM(key)\n"
            "    return aesgcm.decrypt(nonce, ciphertext_and_tag, associated_data)"
        ),
        "assumptions": [
            "Use a supported cryptography release that provides AESGCM.",
            "The caller supplies a securely managed 16-, 24-, or 32-byte AES key.",
            "The caller stores and retrieves the 12-byte nonce with the returned ciphertext-and-tag.",
            "The caller handles InvalidTag failures and never uses unauthenticated plaintext.",
            "Nonce uniqueness for each key and safe key storage remain application responsibilities.",
        ],
        "required_imports": [
            "os",
            "cryptography.hazmat.primitives.ciphers.aead",
        ],
        "compatible_rule_ids": ["CG002", "CG016"],
        "compatible_modes": ["GCM"],
        "compatible_apis": [
            "cryptography.hazmat.primitives.ciphers.aead.AESGCM",
        ],
        "required_api_calls": [
            "os.urandom",
            "AESGCM",
            "aesgcm.encrypt",
            "aesgcm.decrypt",
        ],
        "compatibility": (
            "cryptography AESGCM API only. The installed package version is "
            "not available in the finding; verify AESGCM support and the "
            "documented API for that release."
        ),
        "migration_considerations": [
            "Define a versioned storage format for nonce and combined ciphertext/tag.",
            "Existing ciphertext requires coordinated encryption/decryption migration.",
        ],
        "manual_decisions": [
            "Select nonce lifecycle/storage and key-management policies.",
            "Handle InvalidTag failures without exposing plaintext.",
            "Preserve the protocol's associated-data semantics, if present.",
        ],
        "properties_preserved": [
            "AES-GCM authenticated encryption",
            "Authentication-tag verification before plaintext is returned",
        ],
    },
}


def _text(finding, key, fallback=""):
    value = finding.get(key)
    return redact_sensitive_text(value.strip()) if isinstance(value, str) else fallback


def _recommendation(
    status,
    applicability,
    confidence,
    detected,
    risk,
    context,
    correction,
    recommendation,
    template=None,
    limitations=(),
):
    return {
        "status": status,
        "applicability": applicability,
        "recommendation_confidence": confidence,
        "explanation": {
            "detected": detected,
            "risk": risk,
            "cryptographic_context": context,
            "why_correction_helps": correction,
        },
        "recommendation": recommendation,
        "template": template,
        "limitations": list(limitations),
    }


def _api_is(finding, *qualified_names):
    api = _text(finding, "api")
    return api in qualified_names


def _finding_mode(finding, title, evidence):
    declared_mode = _text(finding, "mode").upper()
    text = f"{title} {evidence}".lower()
    observed_modes = {
        mode for mode in ("ecb", "cbc", "gcm")
        if (
            f"aes-{mode}" in text
            or f"mode_{mode}" in text
            or declared_mode == mode.upper()
        )
    }
    if len(observed_modes) > 1:
        return None, "ambiguous"
    if declared_mode and declared_mode not in {"ECB", "CBC", "GCM"}:
        return None, "unsupported"
    if declared_mode and observed_modes and declared_mode.lower() not in observed_modes:
        return None, "ambiguous"
    if declared_mode:
        return declared_mode, "known"
    if observed_modes:
        return observed_modes.pop().upper(), "known"
    return None, "unknown"


def _recommend_finding(finding):
    """Build conservative guidance without altering source or finding metadata."""
    if not isinstance(finding, Mapping):
        raise TypeError("finding must be a mapping")

    rule_id = _text(finding, "rule_id")
    title = _text(finding, "title", "Unspecified finding")
    evidence = _text(finding, "evidence").lower()
    api = _text(finding, "api")
    existing_remediation = _text(finding, "remediation")
    mode, mode_status = _finding_mode(finding, title, evidence)
    requirement_ids = finding.get("fips203_requirement_ids", [])
    fips_references = finding.get("fips203_references", [])
    has_fips_context = (
        (
            isinstance(requirement_ids, (list, tuple))
            and bool(requirement_ids)
        )
        or (
            isinstance(fips_references, (list, tuple))
            and bool(fips_references)
        )
    )
    detected = f"{rule_id or 'Unclassified finding'}: {title}"

    if rule_id == "CG001":
        return _recommendation(
            "manual_review", "context_dependent", "medium", detected,
            "A hardcoded password or credential may be copied, committed, "
            "or exposed through source distribution and repository history.",
            "Static matching cannot determine whether the value is a live "
            "credential or a harmless test fixture.",
            "Removing source-embedded credentials and rotating a live "
            "credential reduces exposure; deleting a line alone does not "
            "invalidate a credential already disclosed.",
            "Confirm whether this is a live credential. If so, revoke or "
            "rotate it, remove it from source and history as appropriate, "
            "and load the replacement through an approved secret store.",
            limitations=("The reported evidence is redacted; no secret value is repeated.",),
        )

    if rule_id == "CG016":
        lower_title = title.lower()
        template = None
        if "mac tag" in lower_title or "gcm decryption" in lower_title:
            if _api_is(finding, "Crypto.Cipher.AES.new"):
                template = _REMEDIATION_TEMPLATES["pycryptodome_aes_gcm"]
                recommendation = (
                    "For the detected PyCryptodome AES-GCM API, use "
                    "decrypt_and_verify(...) and reject the message if "
                    "tag verification fails."
                )
                risk = (
                    "Accepting GCM plaintext without checking its "
                    "authentication tag permits undetected tampering."
                )
            elif _api_is(
                finding,
                "cryptography.hazmat.primitives.ciphers.aead.AESGCM",
            ):
                template = _REMEDIATION_TEMPLATES["cryptography_aes_gcm"]
                recommendation = (
                    "For the detected cryptography AESGCM API, use its "
                    "authenticated decrypt(...) operation and reject data "
                    "when InvalidTag is raised."
                )
                risk = (
                    "Accepting GCM plaintext without checking its "
                    "authentication tag permits undetected tampering."
                )
            else:
                recommendation = (
                    "Use the detected library's documented authenticated-"
                    "decryption API and reject data on tag-verification "
                    "failure; the API is not identified well enough to "
                    "select a library-specific correction."
                )
                risk = (
                    "Accepting GCM plaintext without checking its "
                    "authentication tag permits undetected tampering."
                )
        elif "equality" in lower_title or "comparison" in lower_title:
            recommendation = (
                "Use hmac.compare_digest for MAC/tag bytes or the "
                "cryptographic library's dedicated signature-verification API."
            )
            risk = "Ordinary equality may leak comparison progress for secret-dependent authentication values."
        elif "pbkdf2" in lower_title and (
            "pbkdf2" in evidence or api in {
                "Crypto.Protocol.KDF.PBKDF2",
                "hashlib.pbkdf2_hmac",
            }
        ):
            recommendation = (
                "Raise the detected PBKDF2 work factor to a value selected "
                "by current policy and deployment benchmarking; preserve a "
                "unique salt and plan verification/migration for existing hashes."
            )
            risk = (
                "A low PBKDF2 iteration count makes each offline password "
                "guess cheaper."
            )
        else:
            recommendation = existing_remediation or (
                "Review the reported cryptographic API call and use its "
                "dedicated verification or parameter-setting API."
            )
            risk = "Misusing verification or derivation APIs can bypass expected cryptographic checks."
        supported_api = bool(
            template
            or _api_is(finding, "hmac.compare_digest")
            or api in {
                "Crypto.Protocol.KDF.PBKDF2",
                "hashlib.pbkdf2_hmac",
            }
        )
        return _recommendation(
            "supported" if supported_api else "manual_review",
            "context_dependent" if supported_api else "manual_review",
            "medium" if supported_api else "low",
            detected, risk,
            "Verification, constant-time comparison, and password derivation "
            "are different API concerns; use the finding-specific operation.",
            "The library's authenticated verification or a policy-appropriate "
            "derivation parameter addresses the particular misuse reported.",
            recommendation,
            template=template,
            limitations=(
                "A library-specific correction is omitted unless the API is identified.",
            ) if not supported_api else (),
        )

    if rule_id == "CG002":
        if mode_status == "ambiguous":
            return _recommendation(
                "manual_review", "manual_review", "low", detected,
                "The finding contains conflicting AES mode information.",
                "Mode-specific security properties differ; the available "
                "metadata is not sufficient to choose a correction.",
                "Confirming the exact constructor and mode avoids applying "
                "a correction for the wrong cryptographic operation.",
                "Manually inspect the source call and its library binding; "
                "no mode-specific correction or template is selected.",
                limitations=("Conflicting mode metadata is preserved for review.",),
            )
        if mode == "ECB":
            return _recommendation(
                "supported", "context_dependent", "high", detected,
                "ECB encrypts identical blocks identically, exposing repeated "
                "plaintext patterns and providing no authentication.",
                "A randomized authenticated-encryption construction such as "
                "AES-GCM protects confidentiality and detects tampering when "
                "used with unique nonces and verified tags.",
                "Migrating to an authenticated mode removes ECB's block "
                "pattern leakage and adds integrity checks; existing "
                "ciphertext needs an explicit migration plan.",
                "Migrate encryption and decryption together to a supported "
                "authenticated-encryption API. Preserve key handling, "
                "nonce/tag storage, and define how existing ciphertext is "
                "decrypted or re-encrypted.",
                template=(
                    _REMEDIATION_TEMPLATES["pycryptodome_aes_gcm"]
                    if _api_is(finding, "Crypto.Cipher.AES.new")
                    else None
                ),
                limitations=(
                    "The finding does not identify a complete application data format.",
                    "A library-specific template is omitted unless the API identity is explicit.",
                ),
            )
        if mode == "CBC":
            cbc_gaps = [
                item.strip()
                for item in _text(finding, "evidence").split(";")
                if item.strip()
            ]
            iv_gaps = [
                item for item in cbc_gaps
                if "iv" in item.lower()
                and (
                    "missing" in item.lower()
                    or "16 bytes" in item.lower()
                    or "unpredict" in item.lower()
                )
            ]
            authentication_gaps = [
                item for item in cbc_gaps
                if "hmac" in item.lower() or "authentication" in item.lower()
            ]
            if not cbc_gaps:
                return _recommendation(
                    "manual_review", "manual_review", "low", detected,
                    "CBC has no built-in authentication, and its IV must be "
                    "fresh and unpredictable.",
                    "The normalized evidence does not show which CBC checks "
                    "were observed or unresolved.",
                    "Reviewing the exact IV and authentication handling "
                    "avoids claiming that a scanner observation proves safety.",
                    "Manually review IV generation and authentication before "
                    "decryption. No code correction is selected from incomplete evidence.",
                )
            corrections = []
            if iv_gaps:
                corrections.append(
                    "generate a fresh unpredictable 16-byte IV for each encryption"
                )
            if authentication_gaps:
                corrections.append(
                    "authenticate both IV and ciphertext with a separate MAC "
                    "key and verify before decryption"
                )
            if not corrections:
                corrections.append(
                    "verify the observed CBC IV and authentication behavior "
                    "at the use sites"
                )
            return _recommendation(
                "manual_review", "context_dependent", "medium", detected,
                "CBC requires a fresh unpredictable IV and does not provide "
                "integrity; unauthenticated ciphertext can be malleable.",
                "The scanner's static checks identify CBC setup for review, "
                "but do not establish all runtime IV, MAC, and verification behavior.",
                "A fresh IV prevents pattern leakage across encryptions; "
                "authenticating IV and ciphertext and verifying before "
                "decryption detects tampering. Prefer authenticated "
                "encryption for new designs.",
                "The static evidence reports: " + "; ".join(cbc_gaps) + ". "
                "Recommended review: " + "; ".join(corrections) + ". Prefer "
                "authenticated encryption for new designs.",
                limitations=("CBC runtime IV uniqueness and authentication behavior remain unverified.",),
            )
        if mode == "GCM":
            gcm_gaps = [
                item.strip()
                for item in _text(finding, "evidence").split(";")
                if item.strip()
            ]
            nonce_gaps = [
                item for item in gcm_gaps
                if "nonce" in item.lower() or "nonce" in title.lower()
            ]
            auth_gaps = [
                item for item in gcm_gaps
                if "authentication" in item.lower()
                or "verify" in item.lower()
                or "digest" in item.lower()
            ]
            if not gcm_gaps:
                return _recommendation(
                    "manual_review", "manual_review", "low", detected,
                    "GCM requires nonce uniqueness per key and successful "
                    "authentication-tag verification before plaintext is trusted.",
                    "The finding does not preserve which nonce or tag checks "
                    "were observed.",
                    "Manual review of the detected call and its data flow is "
                    "needed before selecting a mode-specific correction.",
                    "Review nonce lifecycle and tag verification in the "
                    "identified library; no correction is selected from incomplete evidence.",
                )
            corrections = []
            if nonce_gaps:
                corrections.append(
                    "establish nonce uniqueness for each key and store each "
                    "nonce with its ciphertext"
                )
            if auth_gaps:
                corrections.append(
                    "authenticate during encryption and reject all "
                    "decryption results unless the tag verifies"
                )
            if not corrections:
                corrections.append(
                    "manually verify nonce and authentication behavior "
                    "against the identified GCM API"
                )
            if _api_is(finding, "Crypto.Cipher.AES.new"):
                template = _REMEDIATION_TEMPLATES["pycryptodome_aes_gcm"]
            elif _api_is(
                finding,
                "cryptography.hazmat.primitives.ciphers.aead.AESGCM",
            ):
                template = _REMEDIATION_TEMPLATES["cryptography_aes_gcm"]
            else:
                template = None
            return _recommendation(
                "manual_review", "context_dependent", "medium", detected,
                "GCM security depends on nonce uniqueness per key and "
                "successful authentication-tag verification before "
                "plaintext is trusted.",
                "The static evidence reports: " + "; ".join(gcm_gaps) + ". "
                "Static analysis cannot establish every runtime nonce value "
                "or every consumer's verification behavior.",
                "Enforcing per-key nonce uniqueness and verifying the tag "
                "addresses the GCM conditions the finding asks to review.",
                "Recommended review: " + "; ".join(corrections) + ".",
                template=template,
                limitations=(
                    "Nonce uniqueness and tag verification are not proven by a static recommendation.",
                    "A library-specific template is omitted unless the API identity is explicit."
                    if template is None else
                    "The template is display-only and does not establish production applicability."
                ),
            )
        return _recommendation(
            "manual_review", "manual_review", "low", detected,
            "The AES configuration finding does not identify a specific "
            "mode in the available normalized data.",
            "Mode-specific corrections cannot be selected without a "
            "confirmed mode and use context.",
            "Reviewing the actual cipher configuration avoids applying an "
            "inappropriate mode-specific change.",
            existing_remediation or "Review the cipher mode and its complete encryption/decryption usage.",
        )

    weak_algorithms = {
        "CG003": ("MD5", "MD5 is unsuitable where collision resistance or a security-sensitive digest is required."),
        "CG004": ("SHA-1", "SHA-1 has known collision weaknesses and should not be used for new security-sensitive hashing."),
        "CG005": ("DES", "DES's effective key size is too small for modern security."),
        "CG006": ("3DES", "3DES is legacy, slow, and no longer appropriate for new encryption."),
        "CG007": ("RC4", "RC4 has well-established keystream biases and is unsuitable for secure encryption."),
    }
    if rule_id in weak_algorithms:
        algorithm, risk = weak_algorithms[rule_id]
        context = (
            "For password storage, use a password-hashing KDF rather than a "
            "general-purpose digest. For encryption, select a maintained "
            "authenticated-encryption API; the replacement depends on the "
            "protocol and library."
            if rule_id in {"CG003", "CG004"}
            else "New encryption designs should use a maintained authenticated-encryption construction."
        )
        return _recommendation(
            "supported", "context_dependent", "medium", detected, risk, context,
            f"Replacing {algorithm} with a purpose-appropriate modern "
            "primitive removes the specific legacy weakness, subject to "
            "correct parameter and protocol use.",
            "Select a maintained replacement for the identified protocol "
            "and purpose; for password storage use a password-hashing KDF, "
            "not a fast digest. Plan compatibility and data migration.",
            limitations=("The replacement must be selected for the actual protocol and purpose.",),
        )

    if rule_id == "CG008":
        if has_fips_context:
            return _recommendation(
                "manual_review", "manual_review", "low", detected,
                "The finding identifies non-cryptographic randomness in a "
                "security-sensitive context linked to FIPS 203.",
                "FIPS 203-linked ML-KEM randomness requires an approved RBG "
                "with sufficient strength; a general-purpose secrets API "
                "does not establish those requirements.",
                "Reviewing the validated module's approved RBG and parameter-"
                "set strength avoids substituting unverified randomness.",
                "Verify the approved RBG and required strength for the "
                "identified ML-KEM operation in the cryptographic module's "
                "validation documentation. Do not replace it with a generic "
                "Python randomness template.",
                limitations=(
                    "Static analysis cannot establish approved-RBG status, entropy, or FIPS validation.",
                    "The FIPS 203 requirement identifiers remain attached to the original finding.",
                ),
            )
        if api == "random.getrandbits":
            context = (
                "The finding identifies random.getrandbits(k), which returns "
                "an int. secrets.randbits(k) has the same result type and "
                "bit-count contract, but requires Python 3.6+ and is not a "
                "claim of FIPS-approved randomness."
            )
            correction = (
                "Changing only the random source to secrets.randbits while "
                "preserving k retains the integer result and requested bit "
                "width."
            )
            recommendation = (
                "Use secrets.randbits(k) in place of random.getrandbits(k) "
                "only when the target supports Python 3.6+, the standard-"
                "library secrets module is not shadowed, and FIPS 203 "
                "requirements do not apply."
            )
        else:
            context = (
                "For ordinary application secrets use Python's secrets "
                "module or os.urandom; ML-KEM randomness has separate "
                "approved-RBG and strength requirements."
            )
            correction = (
                "A cryptographic random source is designed for unpredictable "
                "security-sensitive output instead of simulation-oriented randomness."
            )
            recommendation = (
                existing_remediation
                or "Use secrets or os.urandom for security-sensitive values."
            )
        return _recommendation(
            "supported", "context_dependent", "high", detected,
            "Python's general-purpose random generator is not designed to "
            "provide cryptographic unpredictability for keys, nonces, or tokens.",
            context,
            correction,
            recommendation,
            template=(
                _REMEDIATION_TEMPLATES[
                    "python_secure_randbits"
                    if api == "random.getrandbits"
                    else "python_secure_random"
                ]
                if (
                    not has_fips_context
                    and api in _REMEDIATION_TEMPLATES[
                        "python_secure_randbits"
                        if api == "random.getrandbits"
                        else "python_secure_random"
                    ]["compatible_apis"]
                )
                else None
            ),
             limitations=(
                 "A code example is omitted unless the insecure random API is identified.",
                 "ML-KEM/FIPS 203 randomness requirements are not established by this recommendation."
                 if has_fips_context else
                 "The example replaces a detected Python random API but does not prove runtime output quality."
             ),
        )

    if rule_id in {"CG009", "CG010"}:
        is_key = rule_id == "CG009"
        risk = (
            "A source-embedded key can be copied with the code and may "
            "remain exposed in repository history."
            if is_key else
            "Fixed IVs or nonces can reveal relationships between "
            "encryptions; GCM nonce reuse with one key can severely "
            "undermine confidentiality and authenticity."
        )
        return _recommendation(
            "manual_review", "context_dependent", "medium", detected, risk,
            (
                "Key lifecycle requires secret storage and rotation."
                if is_key else
                (
                    "CBC IVs must be fresh and unpredictable."
                    if mode == "CBC" else
                    "GCM nonces must be unique for each key."
                    if mode == "GCM" else
                    "IV and nonce requirements depend on the cipher mode, "
                    "which must be confirmed from the source."
                )
            ),
            "Removing literals prevents repeatable source exposure; "
            "mode-specific generation and lifecycle controls address "
            "parameter reuse risks.",
            (
                "Load keys from an approved secret/key-management system; "
                "rotate a live key that has been committed."
                if is_key else
                "Generate a fresh unpredictable IV for CBC."
                if mode == "CBC" else
                "Enforce nonce uniqueness per key for GCM."
                if mode == "GCM" else
                "Manually identify the mode before selecting IV/nonce "
                "generation and lifecycle controls."
            ),
            limitations=(
                "Static analysis cannot determine whether a reported value is deployed or reused at runtime.",
                "The secret value is not included in the recommendation.",
                "Mode-specific guidance is withheld when the mode is unknown."
                if not is_key and mode is None else
                "No source code or secret value is modified."
            ),
        )

    if rule_id == "CG011":
        return _recommendation(
            "manual_review", "context_dependent", "medium", detected,
            "Writing, logging, or serializing key material can make it "
            "available to log readers, backups, or unintended recipients.",
            "Static data-flow analysis identifies a path to a sensitive "
            "sink but cannot establish who can access the destination.",
            "Avoiding raw-key output reduces secondary copies; rotate keys "
            "if exposure has occurred and use an appropriate key store.",
            existing_remediation or
            "Remove raw-key output, restrict access to any affected logs or "
            "files, and rotate exposed keys.",
        )

    if rule_id == "CG012":
        evidence_lower = evidence.lower()
        context_lower = f"{evidence} {api}".lower()
        if not evidence and not api:
            return _recommendation(
                "manual_review", "manual_review", "low", detected,
                "The rule identifies a possible weak parameter, but the "
                "specific parameter and API evidence is missing.",
                "Key-size and curve requirements depend on algorithm, "
                "protocol, policy, and supported library parameters.",
                "Confirming the exact API and parameter avoids a "
                "library- or algorithm-inappropriate change.",
                "Review the original finding and cryptographic API manually; "
                "no parameter correction is selected from incomplete evidence.",
            )
        if (
            "aes key" in evidence_lower
            or api == "Crypto.Cipher.AES.new"
        ):
            correction = (
                "Use exactly 16, 24, or 32 key bytes through the detected "
                "library's documented key-generation or key-management "
                "interface; key length alone does not establish entropy."
            )
        elif (
            "rsa generation" in evidence_lower
            or ("rsa" in context_lower and "generat" in context_lower)
        ):
            correction = (
                "Select an RSA key size that meets current policy and "
                "protocol requirements; the scanner's threshold is not a "
                "complete suitability assessment."
            )
        elif (
            "ecc" in context_lower
            or "curve" in evidence_lower
            or ".ec.generate_private_key" in api.lower()
        ):
            correction = (
                "Select a supported curve that meets current protocol and "
                "security policy requirements; do not change curve names "
                "without checking key and signature interoperability."
            )
        else:
            correction = (
                "Review the exact algorithm and parameter through the "
                "identified library's documentation before changing it."
            )
        return _recommendation(
            "supported", "context_dependent", "medium", detected,
            "The scanner identified a statically visible key size or curve "
            "that falls below its configured security expectation.",
            "Security depends on key type, strength, protocol, and supported "
            "library parameters; a larger size alone does not establish security.",
            "Selecting a currently supported parameter that meets policy "
            "addresses the detected undersizing while retaining protocol compatibility.",
            correction,
            limitations=(
                "The scanner's static parameter observation does not establish key entropy or protocol suitability.",
                "No library-specific code correction is generated unless the API context is identified.",
            ),
        )

    if rule_id == "CG013":
        return _recommendation(
            "supported", "context_dependent", "medium", detected,
            "Reusing one secret for encryption and authentication can "
            "couple cryptographic roles and violate key-separation assumptions.",
            "Independent keys or a KDF with distinct labels and domain "
            "separation keep the cryptographic roles separate.",
            "Key separation prevents one primitive's use from implicitly "
            "sharing key material with another.",
            existing_remediation or
            "Use independent keys, or derive role-specific keys with a "
            "reviewed KDF and distinct domain-separation labels.",
            limitations=("The analysis reports a possible shared identifier; it does not prove runtime key equality.",),
        )

    if rule_id == "CG014":
        evidence_lower = evidence.lower()
        context_lower = f"{evidence} {api}".lower()
        if not evidence and not api:
            return _recommendation(
                "manual_review", "manual_review", "low", detected,
                "The finding identifies a password-hashing concern without "
                "preserving the hash or KDF context.",
                "Password storage requires a salted password KDF with "
                "deployment-appropriate cost parameters.",
                "A specific work-factor change cannot be selected without "
                "knowing the detected API and its current parameters.",
                "Inspect the original hash/KDF call and use its documented "
                "password-hashing configuration; plan migration of stored "
                "hashes. No code correction is selected without that context.",
            )
        if "bcrypt" in context_lower:
            action = (
                "Raise the detected bcrypt work factor to a value "
                "benchmarked for the deployment; preserve the library's "
                "salt handling and plan rehashing on successful login."
            )
        elif "argon2" in context_lower:
            action = (
                "Use Argon2id with a unique salt and benchmark-adjusted "
                "time and memory costs; preserve verification compatibility "
                "for existing hashes."
            )
        elif "pbkdf2" in context_lower:
            action = (
                "Raise the detected PBKDF2 iteration count to a value "
                "benchmarked against current policy, retain a unique salt, "
                "and plan verification/migration for existing hashes."
            )
        elif "scrypt" in context_lower:
            action = (
                "Set scrypt cost parameters to values benchmarked for the "
                "deployment, retain a unique salt, and plan rehashing "
                "without changing existing verification semantics."
            )
        elif (
            "fast hash api" in evidence_lower
            or "password kdf" in evidence_lower
            or any(
                marker in api.lower()
                for marker in (
                    "hashlib.md5",
                    "hashlib.sha1",
                    "hashlib.sha256",
                    "hashlib.sha512",
                )
            )
        ):
            action = (
                "Replace the fast general-purpose digest with a maintained "
                "password-hashing KDF such as Argon2id, bcrypt, scrypt, or "
                "policy-approved PBKDF2; preserve unique salts and plan "
                "rehashing on successful authentication."
            )
        else:
            return _recommendation(
                "manual_review", "manual_review", "low", detected,
                "The available evidence does not identify a supported "
                "password-hashing API or parameter issue.",
                "Different KDF libraries have distinct salts, parameters, "
                "and verification interfaces.",
                "Manual review avoids transferring one library's parameters "
                "to another API.",
                "Review the exact password-hashing API and its documented "
                "parameters; no code correction is selected.",
            )
        return _recommendation(
            "supported", "context_dependent", "medium", detected,
            "Fast general-purpose hashes and weak work factors make "
            "offline password guessing less costly.",
            "Password storage requires a salted password KDF with cost "
            "parameters benchmarked for the deployment; do not substitute "
            "a fast digest.",
            "A memory- or work-hard KDF raises the cost of each password "
            "guess; migration must preserve verification of existing hashes.",
            action,
            limitations=(
                "The recommendation does not select or validate a package version.",
                "Existing password hashes require an explicit compatibility and rehashing plan.",
            ),
        )

    if rule_id == "CG015":
        specific_context = f"{title} {evidence}".lower()
        if "curve" in specific_context or "secp192" in specific_context or "p-192" in specific_context:
            action = (
                "Select a currently supported curve that meets the "
                "application's protocol and security policy; verify key and "
                "signature interoperability before migration."
            )
        elif "pkcs#1 v1.5" in specific_context and "encrypt" in specific_context:
            action = (
                "For RSA encryption, migrate to OAEP with an appropriate "
                "hash and MGF. Do not apply this encryption padding to signing."
            )
        elif (
            ("pss" in specific_context or "signature" in specific_context)
            and ("ecdsa" in specific_context or "ecc" in specific_context)
        ):
            action = (
                "For ECDSA, select a policy-approved modern hash supported "
                "by the detected library and preserve its documented "
                "signature/verification format."
            )
        elif "pss" in specific_context or "signature" in specific_context:
            action = (
                "For RSA signatures, use the library's PSS signing and "
                "verification APIs with policy-approved parameters, and "
                "keep both sides interoperable."
            )
        else:
            action = (
                "Review the reported RSA/ECC operation and use a maintained, "
                "policy-approved parameter and padding choice."
            )
        if not any(
            indicator in specific_context
            for indicator in ("encrypt", "signature", "sign", "verify", "curve", "secp192", "p-192")
        ):
            action = (
                "The operation is not sufficiently identified. Review the "
                "original RSA/ECC call and its library documentation before "
                "choosing a parameter or padding correction."
            )
        return _recommendation(
            "manual_review", "context_dependent", "medium", detected,
            "Some RSA padding and weak curve choices do not provide the "
            "security properties expected for the operation.",
            "Encryption and signatures require different padding choices; "
            "the finding title and evidence determine which is applicable.",
            "Using a supported construction for the specific operation "
            "avoids the detected legacy padding or curve weakness.",
            existing_remediation or action,
            limitations=("Do not change encryption padding and signature padding interchangeably.",),
        )

    if rule_id == "MLKEM001":
        operation = _text(finding, "operation")
        parameter_set = _text(finding, "parameter_set")
        recognized_operations = {
            "ML-KEM.KeyGen",
            "ML-KEM.Encaps",
            "ML-KEM.Decaps",
        }
        recognized_parameter_sets = {
            "ML-KEM-512",
            "ML-KEM-768",
            "ML-KEM-1024",
        }
        if operation not in recognized_operations:
            context = (
                "The operation is missing or not one of the recognized "
                "public ML-KEM operations; the recognition result is "
                "insufficient for operation-specific guidance."
            )
            recommendation = (
                "Manually identify the ML-KEM operation and compare it with "
                "the library's FIPS 203 documentation. No code change is "
                "recommended from ambiguous API recognition."
            )
        elif parameter_set not in recognized_parameter_sets:
            context = (
                f"The recognized operation is {operation}, but a supported "
                "FIPS 203 parameter set is not recorded."
            )
            recommendation = (
                "Confirm the parameter set supported by the selected "
                "library and ensure it is used consistently across related "
                "ML-KEM operations. No code change is proposed."
            )
        else:
            context = (
                f"The recognized operation is {operation} using "
                f"{parameter_set}; static name recognition does not verify "
                "the implementation or module validation."
            )
            recommendation = (
                "Review the recorded operation and parameter set against "
                "the library's FIPS 203 documentation and validation scope. "
                "No code change is recommended solely from API recognition."
            )
        return _recommendation(
            "manual_review", "manual_review", "low", detected,
            "Recognition of ML-KEM API use is informational and is not "
            "itself a vulnerability finding.",
            f"FIPS 203 specifies ML-KEM operations and parameter sets. {context}",
            "Static API-name recognition cannot establish implementation "
            "correctness, module validation, or deployment suitability.",
            recommendation,
            limitations=("This static observation does not establish FIPS compliance or validation.",),
        )

    if has_fips_context:
        operation = _text(finding, "operation", "the reported operation")
        parameter_set = _text(finding, "parameter_set")
        requirement_ids = set(requirement_ids)
        if "F203-RNG-001" in requirement_ids:
            requirement_context = (
                "The mapping concerns approved random-bit generation and "
                "minimum strength for ML-KEM key generation or encapsulation; "
                "source matching cannot establish either property."
            )
            recommendation = (
                "Verify that the validated cryptographic module and its "
                "approved random-bit generator satisfy the applicable "
                "FIPS 203 strength requirements. Do not replace ML-KEM "
                "randomness with custom code."
            )
        elif any(item.startswith("F203-PSET-") for item in requirement_ids):
            requirement_context = (
                "The mapping concerns selection and validation of one of "
                "FIPS 203's standardized ML-KEM parameter sets."
            )
            recommendation = (
                "Confirm that the selected parameter set is one supported "
                "by the validated library and is consistent across key "
                "generation, encapsulation, and decapsulation."
            )
        elif any(
            item.startswith(("F203-VAL-", "F203-DEC-", "F203-ENC-"))
            for item in requirement_ids
        ):
            requirement_context = (
                "The mapping concerns ML-KEM operation inputs, outputs, "
                "encoding, or implicit-rejection behavior."
            )
            recommendation = (
                "Review the mapped operation against the library's FIPS 203 "
                "documentation and validation scope; do not implement a "
                "custom replacement for standardized ML-KEM operations."
            )
        else:
            requirement_context = (
                "The requirement identifiers are preserved, but this "
                "remediation layer has no operation-specific correction "
                "for the mapped requirements."
            )
            recommendation = (
                "Manually review the exact FIPS 203 requirement mapping "
                "against the selected library and implementation."
            )
        selected_set = (
            f" for {parameter_set}" if parameter_set else ""
        )
        return _recommendation(
            "manual_review", "manual_review", "low", detected,
            "A static ML-KEM or FIPS 203 traceability record does not "
            "establish that the implementation follows the mapped "
            "requirement at runtime.",
            f"{requirement_context} The recorded operation is "
            f"{operation}{selected_set}; this is traceability, not a "
            "compliance assessment.",
            "Reviewing the mapped requirement against the selected "
            "implementation and its validation scope can identify gaps "
            "that source pattern matching cannot verify.",
            recommendation,
            limitations=("A source recommendation cannot establish FIPS compliance, module validation, or algorithm correctness.",),
        )

    if rule_id == "CG000":
        return _recommendation(
            "unsupported", "unsupported", "none", detected,
            "The source could not be parsed, so semantic cryptographic "
            "interpretation is unavailable.",
            "A syntax diagnostic alone does not identify a crypto correction.",
            "Correcting the reported syntax issue may allow a later scan to "
            "analyze the file, but is not a security remediation.",
            "Fix the syntax error separately, then rerun the audit.",
        )

    return _recommendation(
        "unsupported", "unsupported", "none", detected,
        "No rule-specific security interpretation is available in this "
        "remediation layer.",
        "Generic advice could be inappropriate without a supported rule "
        "and its context.",
        "Manual review is safer than a speculative code change.",
        "Review the finding and its evidence manually; no automated "
        "remediation recommendation is available for this rule.",
    )


def _qualified_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else None
    return None


def _template_imports(tree):
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            imported.update(
                f"{node.module}.{alias.name}"
                for alias in node.names
            )
    return imported


def _template_calls(tree):
    return {
        _qualified_name(node.func)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and _qualified_name(node.func)
    }


def _contains_string_or_bytes_literal(tree):
    return any(
        isinstance(node, ast.Constant)
        and isinstance(node.value, (str, bytes))
        and bool(node.value)
        for node in ast.walk(tree)
    )


def validate_remediation(finding, advice):
    """Validate proposal structure and code syntax without executing code."""
    if not isinstance(finding, Mapping) or not isinstance(advice, Mapping):
        return {
            "status": "invalid",
            "checks": [],
            "limitations": ["Finding and advice must be mappings."],
            "fips203_requirement_ids": [],
            "fips203_references": [],
        }

    original_finding = deepcopy(finding)
    checks = ["finding and advice structures are mappings"]
    limitations = [
        "Passing validation checks does not prove cryptographic correctness, security, or production applicability.",
        "No project or template code is executed.",
    ]
    template = advice.get("template")
    proposal = advice.get("proposal")
    requirement_ids = finding.get("fips203_requirement_ids", [])
    references = finding.get("fips203_references", [])
    validation = {
        "status": "not_validated",
        "checks": checks,
        "limitations": limitations,
        "fips203_requirement_ids": list(requirement_ids)
        if isinstance(requirement_ids, (list, tuple)) else [],
        "fips203_references": list(references)
        if isinstance(references, (list, tuple)) else [],
    }

    required_advice_fields = (
        "status",
        "applicability",
        "recommendation_confidence",
        "explanation",
        "recommendation",
        "limitations",
        "proposal",
    )
    if any(field not in advice for field in required_advice_fields):
        validation["status"] = "invalid"
        validation["limitations"].append(
            "Advice is missing required recommendation fields."
        )
        return validation
    if (
        not isinstance(advice.get("status"), str)
        or advice.get("status") not in {"supported", "manual_review", "unsupported"}
        or not isinstance(advice.get("applicability"), str)
        or advice.get("applicability") not in {
            "high", "context_dependent", "manual_review", "unsupported"
        }
        or not isinstance(advice.get("recommendation_confidence"), str)
        or advice.get("recommendation_confidence") not in {
            "high", "medium", "low", "none"
        }
        or not isinstance(advice.get("recommendation"), str)
        or not isinstance(advice.get("limitations"), list)
        or not all(isinstance(item, str) for item in advice["limitations"])
    ):
        validation["status"] = "invalid"
        validation["limitations"].append(
            "Recommendation status, confidence, or text fields are malformed."
        )
        return validation
    explanation = advice.get("explanation")
    if not isinstance(explanation, Mapping) or not all(
        isinstance(explanation.get(field), str)
        for field in (
            "detected",
            "risk",
            "cryptographic_context",
            "why_correction_helps",
        )
    ):
        validation["status"] = "invalid"
        validation["limitations"].append(
            "Recommendation explanation is malformed."
        )
        return validation
    if not isinstance(proposal, Mapping):
        validation["status"] = "invalid"
        validation["limitations"].append(
            "Proposal metadata is missing or malformed."
        )
        return validation
    if proposal.get("applied") is not False:
        validation["status"] = "invalid"
        validation["limitations"].append(
            "Recommendations must remain explicitly unapplied."
        )
        return validation
    if (
        not isinstance(proposal.get("status"), str)
        or proposal.get("status") not in {
            "display_only", "manual_review", "unsupported"
        }
        or (
            proposal.get("correction") is not None
            and not isinstance(proposal.get("correction"), str)
        )
        or not isinstance(proposal.get("why_it_addresses_finding"), str)
    ):
        validation["status"] = "invalid"
        validation["limitations"].append(
            "Proposal state or correction fields are malformed."
        )
        return validation
    for field in (
        "required_imports",
        "assumptions",
        "migration_considerations",
        "manual_decisions",
        "properties_preserved",
    ):
        value = proposal.get(field)
        if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value
        ):
            validation["status"] = "invalid"
            validation["limitations"].append(
                f"Proposal field '{field}' must be a list of strings."
            )
            return validation
    if not isinstance(proposal.get("library_api_compatibility"), str):
        validation["status"] = "invalid"
        validation["limitations"].append(
            "Proposal library/API compatibility must be stated."
        )
        return validation
    checks.append("proposal fields are structurally valid and unapplied")

    if template is None:
        validation["limitations"].append(
            "No code snippet was generated; only the recommendation structure was checked."
        )
        if finding != original_finding:
            validation["status"] = "invalid"
            validation["limitations"].append(
                "The original finding changed during validation."
            )
        return validation

    failures = []
    tree = None
    if not isinstance(template, Mapping):
        failures.append("template is not a mapping")
        validation["status"] = "invalid"
        validation["limitations"].extend(failures)
        return validation

    code = template.get("code")
    language = template.get("language")
    if language != "python" or not isinstance(code, str):
        failures.append("only Python code templates are supported")
    else:
        try:
            tree = ast.parse(code, filename="<remediation-template>")
        except SyntaxError:
            tree = None
            failures.append("template has invalid Python syntax")

        if tree is not None:
            checks.append("template parses as Python syntax; it was not executed")
            required_imports = template.get("required_imports")
            required_calls = template.get("required_api_calls")
            compatible_rules = template.get("compatible_rule_ids")
            compatible_modes = template.get("compatible_modes")
            compatible_apis = template.get("compatible_apis")
            properties_preserved = template.get("properties_preserved")
            template_lists = (
                required_imports,
                required_calls,
                compatible_rules,
                compatible_modes,
                compatible_apis,
                properties_preserved,
                template.get("assumptions"),
                template.get("migration_considerations"),
                template.get("manual_decisions"),
            )
            if not all(
                isinstance(items, list)
                and all(isinstance(item, str) for item in items)
                for items in template_lists
            ):
                failures.append("template applicability metadata is incomplete")
            else:
                if not all((
                    required_imports,
                    required_calls,
                    compatible_rules,
                    compatible_apis,
                    properties_preserved,
                    template["assumptions"],
                    template["migration_considerations"],
                    template["manual_decisions"],
                )):
                    failures.append("template omits required proposal details")
                if (
                    proposal["required_imports"] != required_imports
                    or proposal["assumptions"] != template["assumptions"]
                    or proposal["migration_considerations"]
                    != template["migration_considerations"]
                    or proposal["manual_decisions"] != template["manual_decisions"]
                    or proposal["properties_preserved"] != properties_preserved
                ):
                    failures.append("proposal details do not match the template metadata")
                compatibility = template.get("compatibility")
                if not isinstance(compatibility, str) or not compatibility.strip():
                    failures.append("template compatibility metadata is missing")
                imports = _template_imports(tree)
                calls = _template_calls(tree)
                if not set(required_imports).issubset(imports):
                    failures.append("template is missing a declared required import")
                else:
                    checks.append("required imports are present")
                if not set(required_calls).issubset(calls):
                    failures.append("template is missing a declared required API call")
                else:
                    checks.append("required API calls are present")
                    checks.append(
                        "declared cryptographic properties have required API call evidence"
                    )
                if _text(finding, "rule_id") not in compatible_rules:
                    failures.append("template does not apply to this finding rule")
                finding_mode = _text(finding, "mode").upper()
                if (
                    finding_mode
                    and finding_mode not in compatible_modes
                ):
                    failures.append("template does not apply to this cipher mode")
                if _text(finding, "api") not in compatible_apis:
                    failures.append("template API does not match the finding API")
                else:
                    checks.append("template API matches the finding API")

            if requirement_ids or references:
                failures.append(
                    "generic code templates are not validated for FIPS 203-linked findings"
                )
            if _text(finding, "library_version"):
                failures.append(
                    "the template has no validated compatibility range for the reported library version"
                )
            if _contains_string_or_bytes_literal(tree):
                failures.append(
                    "template contains a string or bytes literal that could embed a secret or fixed cryptographic value"
                )
            else:
                checks.append(
                    "template contains no embedded string or bytes literals"
                )

    if finding != original_finding:
        failures.append("the original finding changed during validation")
    else:
        checks.append("original finding remains unchanged")

    if failures:
        validation["status"] = "invalid"
        validation["limitations"].extend(failures)
    elif tree is not None:
        validation["status"] = "passed"
        validation["limitations"].append(
            "The installed dependency version and runtime behavior were not validated."
        )
    return validation


def recommend_finding(finding):
    """Return display-only advice, proposal metadata, and safe validation results."""
    advice = _recommend_finding(finding)
    template = advice["template"]
    proposal_status = (
        "display_only"
        if advice["status"] == "supported"
        else advice["status"]
    )
    advice["proposal"] = {
        "status": proposal_status,
        "applied": False,
        "correction": (
            advice["recommendation"]
            if advice["status"] == "supported" else None
        ),
        "why_it_addresses_finding": advice["explanation"]["why_correction_helps"],
        "required_imports": (
            list(template.get("required_imports", []))
            if isinstance(template, Mapping) else []
        ),
        "assumptions": (
            list(template.get("assumptions", []))
            if isinstance(template, Mapping)
            else ["No source code is changed; this guidance is display-only."]
        ),
        "library_api_compatibility": (
            template.get("compatibility")
            if isinstance(template, Mapping)
            else "No library-specific code template is generated; verify the target API and version manually."
        ),
        "migration_considerations": (
            list(template.get("migration_considerations", []))
            if isinstance(template, Mapping)
            else [
                "Review persisted data and protocol compatibility before changing cryptographic behavior, where relevant."
            ]
        ),
        "manual_decisions": (
            list(template.get("manual_decisions", []))
            if isinstance(template, Mapping)
            else [
                "Confirm the finding's context and deployment requirements before applying guidance."
            ]
        ),
        "properties_preserved": (
            list(template.get("properties_preserved", []))
            if isinstance(template, Mapping) else []
        ),
    }
    advice["validation"] = validate_remediation(finding, advice)
    if advice["validation"]["status"] == "invalid" and template is not None:
        advice["template"] = None
        advice["status"] = "manual_review"
        advice["applicability"] = "manual_review"
        advice["proposal"]["status"] = "manual_review"
        advice["proposal"]["correction"] = None
        advice["proposal"]["required_imports"] = []
        advice["proposal"]["properties_preserved"] = []
        if _text(finding, "library_version"):
            advice["proposal"]["library_api_compatibility"] = (
                "A library version was reported, but no validated "
                "compatibility range is available."
            )
        advice["limitations"].append(
            "The proposed code template failed validation and is not presented."
        )
    return advice

