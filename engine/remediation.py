"""Finding-linked explanations and conservative remediation guidance."""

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


def recommend_finding(finding):
    """Explain one normalized finding without altering its source or metadata."""
    if not isinstance(finding, Mapping):
        raise TypeError("finding must be a mapping")

    rule_id = _text(finding, "rule_id")
    title = _text(finding, "title", "Unspecified finding")
    evidence = _text(finding, "evidence").lower()
    api = _text(finding, "api").lower()
    existing_remediation = _text(finding, "remediation")
    requirement_ids = finding.get("fips203_requirement_ids", [])
    has_fips_context = (
        isinstance(requirement_ids, (list, tuple)) and bool(requirement_ids)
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
        if "mac tag" in lower_title or "gcm decryption" in lower_title:
            recommendation = (
                "Use the library's authenticated-decryption method (for "
                "PyCryptodome, decrypt_and_verify) and reject the message "
                "when verification fails."
            )
            risk = "Accepting GCM plaintext without checking its authentication tag permits undetected tampering."
        elif "equality" in lower_title or "comparison" in lower_title:
            recommendation = (
                "Use hmac.compare_digest for MAC/tag bytes or the "
                "cryptographic library's dedicated signature-verification API."
            )
            risk = "Ordinary equality may leak comparison progress for secret-dependent authentication values."
        elif "pbkdf2" in lower_title:
            recommendation = (
                "Set a password-KDF work factor appropriate to current "
                "policy and benchmark the deployment; preserve unique salts."
            )
            risk = "A low PBKDF2 iteration count makes each offline password guess cheaper."
        else:
            recommendation = existing_remediation or (
                "Review the reported cryptographic API call and use its "
                "dedicated verification or parameter-setting API."
            )
            risk = "Misusing verification or derivation APIs can bypass expected cryptographic checks."
        return _recommendation(
            "supported", "context_dependent", "medium", detected, risk,
            "Verification, constant-time comparison, and password derivation "
            "are different API concerns; use the finding-specific operation.",
            "The library's authenticated verification or a policy-appropriate "
            "derivation parameter addresses the particular misuse reported.",
            recommendation,
        )

    if rule_id == "CG002":
        if "ecb" in title.lower():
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
                    if "cryptodome" in api or "pycryptodome" in evidence
                    else None
                ),
                limitations=("The finding does not identify a complete application data format.",),
            )
        if "cbc" in title.lower():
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
                existing_remediation or
                "Review IV generation, IV/ciphertext authentication, and "
                "verification before decryption. Prefer an authenticated "
                "encryption mode for new designs.",
            )
        if "gcm" in title.lower():
            template = (
                _REMEDIATION_TEMPLATES["pycryptodome_aes_gcm"]
                if "cryptodome" in api or "pycryptodome" in evidence
                else None
            )
            return _recommendation(
                "manual_review", "context_dependent", "medium", detected,
                "GCM security depends on nonce uniqueness per key and "
                "successful authentication-tag verification before "
                "plaintext is trusted.",
                "The static finding describes checks on nonce use and "
                "authentication calls; it cannot establish every runtime "
                "nonce value or every consumer's verification behavior.",
                "Enforcing per-key nonce uniqueness and verifying the tag "
                "addresses the GCM conditions the finding asks to review.",
                existing_remediation or
                "Review nonce uniqueness for each key and ensure decryption "
                "rejects data unless authentication-tag verification succeeds.",
                template=template,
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
            "supported", "context_dependent", "high", detected, risk, context,
            f"Replacing {algorithm} with a purpose-appropriate modern "
            "primitive removes the specific legacy weakness, subject to "
            "correct parameter and protocol use.",
            existing_remediation or
            "Replace the legacy primitive with a maintained algorithm "
            "appropriate to the use; plan compatibility and data migration.",
            limitations=("The replacement must be selected for the actual protocol and purpose.",),
        )

    if rule_id == "CG008":
        fips_limit = (
            " FIPS 203 traceability is retained, but this recommendation "
            "does not establish an approved RBG, module validation, or "
            "FIPS conformance."
            if has_fips_context else ""
        )
        return _recommendation(
            "supported", "context_dependent", "high", detected,
            "Python's general-purpose random generator is not designed to "
            "provide cryptographic unpredictability for keys, nonces, or tokens.",
            "For ordinary application secrets use Python's secrets module "
            "or os.urandom; ML-KEM randomness additionally has FIPS 203 "
            "approved-RBG and strength requirements.",
            "A cryptographic random source is designed for unpredictable "
            "security-sensitive output instead of simulation-oriented randomness.",
            (existing_remediation or
             "Use secrets or os.urandom for security-sensitive values.") + fips_limit,
            template=(
                None if has_fips_context
                else _REMEDIATION_TEMPLATES["python_secure_random"]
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
            "Key lifecycle requires secret storage and rotation; IV "
            "requirements differ by mode (unpredictability for CBC, "
            "uniqueness per key for GCM).",
            "Removing literals prevents repeatable source exposure; "
            "mode-specific generation and lifecycle controls address "
            "parameter reuse risks.",
            ("Load keys from an approved secret/key-management system; "
             "rotate a live key that has been committed." if is_key else
             "Generate a new CBC IV for each encryption or enforce GCM "
             "nonce uniqueness per key. Keep each parameter with its ciphertext."),
            limitations=("Static analysis cannot determine whether a reported value is deployed or reused at runtime.",),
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
        return _recommendation(
            "supported", "context_dependent", "medium", detected,
            "The scanner identified a statically visible key size or curve "
            "that falls below its configured security expectation.",
            "Security depends on key type, strength, protocol, and supported "
            "library parameters; a larger size alone does not establish security.",
            "Selecting a currently supported parameter that meets policy "
            "addresses the detected undersizing while retaining protocol compatibility.",
            existing_remediation or
            "Choose a currently supported key size or curve using your "
            "security policy and the crypto library's documentation.",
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
        return _recommendation(
            "supported", "context_dependent", "medium", detected,
            "Fast general-purpose hashes and weak work factors make "
            "offline password guessing less costly.",
            "Password storage requires a salted password KDF with cost "
            "parameters benchmarked for the deployment; do not substitute "
            "a fast digest.",
            "A memory- or work-hard KDF raises the cost of each password "
            "guess; migration must preserve verification of existing hashes.",
            existing_remediation or
            "Use a maintained password-hashing KDF with a unique salt and "
            "deployment-appropriate parameters; plan rehashing on successful login.",
        )

    if rule_id == "CG015":
        specific_context = f"{title} {evidence}".lower()
        if "pkcs#1 v1.5" in specific_context:
            action = (
                "For RSA encryption, migrate to OAEP with an appropriate "
                "hash and MGF. Do not apply this encryption padding to signing."
            )
        elif "pss" in specific_context or "signature" in specific_context:
            action = (
                "For RSA signatures, use the library's PSS signing and "
                "verification APIs with policy-approved parameters."
            )
        elif "curve" in specific_context or "secp192" in specific_context or "p-192" in specific_context:
            action = (
                "Replace the weak curve with a currently supported curve "
                "approved by the application's cryptographic policy."
            )
        else:
            action = (
                "Review the reported RSA/ECC operation and use a maintained, "
                "policy-approved parameter and padding choice."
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
        return _recommendation(
            "manual_review", "manual_review", "low", detected,
            "Recognition of ML-KEM API use is informational and is not "
            "itself a vulnerability finding.",
            "FIPS 203 specifies ML-KEM operations and parameter sets; "
            "static recognition cannot establish implementation correctness, "
            "module validation, or deployment suitability.",
            "A review against the applicable FIPS 203 requirements and the "
            "library's validation scope clarifies what the source evidence "
            "can and cannot support.",
            "No code change is recommended solely from ML-KEM recognition. "
            "Review the recorded FIPS 203 requirements and your module's "
            "validation and deployment documentation.",
            limitations=("This static observation does not establish FIPS compliance or validation.",),
        )

    if has_fips_context:
        operation = _text(finding, "operation", "the reported operation")
        parameter_set = _text(finding, "parameter_set")
        selected_set = (
            f" for {parameter_set}" if parameter_set else ""
        )
        return _recommendation(
            "manual_review", "manual_review", "low", detected,
            "A static ML-KEM or FIPS 203 traceability record does not "
            "establish that the implementation follows the mapped "
            "requirement at runtime.",
            f"FIPS 203 requirement identifiers describe traceability for "
            f"{operation}{selected_set}; they are not a compliance assessment.",
            "Reviewing the mapped requirement against the selected "
            "implementation and its validation scope can identify gaps "
            "that source pattern matching cannot verify.",
            "Manually compare the operation and parameter-set handling "
            "with the attached FIPS 203 requirement mapping. Treat its "
            "assessment as not established until independently verified.",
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

