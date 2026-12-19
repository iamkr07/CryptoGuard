import ast
import re
from collections import Counter

try:
    from .audit_finding import redact_sensitive_text
    from .mlkem_scanner import scan_mlkem_code
except ImportError:
    from audit_finding import redact_sensitive_text
    from mlkem_scanner import scan_mlkem_code


WEAK_CRYPTO_RULES_BY_API = {
    "hashlib.md5": ("CG003", "MD5", "MD5 hash usage"),
    "Crypto.Hash.MD5.new": ("CG003", "MD5", "MD5 hash usage"),
    "hashlib.sha1": ("CG004", "SHA-1", "SHA-1 hash usage"),
    "Crypto.Hash.SHA1.new": ("CG004", "SHA-1", "SHA-1 hash usage"),
    "Crypto.Cipher.DES.new": ("CG005", "DES", "DES cipher usage"),
    "Crypto.Cipher.DES3.new": ("CG006", "3DES", "3DES cipher usage"),
    "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES": (
        "CG006", "3DES", "TripleDES cipher usage"
    ),
    "cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES": (
        "CG006", "3DES", "TripleDES cipher usage"
    ),
    "Crypto.Cipher.ARC4.new": ("CG007", "RC4", "RC4 cipher usage"),
    "cryptography.hazmat.primitives.ciphers.algorithms.ARC4": (
        "CG007", "RC4", "ARC4 cipher usage"
    ),
    "cryptography.hazmat.decrepit.ciphers.algorithms.ARC4": (
        "CG007", "RC4", "ARC4 cipher usage"
    ),
}

WEAK_CRYPTO_RECOMMENDATIONS = {
    "CG003": "Use a modern hash such as SHA-256 for security-sensitive hashing.",
    "CG004": "Use a modern hash such as SHA-256 instead of SHA-1.",
    "CG005": "Replace DES with a modern authenticated cipher such as AES-GCM.",
    "CG006": "Replace 3DES with a modern authenticated cipher such as AES-GCM.",
    "CG007": "Replace RC4 with a modern authenticated cipher such as AES-GCM.",
}

INSECURE_RANDOM_APIS = {
    "random.random",
    "random.randint",
    "random.choice",
    "random.randrange",
    "random.getrandbits",
}

CRYPTO_CONTEXT_WORDS = {
    "auth",
    "authentication",
    "credential",
    "credentials",
    "csrf",
    "iv",
    "key",
    "keys",
    "nonce",
    "password",
    "salt",
    "secret",
    "seed",
    "token",
    "tokens",
}

AES_IV_MODES = {
    "MODE_CBC",
    "MODE_CFB",
    "MODE_OFB",
    "MODE_OPENPGP",
}

AES_NONCE_MODES = {
    "MODE_CCM",
    "MODE_CTR",
    "MODE_EAX",
    "MODE_GCM",
    "MODE_OCB",
    "MODE_SIV",
}

CRYPTO_KEY_NAME_QUALIFIERS = {
    "access",
    "aes",
    "api",
    "asymmetric",
    "cipher",
    "crypto",
    "credential",
    "decryption",
    "derived",
    "encryption",
    "hmac",
    "mac",
    "master",
    "material",
    "private",
    "public",
    "rsa",
    "secret",
    "session",
    "signing",
    "symmetric",
    "tls",
}

NON_KEY_NAME_WORDS = {
    "cache",
    "database",
    "dict",
    "fixture",
    "lookup",
    "map",
    "sample",
    "test",
}

FILE_WRITE_METHODS = {"write", "writelines", "write_bytes", "write_text"}
LOGGING_METHODS = {
    "critical",
    "debug",
    "error",
    "exception",
    "info",
    "log",
    "warning",
}
SERIALIZER_APIS = {
    "json.dump",
    "json.dumps",
    "marshal.dump",
    "marshal.dumps",
    "pickle.dump",
    "pickle.dumps",
    "yaml.dump",
    "yaml.dump_all",
    "yaml.safe_dump",
    "yaml.safe_dump_all",
}

PASSWORD_CONTEXT_NAMES = {
    "credential",
    "credentials",
    "passwd",
    "password",
    "user_password",
    "pin",
}

PASSWORD_FAST_HASH_APIS = {
    "hashlib.md5": "MD5",
    "hashlib.sha1": "SHA-1",
    "hashlib.sha256": "SHA-256",
    "hashlib.sha512": "SHA-512",
    "Crypto.Hash.MD5.new": "MD5",
    "Crypto.Hash.SHA1.new": "SHA-1",
    "Crypto.Hash.SHA256.new": "SHA-256",
    "Crypto.Hash.SHA512.new": "SHA-512",
}

APPROVED_PASSWORD_HASH_APIS = {
    "argon2.PasswordHasher",
    "argon2.PasswordHasher.hash",
    "argon2.PasswordHasher.verify",
    "argon2.low_level.hash_secret",
    "argon2.low_level.verify_secret",
    "bcrypt.hashpw",
    "bcrypt.checkpw",
    "bcrypt.kdf",
    "bcrypt.gensalt",
    "hashlib.pbkdf2_hmac",
    "hashlib.scrypt",
    "werkzeug.security.generate_password_hash",
    "werkzeug.security.check_password_hash",
    "django.contrib.auth.hashers.make_password",
    "django.contrib.auth.hashers.check_password",
}

RSA_GENERATION_APIS = {
    "Crypto.PublicKey.RSA.generate",
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
}

ECC_GENERATION_APIS = {
    "Crypto.PublicKey.ECC.generate",
    "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key",
}

WEAK_EC_CURVE_NAMES = {
    "p-192": "P-192",
    "secp192r1": "secp192r1",
}

WEAK_EC_CURVE_APIS = {
    "cryptography.hazmat.primitives.asymmetric.ec.SECP192R1": "secp192r1",
}


# ============================================================
# CRYPTOGUARD - SOURCE CODE SCANNER
# ============================================================

def scan_code(source_code):
    findings = []

    try:
        tree = ast.parse(source_code)
    except SyntaxError as error:
        return [{
            "rule_id": "CG000",
            "issue": "Python syntax error",
            "severity": "HIGH",
            "evidence": str(error),
            "line": error.lineno,
        }]

    assignments = get_assignments(tree)
    import_bindings = get_import_bindings(tree)

    # --------------------------------------------------------
    # CG001 - HARDCODED PASSWORD DETECTION
    # --------------------------------------------------------

    password_pattern = r'password\s*=\s*["\'](.+?)["\']'

    for line_number, line in enumerate(source_code.splitlines(), 1):
        match = re.search(password_pattern, line, re.IGNORECASE)

        if match:
            findings.append({
                "rule_id": "CG001",
                "issue": "Potential hardcoded password",
                "severity": "HIGH",
                "evidence": match.group(0),
                "line": line_number,
            })

    # --------------------------------------------------------
    # CG002 - AES ANALYSIS
    # --------------------------------------------------------

    aes_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and get_aes_mode(node) is not None
    ]
    potential_cbc_iv_reuse = find_cbc_iv_reuse(tree)

    gcm_encryptions = get_gcm_encryptions(tree)

    nonce_counts = Counter(
        (
            item["scope_id"],
            item["nonce_identity"],
            item["key_identity"],
        )
        for item in gcm_encryptions
        if (
            item["nonce_identity"] is not None
            and item["key_identity"] is not None
        )
    )

    for node in aes_calls:
        mode = get_aes_mode(node)
        resolved_api = resolve_imported_name(node.func, import_bindings)
        api = (
            resolved_api
            if resolved_api == "Crypto.Cipher.AES.new"
            else None
        )

        # ====================================================
        # AES-ECB
        # ====================================================

        if mode == "MODE_ECB":
            findings.append({
                "rule_id": "CG002",
                "issue": "Insecure AES-ECB mode detected",
                "severity": "HIGH",
                "line": node.lineno,
                "mode": "ECB",
                "api": api,
                "evidence": "AES.MODE_ECB encryption mode was detected.",
                "recommendation": (
                    "Avoid ECB mode. Use an authenticated encryption "
                    "mode such as AES-GCM."
                ),
            })

        # ====================================================
        # AES-CBC
        # ====================================================

        elif mode == "MODE_CBC":

            cipher_name = get_assignment_name(tree, node)
            usage = get_cipher_usage(tree, cipher_name, node)

            # Skip decryption-only cipher initialisations.
            if usage == "decrypt_only":
                continue

            iv_node = get_cbc_iv(node)

            if iv_node is None:
                iv_details = {
                    "status": "missing_iv",
                    "length": None,
                    "secure_generator_observed": False,
                }
            else:
                iv_details = inspect_random_value(iv_node, assignments)

            iv_length = iv_details["length"]

            if iv_length is None and iv_node is not None:
                resolved = resolve_value(iv_node, assignments)

                if isinstance(resolved, ast.Call) and resolved.args:
                    if isinstance(resolved.args[0], ast.Constant):
                        iv_length = resolved.args[0].value
                        iv_details["length"] = iv_length

            (
                hmac_generated,
                hmac_protects_data,
                hmac_verified,
                verification_before_decryption,
            ) = _cbc_authentication_observed(tree, node, iv_node)

            review_points = []

            if iv_node is None:
                review_points.append("CBC IV is missing.")

            if iv_length is not None and iv_length != 16:
                review_points.append("CBC IV should be 16 bytes for AES.")

            if not iv_details["secure_generator_observed"]:
                review_points.append(
                    "Verify that the IV is generated unpredictably."
                )

            if not hmac_generated:
                review_points.append(
                    "Separate HMAC generation was not observed."
                )

            if not hmac_protects_data:
                review_points.append(
                    "HMAC protection of both IV and ciphertext was not confirmed."
                )

            if not hmac_verified:
                review_points.append(
                    "HMAC verification using compare_digest was not observed."
                )

            if hmac_verified and not verification_before_decryption:
                review_points.append(
                    "Authentication should happen before decryption."
                )

            iv_reuse_points = potential_cbc_iv_reuse.get(id(node), [])
            iv_reuse_suspected = bool(iv_reuse_points)
            instance_context = _cipher_instance_context(tree, node)
            iv_binding = _name_binding_identity(
                iv_node,
                tree,
                instance_context["parent_map"] if instance_context else None,
            )
            key_binding = _name_binding_identity(
                get_cbc_key(node),
                tree,
                instance_context["parent_map"] if instance_context else None,
            )
            iv_reuse_status = (
                "unresolved"
                if iv_binding is None or key_binding is None
                else "potential_reuse"
                if iv_reuse_suspected
                else "not_observed"
            )
            review_points.extend(iv_reuse_points)

            severity = (
                "HIGH"
                if iv_node is None or (
                    iv_length is not None and iv_length != 16
                )
                else "MEDIUM"
            )

            findings.append({
                "rule_id": "CG002",
                "issue": "AES-CBC security configuration review",
                "severity": severity,
                "line": node.lineno,
                "mode": "CBC",
                "api": api,

                "iv_details": iv_details,
                "iv_reused": None,
                "same_iv_variable_reused": iv_reuse_suspected,
                "iv_reuse_suspected": iv_reuse_suspected,
                "iv_reuse_status": iv_reuse_status,

                "hmac_generated": hmac_generated,
                "hmac_generation_observed": hmac_generated,

                "hmac_protects_iv_and_ciphertext": hmac_protects_data,

                "hmac_verification": hmac_verified,
                "hmac_verification_observed": hmac_verified,

                "verification_before_decryption": verification_before_decryption,

                "review_points": review_points,
                "evidence": "; ".join(review_points),

                "recommendation": (
                    "Use a fresh unpredictable 16-byte IV for each encryption. "
                    "Authenticate IV and ciphertext with a separate MAC key. "
                    "Verify the MAC before decrypting or accepting plaintext."
                ),
            })

        # ====================================================
        # AES-GCM
        # ====================================================

        elif mode == "MODE_GCM":

            cipher_name = get_assignment_name(tree, node)
            usage = get_cipher_usage(tree, cipher_name, node)

            # Do not create a second finding for a decryption-only cipher.
            if usage == "decrypt_only":
                continue

            nonce_node = get_gcm_nonce(node)

            if nonce_node is None:
                nonce_details = {
                    "status": "automatic_nonce",
                    "length": None,
                    "secure_generator_observed": None,
                }
            else:
                nonce_details = inspect_random_value(
                    nonce_node, assignments
                )

            context = _cipher_instance_context(tree, node)
            nonce_identity = _name_binding_identity(
                nonce_node,
                tree,
                context["parent_map"] if context else None,
            )
            key_node = get_cbc_key(node)
            key_identity = _name_binding_identity(
                key_node,
                tree,
                context["parent_map"] if context else None,
            )
            nonce_reused = (
                context is not None
                and nonce_identity is not None
                and key_identity is not None
                and nonce_counts[(
                    context["scope_id"],
                    nonce_identity,
                    key_identity,
                )] > 1
            )
            nonce_reuse_status = (
                "unresolved"
                if (
                    context is None
                    or nonce_identity is None
                    or key_identity is None
                )
                else "potential_reuse"
                if nonce_reused
                else "not_observed"
            )

            encryption_auth, decryption_auth = check_gcm_authentication(
                tree,
                node,
            )

            review_points = []

            if nonce_node is None:
                review_points.append(
                    "Verify automatic nonce generation and storage."
                )
            elif not nonce_details["secure_generator_observed"]:
                review_points.append(
                    "Nonce generation and uniqueness need manual review."
                )

            if nonce_reused:
                review_points.append(
                    "The same nonce variable is used by multiple GCM encryptions."
                )

            if not encryption_auth:
                review_points.append(
                    "encrypt_and_digest() was not observed."
                )

            if not decryption_auth:
                review_points.append(
                    "decrypt_and_verify() was not observed."
                )

            findings.append({
                "rule_id": "CG002",
                "issue": "AES-GCM security configuration review",
                "severity": "HIGH" if nonce_reused else "MEDIUM",
                "line": node.lineno,
                "mode": "GCM",
                "api": api,

                "nonce_details": nonce_details,
                "same_nonce_variable_reused": nonce_reused,
                "nonce_reused": nonce_reused,
                "nonce_reuse_status": nonce_reuse_status,

                "encryption_authentication_observed": encryption_auth,
                "decryption_authentication_observed": decryption_auth,

                "review_points": review_points,
                "evidence": "; ".join(review_points),

                "recommendation": (
                    "Never reuse a nonce with the same key. Use "
                    "encrypt_and_digest() and verify authentication "
                    "with decrypt_and_verify() during decryption."
                ),
            })

    findings.extend(find_weak_crypto_findings(source_code, tree))
    findings.extend(find_insecure_password_hash_findings(tree))
    findings.extend(find_insecure_random_findings(source_code, tree))
    findings.extend(
        find_weak_key_strength_findings(tree, assignments, findings)
    )
    findings.extend(
        find_hardcoded_aes_key_findings(tree, assignments, findings)
    )
    findings.extend(
        find_hardcoded_aes_iv_nonce_findings(
            tree,
            assignments,
            findings,
        )
    )
    findings.extend(find_key_exposure_findings(tree))
    findings.extend(find_encryption_mac_key_reuse_findings(tree))
    findings.extend(find_rsa_ecc_misuse_findings(tree))
    findings.extend(find_api_misuse_findings(tree))
    findings.extend(scan_mlkem_code(source_code))

    return findings


# ============================================================
# GENERAL AST HELPERS
# ============================================================

def get_assignments(tree):
    assignments = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assignments[target.id] = node.value

        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.value:
                assignments[node.target.id] = node.value

    return assignments


def resolve_value(node, assignments, seen=None):
    if seen is None:
        seen = set()

    if isinstance(node, ast.Name):
        if node.id in seen or node.id not in assignments:
            return node

        seen.add(node.id)
        return resolve_value(assignments[node.id], assignments, seen)

    return node


def get_call_name(node):
    if not isinstance(node, ast.Call):
        return ""

    if isinstance(node.func, ast.Name):
        return node.func.id

    if isinstance(node.func, ast.Attribute):
        return node.func.attr

    return ""


def get_keyword_value(call, name):
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value

    return None


def get_import_bindings(tree):
    bindings = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                imported_name = alias.name if alias.asname else local_name
                bindings[local_name] = imported_name

        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            if not node.module:
                continue

            for alias in node.names:
                if alias.name == "*":
                    if node.module == "random":
                        for imported_api in INSECURE_RANDOM_APIS:
                            api_name = imported_api.split(".", 1)[1]
                            bindings[api_name] = imported_api
                    continue
                local_name = alias.asname or alias.name
                bindings[local_name] = f"{node.module}.{alias.name}"

    return bindings


def resolve_imported_name(node, bindings):
    if isinstance(node, ast.Name):
        return bindings.get(node.id)

    if isinstance(node, ast.Attribute):
        parent_name = resolve_imported_name(node.value, bindings)
        if parent_name is not None:
            return f"{parent_name}.{node.attr}"

    return None


def get_hashlib_new_algorithm(call):
    algorithm = (
        call.args[0]
        if call.args
        else get_keyword_value(call, "name")
    )
    if not isinstance(algorithm, ast.Constant):
        return None
    if not isinstance(algorithm.value, str):
        return None

    return algorithm.value.lower().replace("-", "").replace("_", "")


def find_weak_crypto_rule(imported_name, call):
    rule = WEAK_CRYPTO_RULES_BY_API.get(imported_name)
    if rule is not None:
        return rule

    if imported_name == "hashlib.new":
        algorithm = get_hashlib_new_algorithm(call)
        if algorithm == "md5":
            return "CG003", "MD5", "MD5 hash usage"
        if algorithm == "sha1":
            return "CG004", "SHA-1", "SHA-1 hash usage"

    return None


def find_weak_crypto_findings(source_code, tree):
    bindings = get_import_bindings(tree)
    findings = []

    calls = sorted(
        (
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )

    for call in calls:
        imported_name = resolve_imported_name(call.func, bindings)
        if imported_name is None:
            continue

        rule = find_weak_crypto_rule(imported_name, call)
        if rule is None:
            continue

        rule_id, algorithm, issue = rule
        source_call = ast.get_source_segment(source_code, call)
        evidence = f"{algorithm} API '{imported_name}'"
        if source_call:
            evidence += f" invoked as {source_call}"

        findings.append({
            "rule_id": rule_id,
            "issue": f"Potential weak {issue}",
            "severity": "HIGH",
            "line": call.lineno,
            "evidence": evidence,
            "recommendation": WEAK_CRYPTO_RECOMMENDATIONS[rule_id],
        })

    return findings


def get_static_aes_key_length(node, assignments):
    resolved = resolve_value(node, assignments)
    if not isinstance(resolved, ast.Constant):
        return None

    if isinstance(resolved.value, bytes):
        return len(resolved.value)
    if isinstance(resolved.value, str) and resolved.value.isascii():
        return len(resolved.value)
    return None


def is_cg001_password_key(node, assignments, existing_findings):
    literal = resolve_value(node, assignments)
    if not isinstance(literal, ast.Constant):
        return False
    if not isinstance(literal.value, (str, bytes)):
        return False

    password_finding_lines = {
        finding.get("line")
        for finding in existing_findings
        if finding.get("rule_id") == "CG001"
    }
    if literal.lineno not in password_finding_lines:
        return False

    return any(
        "password" in name.lower() and value is literal
        for name, value in assignments.items()
    )


def has_insecure_random_source(node, assignments, bindings, seen=None):
    if seen is None:
        seen = set()

    if isinstance(node, ast.Name):
        if node.id in seen or node.id not in assignments:
            return False
        seen.add(node.id)
        return has_insecure_random_source(
            assignments[node.id],
            assignments,
            bindings,
            seen,
        )

    if isinstance(node, ast.Call):
        if resolve_imported_name(node.func, bindings) in INSECURE_RANDOM_APIS:
            return True
        return any(
            has_insecure_random_source(
                argument,
                assignments,
                bindings,
                seen.copy(),
            )
            for argument in node.args
        ) or any(
            has_insecure_random_source(
                keyword.value,
                assignments,
                bindings,
                seen.copy(),
            )
            for keyword in node.keywords
        )

    return any(
        has_insecure_random_source(
            child,
            assignments,
            bindings,
            seen.copy(),
        )
        for child in ast.iter_child_nodes(node)
    )


def get_static_integer(node, assignments):
    resolved = resolve_value(node, assignments)
    if (
        isinstance(resolved, ast.Constant)
        and isinstance(resolved.value, int)
        and not isinstance(resolved.value, bool)
    ):
        return resolved.value
    return None


def get_rsa_key_size(call, api_name):
    if api_name == "Crypto.PublicKey.RSA.generate":
        return get_keyword_value(call, "bits") or (
            call.args[0] if call.args else None
        )
    return get_keyword_value(call, "key_size") or (
        call.args[1] if len(call.args) > 1 else None
    )


def get_ecc_curve_node(call):
    return get_keyword_value(call, "curve") or (
        call.args[0] if call.args else None
    )


def get_weak_ecc_curve(curve_node, api_name, assignments, bindings):
    curve = resolve_value(curve_node, assignments)

    if api_name == "Crypto.PublicKey.ECC.generate":
        if not isinstance(curve, ast.Constant) or not isinstance(
            curve.value, str
        ):
            return None
        return WEAK_EC_CURVE_NAMES.get(curve.value.lower())

    if not isinstance(curve, ast.Call):
        return None
    curve_api = resolve_imported_name(curve.func, bindings)
    return WEAK_EC_CURVE_APIS.get(curve_api)


def find_weak_key_strength_findings(tree, assignments, existing_findings):
    bindings = get_import_bindings(tree)
    findings = []
    calls = sorted(
        (
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )

    for call in calls:
        api_name = resolve_imported_name(call.func, bindings)

        if api_name == "Crypto.Cipher.AES.new":
            key_node = get_cbc_key(call)
            if key_node is None or has_insecure_random_source(
                key_node,
                assignments,
                bindings,
            ):
                continue
            if is_cg001_password_key(
                key_node,
                assignments,
                existing_findings,
            ):
                continue

            key_length = get_static_aes_key_length(key_node, assignments)
            if key_length is None or key_length in {16, 24, 32}:
                continue

            findings.append({
                "rule_id": "CG012",
                "issue": "Undersized or invalid AES key length",
                "severity": "HIGH",
                "line": call.lineno,
                "evidence": (
                    f"AES key resolves to {key_length} bytes; valid AES "
                    "key lengths are 16, 24, or 32 bytes."
                ),
                "recommendation": (
                    "Use an AES key containing exactly 16, 24, or 32 "
                    "bytes, generated by a cryptographically secure "
                    "generator or obtained from a key-management system. "
                    "Key length alone does not establish entropy."
                ),
            })
            continue

        if api_name in RSA_GENERATION_APIS:
            size_node = get_rsa_key_size(call, api_name)
            key_size = get_static_integer(size_node, assignments)
            if key_size is None or key_size >= 2048:
                continue

            findings.append({
                "rule_id": "CG012",
                "issue": "Undersized RSA key generation parameter",
                "severity": "HIGH",
                "line": call.lineno,
                "evidence": (
                    f"RSA generation requests {key_size} bits; "
                    "the minimum accepted size is 2048 bits."
                ),
                "recommendation": (
                    "Generate RSA keys with at least 2048 bits, or use "
                    "a modern public-key algorithm and parameters "
                    "approved by your security policy."
                ),
            })
            continue

        if api_name in ECC_GENERATION_APIS:
            curve_node = get_ecc_curve_node(call)
            if curve_node is None:
                continue
            weak_curve = get_weak_ecc_curve(
                curve_node,
                api_name,
                assignments,
                bindings,
            )
            if weak_curve is None:
                continue

            findings.append({
                "rule_id": "CG012",
                "issue": "Weak ECC curve selection",
                "severity": "HIGH",
                "line": call.lineno,
                "evidence": (
                    f"ECC key generation selects the recognized weak "
                    f"curve '{weak_curve}'."
                ),
                "recommendation": (
                    "Select a modern, policy-approved curve such as "
                    "P-256/secp256r1 or a stronger supported curve."
                ),
            })

    return findings


def resolve_static_hash_name(node, assignments, bindings):
    resolved = resolve_value(node, assignments) if node is not None else None
    if isinstance(resolved, ast.Call):
        qualified = resolve_imported_name(resolved.func, bindings)
        if qualified:
            if ".MD5" in qualified:
                return "MD5"
            if ".SHA1" in qualified:
                return "SHA1"
            if ".SHA256" in qualified:
                return "SHA256"
            if ".SHA512" in qualified:
                return "SHA512"
            return qualified.rsplit(".", 1)[-1]
    if isinstance(resolved, ast.Attribute):
        qualified = resolve_imported_name(resolved, bindings)
        if qualified:
            return qualified.rsplit(".", 1)[-1]
    if isinstance(resolved, ast.Name):
        qualified = resolve_imported_name(resolved, bindings)
        if qualified:
            return qualified.rsplit(".", 1)[-1]
    return None


def get_padding_name(node, bindings):
    if not isinstance(node, ast.Call):
        return None
    qualified = resolve_imported_name(node.func, bindings)
    if qualified:
        name = qualified.rsplit(".", 1)[-1]
        if name in {"PKCS1v15", "OAEP", "PSS"}:
            return name
    return None


def get_pycryptodome_constructor_name(call, bindings):
    if not isinstance(call, ast.Call):
        return None
    qualified = resolve_imported_name(call.func, bindings)
    if qualified:
        if "PKCS1_v1_5" in qualified or qualified.endswith(".pkcs1_15.new"):
            return "PKCS1_v1_5"
        if ".PSS" in qualified or qualified.endswith(".pss.new"):
            return "PSS"
        if qualified.endswith(".PKCS1_OAEP.new"):
            return "OAEP"
        name = qualified.rsplit(".", 1)[-1]
        if name in {"OAEP", "PKCS1_v1_5", "PSS"}:
            return name
    return None


def get_receiver_name(call):
    if not isinstance(call.func, ast.Attribute):
        return None
    if isinstance(call.func.value, ast.Name):
        return call.func.value.id
    return None


def get_nested_constructor(call, bindings):
    if not isinstance(call, ast.Call):
        return None
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Call):
        constructor = call.func.value
        name = get_pycryptodome_constructor_name(constructor, bindings)
        if name:
            return constructor, name
    return None


def find_rsa_ecc_misuse_findings(tree):
    bindings = get_import_bindings(tree)
    assignments = get_assignments(tree)
    calls = sorted(
        (
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )
    parent_map = {
        id(child): parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    findings = []
    finding_keys = set()

    def add_finding(
        call,
        issue,
        evidence,
        recommendation,
        severity="HIGH",
        api=None,
    ):
        key = (call.lineno, issue)
        if key in finding_keys:
            return
        finding_keys.add(key)
        findings.append({
            "rule_id": "CG015",
            "issue": issue,
            "severity": severity,
            "line": call.lineno,
            "evidence": evidence,
            "recommendation": recommendation,
        })

    # Cryptography and PyCryptodome RSA/PSS/ECC static padding and hash checks.
    for call in calls:
        if not isinstance(call.func, ast.Attribute):
            continue

        method = call.func.attr
        nested = get_nested_constructor(call, bindings)
        constructor_name = nested[1] if nested else None

        if method == "encrypt":
            if constructor_name == "PKCS1_v1_5":
                add_finding(
                    call,
                    "Unsafe RSA PKCS#1 v1.5 encryption padding",
                    "PyCryptodome PKCS#1 v1.5 "
                    "PKCS1_v1_5.new(...).encrypt(...) is used instead "
                    "of OAEP.",
                    "Use RSA OAEP with a modern MGF and a secure hash "
                    "algorithm for encryption.",
                )

            if len(call.args) >= 2:
                padding_name = get_padding_name(call.args[1], bindings)
                if padding_name == "PKCS1v15":
                    add_finding(
                        call,
                        "Unsafe RSA PKCS#1 v1.5 encryption padding",
                        "cryptography public-key encrypt(...) uses "
                        "padding.PKCS1v15 (PKCS#1 v1.5) instead of OAEP.",
                        "Use OAEP padding with a secure hash and MGF "
                        "instead of PKCS#1 v1.5 for RSA encryption.",
                    )

        if method == "sign":
            padding_name = None
            hash_node = None

            if constructor_name in {"PSS", "PKCS1_v1_5"}:
                hash_node = call.args[0] if call.args else None
                if constructor_name == "PKCS1_v1_5":
                    padding_name = "PKCS1v15"
                else:
                    padding_name = "PSS"
            elif len(call.args) >= 2:
                padding_name = get_padding_name(call.args[1], bindings)
                hash_node = call.args[2] if len(call.args) >= 3 else None

                if (
                    isinstance(call.args[1], ast.Call)
                    and resolve_imported_name(call.args[1].func, bindings)
                    in {
                        "cryptography.hazmat.primitives.asymmetric.ec.ECDSA",
                    }
                ):
                    padding_name = "ECDSA"
                    hash_node = (
                        call.args[1].args[0]
                        if call.args[1].args
                        else None
                    )
            elif not nested and len(call.args) >= 1:
                hash_node = call.args[0]

            hash_name = resolve_static_hash_name(
                hash_node,
                assignments,
                bindings,
            )
            weak_hash = hash_name in {"MD5", "SHA1"}

            if padding_name == "PKCS1v15" and weak_hash:
                add_finding(
                    call,
                    "RSA signature uses weak hash with PKCS#1 v1.5",
                    f"RSA PKCS#1 v1.5 signing uses weak hash "
                    f"{hash_name}.",
                    "Use PSS padding with an approved modern hash "
                    "such as SHA-256 or stronger.",
                )
            elif padding_name == "PSS" and weak_hash:
                add_finding(
                    call,
                    "RSA PSS signature uses weak hash",
                    f"RSA PSS signing uses weak hash {hash_name}.",
                    "Use PSS with SHA-256 or a stronger approved hash.",
                )
            elif padding_name == "ECDSA" and weak_hash:
                add_finding(
                    call,
                    "ECC ECDSA signature uses weak hash",
                    f"ECDSA signing uses weak hash {hash_name}.",
                    "Use ECDSA with an approved modern hash such as "
                    "SHA-256 or stronger.",
                )

            # Missing verification is identifiable for ECC signing only.
            has_verification = any(
                isinstance(other, ast.Call)
                and isinstance(other.func, ast.Attribute)
                and other.func.attr == "verify"
                for other in ast.walk(tree)
            )
            if padding_name == "ECDSA" and not has_verification:
                add_finding(
                    call,
                    "Public-key signature verification pattern not observed",
                    "A static RSA/ECC signing call is observed without a "
                    "corresponding verify(...) call in the source.",
                    "Verify signatures with the corresponding public key "
                    "before trusting signed data.",
                    severity="MEDIUM",
                )

        if method == "verify":
            padding_name = None
            hash_node = None

            nested = get_nested_constructor(call, bindings)
            constructor_name = nested[1] if nested else None
            if nested is None and len(call.args) >= 1:
                hash_node = call.args[0]
                hash_name = resolve_static_hash_name(
                    hash_node,
                    assignments,
                    bindings,
                )
                if hash_name in {"MD5", "SHA1"}:
                    add_finding(
                        call,
                        "Public-key signature verification uses weak hash",
                        f"Signature verification uses weak hash {hash_name}.",
                        "Verify signatures using a modern approved hash "
                        "such as SHA-256 or stronger.",
                    )
            if constructor_name in {"PSS", "PKCS1_v1_5"}:
                padding_name = constructor_name
                hash_node = call.args[0] if call.args else None
            elif len(call.args) >= 2:
                padding_name = get_padding_name(call.args[2], bindings)
                if padding_name is None and len(call.args) >= 4:
                    padding_name = get_padding_name(call.args[2], bindings)
                if len(call.args) >= 4:
                    hash_node = call.args[3]

                ecdsa_arg = next(
                    (
                        argument for argument in call.args
                        if isinstance(argument, ast.Call)
                        and resolve_imported_name(argument.func, bindings)
                        == "cryptography.hazmat.primitives.asymmetric.ec.ECDSA"
                    ),
                    None,
                )
                if ecdsa_arg is not None:
                    padding_name = "ECDSA"
                    hash_node = (
                        ecdsa_arg.args[0]
                        if ecdsa_arg.args
                        else None
                    )

            hash_name = resolve_static_hash_name(
                hash_node,
                assignments,
                bindings,
            )
            if padding_name == "ECDSA" and hash_name in {"MD5", "SHA1"}:
                add_finding(
                    call,
                    "ECC ECDSA verification uses weak hash",
                    f"ECDSA verification uses weak hash {hash_name}.",
                    "Verify ECDSA signatures using an approved modern "
                    "hash such as SHA-256 or stronger.",
                )

    # Detect mismatched RSA padding between sign and verify operations.
    sign_padding_by_receiver = {}
    verify_padding_by_receiver = {}
    for call in calls:
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
            continue
        receiver = get_receiver_name(call)
        if call.func.attr == "sign" and len(call.args) >= 2:
            padding_name = get_padding_name(call.args[1], bindings)
            if padding_name:
                sign_padding_by_receiver.setdefault(receiver, set()).add(padding_name)
        if call.func.attr == "verify" and len(call.args) >= 3:
            padding_name = get_padding_name(call.args[2], bindings)
            if padding_name:
                verify_padding_by_receiver.setdefault(receiver, set()).add(padding_name)

    for receiver in set(sign_padding_by_receiver).intersection(verify_padding_by_receiver):
        sign_padding = sign_padding_by_receiver[receiver]
        verify_padding = verify_padding_by_receiver[receiver]
        if sign_padding and verify_padding and sign_padding != verify_padding:
            for call in calls:
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "verify"
                    and get_receiver_name(call) == receiver
                ):
                    add_finding(
                        call,
                        "RSA signature padding configuration mismatch",
                        "Static RSA signing and verification padding values "
                        "do not match.",
                        "Use the same RSA padding scheme for signing and "
                        "verification, preferably PSS for modern signatures.",
                    )
                    break

    # PyCryptodome PSS/PKCS1 v1.5 verification hash mismatch and ignored results.
    for call in calls:
        if not isinstance(call.func, ast.Attribute) or call.func.attr != "verify":
            continue
        nested = get_nested_constructor(call, bindings)
        if not nested:
            continue
        constructor, constructor_name = nested
        hash_node = call.args[0] if call.args else None
        hash_name = resolve_static_hash_name(hash_node, assignments, bindings)
        if constructor_name in {"PSS", "PKCS1_v1_5"} and hash_name in {"MD5", "SHA1"}:
            add_finding(
                call,
                "RSA signature verification uses weak hash",
                f"{constructor_name} RSA signature verification uses "
                f"weak hash {hash_name}.",
                "Verify RSA signatures using PSS or PKCS#1 v1.5 only with "
                "an approved modern hash.",
            )

        parent = parent_map.get(id(call))
        if isinstance(parent, ast.Expr):
            add_finding(
                call,
                "RSA signature verification result is not checked",
                f"{constructor_name}.verify(...) is used as an expression "
                "without checking its boolean result.",
                "Check the returned boolean and reject signatures that "
                "do not verify.",
                severity="MEDIUM",
            )

    unique = {}
    for finding in findings:
        key = (
            finding["line"],
            finding["issue"],
        )
        unique.setdefault(key, finding)
    return list(unique.values())


def get_aes_mode_for_api_misuse(call, bindings):
    if resolve_imported_name(call.func, bindings) != "Crypto.Cipher.AES.new":
        return None

    mode_node = (
        call.args[1]
        if len(call.args) >= 2
        else get_keyword_value(call, "mode")
    )
    if isinstance(mode_node, ast.Attribute):
        return mode_node.attr
    if isinstance(mode_node, ast.Name):
        return resolve_imported_name(mode_node, bindings)
    return None


def find_api_misuse_findings(tree):
    bindings = get_import_bindings(tree)
    assignments = get_assignments(tree)
    calls = sorted(
        (
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )
    findings = []
    finding_keys = set()

    def add_finding(
        call,
        issue,
        evidence,
        recommendation,
        severity="HIGH",
        api=None,
    ):
        key = (call.lineno, issue)
        if key in finding_keys:
            return
        finding_keys.add(key)
        finding = {
            "rule_id": "CG016",
            "issue": issue,
            "severity": severity,
            "line": call.lineno,
            "evidence": evidence,
            "recommendation": recommendation,
        }
        if api:
            finding["api"] = api
        findings.append(finding)

    gcm_cipher_names = set()
    for call in calls:
        if (
            resolve_imported_name(call.func, bindings)
            == "Crypto.Cipher.AES.new"
        ):
            mode = get_aes_mode_for_api_misuse(call, bindings)
            if mode and mode.endswith("MODE_GCM"):
                cipher_name = get_assignment_name(tree, call)
                if cipher_name:
                    gcm_cipher_names.add(cipher_name)

    cipher_verified_names = set()
    for call in calls:
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "verify"
            and isinstance(call.func.value, ast.Name)
        ):
            cipher_verified_names.add(call.func.value.id)

    for call in calls:
        if (
            not isinstance(call.func, ast.Attribute)
            or call.func.attr not in {"decrypt", "decrypt_and_verify"}
            or not isinstance(call.func.value, ast.Name)
            or call.func.value.id not in gcm_cipher_names
        ):
            continue

        if call.func.attr == "decrypt":
            mac_tag = get_keyword_value(call, "mac_tag")
            if mac_tag is None and len(call.args) < 2:
                if call.func.value.id not in cipher_verified_names:
                    add_finding(
                        call,
                        "AES-GCM decryption without a MAC tag",
                        "PyCryptodome AES-GCM decrypt(...) is called "
                        "without mac_tag and no cipher.verify(...) call "
                        "is observed.",
                        "Authenticate AES-GCM ciphertext with the 16-byte "
                        "MAC tag using decrypt_and_verify(...) or pass the "
                        "tag and verify it before accepting plaintext.",
                        api="Crypto.Cipher.AES.new",
                    )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        if not any(
            isinstance(operator, (ast.Eq, ast.NotEq))
            for operator in node.ops
        ):
            continue

        names = {
            child.id
            for child in ast.walk(node)
            if isinstance(child, ast.Name)
        }
        hmac_context = any(
            is_password_context_name(name)
            or "hmac" in get_name_tokens(name)
            or "mac" in get_name_tokens(name)
            or "tag" in get_name_tokens(name)
            or "signature" in get_name_tokens(name)
            for name in names
        )
        if not hmac_context:
            continue

        add_finding(
            node,
            "Cryptographic MAC or tag uses ordinary equality",
            "A MAC, tag, or signature comparison uses Python "
            "== or != instead of constant-time hmac.compare_digest "
            "or the library's dedicated verification API.",
            "Use hmac.compare_digest(...) or the library's dedicated "
            "signature/tag verification API.",
            severity="MEDIUM",
        )

    for call in calls:
        imported_name = resolve_imported_name(call.func, bindings)
        if imported_name != "Crypto.Protocol.KDF.PBKDF2":
            continue

        count_node = get_keyword_value(call, "count")
        if count_node is None:
            count_node = call.args[3] if len(call.args) >= 4 else None

        if count_node is None:
            count = 1000
            evidence = (
                "PyCryptodome PBKDF2 count is omitted and therefore "
                "uses the API default of 1000 iterations."
            )
        else:
            resolved = resolve_value(count_node, assignments)
            if not (
                isinstance(resolved, ast.Constant)
                and isinstance(resolved.value, int)
                and not isinstance(resolved.value, bool)
            ):
                continue
            count = resolved.value
            evidence = (
                f"PyCryptodome PBKDF2 uses a static count of {count}."
            )

        if count < 100000:
            add_finding(
                call,
                "Weak PyCryptodome PBKDF2 iteration count",
                evidence,
                "Use a policy-approved PBKDF2 iteration count of at least "
                "100000 for password derivation and benchmark the value "
                "for the target environment.",
                api=imported_name,
            )

    unique = {}
    for finding in findings:
        key = (finding["line"], finding["issue"])
        unique.setdefault(key, finding)
    return list(unique.values())


def is_password_context_name(name):
    tokens = get_name_tokens(name)
    if tokens.intersection(PASSWORD_CONTEXT_NAMES):
        return True
    return bool(
        "pass" in tokens
        or "passwd" in tokens
        or "credential" in tokens
    )


def get_password_tainted_names(tree, assignments):
    tainted = set()

    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            targets = []
            value = None
            if isinstance(node, ast.Assign):
                targets = node.targets
                value = node.value
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
                value = node.value
            elif isinstance(node, ast.NamedExpr):
                targets = [node.target]
                value = node.value
            if value is None:
                continue

            target_names = set()
            for target in targets:
                target_names.update(get_assignment_target_names(target))

            context_from_target = any(
                is_password_context_name(name)
                for name in target_names
            )
            source_names = {
                child.id
                for child in ast.walk(value)
                if isinstance(child, ast.Name)
            }
            context_from_source = bool(
                source_names.intersection(tainted)
                or any(is_password_context_name(name) for name in source_names)
            )

            for target_name in target_names:
                if (
                    context_from_target
                    or context_from_source
                    or is_password_context_name(target_name)
                ) and target_name not in tainted:
                    tainted.add(target_name)
                    changed = True

    return tainted


def get_expression_password_names(node, tainted_names):
    names = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and (
            child.id in tainted_names
            or is_password_context_name(child.id)
        ):
            names.add(child.id)
    return names


def get_hashlib_password_algorithm(call, bindings):
    imported_name = resolve_imported_name(call.func, bindings)
    if imported_name in PASSWORD_FAST_HASH_APIS:
        return imported_name, PASSWORD_FAST_HASH_APIS[imported_name]

    if imported_name == "hashlib.new":
        algorithm_node = (
            call.args[0]
            if call.args
            else get_keyword_value(call, "name")
            or get_keyword_value(call, "usedforsecurity")
        )
        if isinstance(algorithm_node, ast.Constant):
            algorithm = str(algorithm_node.value).lower().replace("-", "")
            algorithm = algorithm.replace("_", "")
            names = {
                "md5": ("hashlib.new", "MD5"),
                "sha1": ("hashlib.new", "SHA-1"),
                "sha256": ("hashlib.new", "SHA-256"),
                "sha512": ("hashlib.new", "SHA-512"),
            }
            if algorithm in names:
                return names[algorithm]

    return None, None


def call_is_password_context(call, tainted_names, tree, assignments):
    for argument in call.args:
        if get_expression_password_names(argument, tainted_names):
            return True
    for keyword in call.keywords:
        if keyword.arg and is_password_context_name(keyword.arg):
            return True
        if get_expression_password_names(keyword.value, tainted_names):
            return True

    parent_map = {
        id(child): parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    parent = parent_map.get(id(call))
    while parent is not None:
        if isinstance(parent, ast.Assign):
            target_names = set()
            for target in parent.targets:
                target_names.update(get_assignment_target_names(target))
            if any(
                is_password_context_name(name)
                or name in tainted_names
                for name in target_names
            ):
                return True
        elif isinstance(parent, ast.AnnAssign):
            target_names = get_assignment_target_names(parent.target)
            if any(
                is_password_context_name(name)
                or name in tainted_names
                for name in target_names
            ):
                return True

        if isinstance(parent, ast.Call) and parent is not call:
            break
        parent = parent_map.get(id(parent))

    return False


def get_static_int_argument(
    call,
    assignments,
    keyword_names=(),
    positional_indices=(),
):
    for name in keyword_names:
        node = get_keyword_value(call, name)
        if node is not None:
            resolved = resolve_value(node, assignments)
            if (
                isinstance(resolved, ast.Constant)
                and isinstance(resolved.value, int)
                and not isinstance(resolved.value, bool)
            ):
                return resolved.value

    for index in positional_indices:
        if len(call.args) > index:
            resolved = resolve_value(call.args[index], assignments)
            if (
                isinstance(resolved, ast.Constant)
                and isinstance(resolved.value, int)
                and not isinstance(resolved.value, bool)
            ):
                return resolved.value
    return None


def find_insecure_password_hash_findings(tree):
    bindings = get_import_bindings(tree)
    assignments = get_assignments(tree)
    tainted_names = get_password_tainted_names(tree, assignments)
    findings = []

    calls = sorted(
        (
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )

    for call in calls:
        imported_name = resolve_imported_name(call.func, bindings)

        if imported_name in APPROVED_PASSWORD_HASH_APIS:
            continue

        api_name, algorithm = get_hashlib_password_algorithm(call, bindings)
        if algorithm is not None:
            if not call_is_password_context(
                call,
                tainted_names,
                tree,
                assignments,
            ):
                continue
            if algorithm in {"MD5", "SHA-1"}:
                continue

            severity = "HIGH"
            issue = f"Insecure password hashing with {algorithm}"
            if algorithm in {"SHA-256", "SHA-512"}:
                issue = (
                    f"Potential insecure password hashing with {algorithm}; "
                    "fast digest used without a password KDF"
                )

            findings.append({
                "rule_id": "CG014",
                "issue": issue,
                "severity": severity,
                "line": call.lineno,
                "evidence": (
                    f"Password-related value passed to {api_name or imported_name} "
                    f"fast hash API ({algorithm}); no password KDF context observed."
                ),
                "recommendation": (
                    "Use Argon2id, bcrypt, scrypt, or PBKDF2 with a unique "
                    "salt and parameters appropriate for the target platform."
                ),
            })

    # Reliably detectable weak password-KDF configurations.
    for call in calls:
        imported_name = resolve_imported_name(call.func, bindings)

        if imported_name == "bcrypt.hashpw":
            salt_node = call.args[1] if len(call.args) >= 2 else get_keyword_value(call, "salt")
            salt = resolve_value(salt_node, assignments) if salt_node is not None else None
            salt_text = (
                salt.value
                if isinstance(salt, ast.Constant)
                and isinstance(salt.value, (bytes, str))
                else None
            )
            if isinstance(salt_text, bytes):
                salt_text = salt_text.decode("ascii", "ignore")
            rounds = None
            if isinstance(salt_text, str):
                parts = salt_text.split("$")
                if len(parts) >= 3 and parts[2].isdigit():
                    rounds = int(parts[2])
            if (
                rounds is not None
                and rounds < 12
                and call_is_password_context(
                    call,
                    tainted_names,
                    tree,
                    assignments,
                )
            ):
                findings.append({
                    "rule_id": "CG014",
                    "issue": "Outdated bcrypt work factor",
                    "severity": "HIGH",
                    "line": call.lineno,
                    "evidence": (
                        f"bcrypt password hashing uses an embedded work "
                        f"factor of {rounds}."
                    ),
                    "recommendation": (
                        "Use bcrypt with a work factor of 12 or higher "
                        "and benchmark-adjusted parameters."
                    ),
                })

        elif imported_name == "bcrypt.gensalt":
            rounds = get_static_int_argument(
                call,
                assignments,
                keyword_names=("rounds",),
                positional_indices=(0,),
            )
            password_hash_context = False
            for candidate in calls:
                candidate_name = resolve_imported_name(candidate.func, bindings)
                if candidate_name == "bcrypt.hashpw":
                    if call_is_password_context(
                        candidate,
                        tainted_names,
                        tree,
                        assignments,
                    ):
                        password_hash_context = True
                        break
            if rounds is not None and rounds < 12 and password_hash_context:
                findings.append({
                    "rule_id": "CG014",
                    "issue": "Outdated bcrypt work factor",
                    "severity": "HIGH",
                    "line": call.lineno,
                    "evidence": (
                        f"bcrypt.gensalt requests a work factor of {rounds}; "
                        "12 or higher is recommended as a baseline."
                    ),
                    "recommendation": (
                        "Use bcrypt.gensalt(rounds=12) or a higher, "
                        "benchmark-adjusted work factor."
                    ),
                })

        elif imported_name == "argon2.PasswordHasher":
            time_cost = get_static_int_argument(
                call,
                assignments,
                keyword_names=("time_cost",),
                positional_indices=(0,),
            )
            memory_cost = get_static_int_argument(
                call,
                assignments,
                keyword_names=("memory_cost",),
                positional_indices=(1,),
            )
            weak_argon_params = []
            if time_cost is not None and time_cost < 3:
                weak_argon_params.append(f"time_cost={time_cost}")
            if memory_cost is not None and memory_cost < 65536:
                weak_argon_params.append(f"memory_cost={memory_cost}")
            if weak_argon_params:
                findings.append({
                    "rule_id": "CG014",
                    "issue": "Outdated Argon2 password-hashing parameters",
                    "severity": "HIGH",
                    "line": call.lineno,
                    "evidence": (
                        "Argon2 PasswordHasher uses weak static parameters: "
                        + ", ".join(weak_argon_params)
                        + "."
                    ),
                    "recommendation": (
                        "Use Argon2id with benchmark-adjusted parameters; "
                        "prefer at least time_cost=3 and memory_cost=65536 "
                        "where platform constraints permit."
                    ),
                })

        elif imported_name == "argon2.low_level.hash_secret":
            time_cost = get_static_int_argument(
                call,
                assignments,
                keyword_names=("time_cost",),
                positional_indices=(2,),
            )
            memory_cost = get_static_int_argument(
                call,
                assignments,
                keyword_names=("memory_cost",),
                positional_indices=(3,),
            )
            weak_argon_params = []
            if time_cost is not None and time_cost < 3:
                weak_argon_params.append(f"time_cost={time_cost}")
            if memory_cost is not None and memory_cost < 65536:
                weak_argon_params.append(f"memory_cost={memory_cost}")
            if weak_argon_params and call_is_password_context(
                call,
                tainted_names,
                tree,
                assignments,
            ):
                findings.append({
                    "rule_id": "CG014",
                    "issue": "Outdated Argon2 password-hashing parameters",
                    "severity": "HIGH",
                    "line": call.lineno,
                    "evidence": (
                        "Argon2 low-level password hashing uses weak static "
                        "parameters: " + ", ".join(weak_argon_params) + "."
                    ),
                    "recommendation": (
                        "Use Argon2id with a unique salt and benchmark-adjusted "
                        "time and memory costs."
                    ),
                })

        elif imported_name == "werkzeug.security.generate_password_hash":
            method_node = (
                call.args[1]
                if len(call.args) >= 2
                else get_keyword_value(call, "method")
            )
            method = resolve_value(method_node, assignments) if method_node else None
            method_text = (
                method.value
                if isinstance(method, ast.Constant)
                and isinstance(method.value, str)
                else None
            )
            if (
                method_text
                and method_text.lower().startswith("pbkdf2:")
                and call_is_password_context(
                    call,
                    tainted_names,
                    tree,
                    assignments,
                )
            ):
                parts = method_text.lower().split(":")
                iterations = (
                    int(parts[-1])
                    if len(parts) >= 3 and parts[-1].isdigit()
                    else None
                )
                if iterations is not None and iterations < 100000:
                    findings.append({
                        "rule_id": "CG014",
                        "issue": "Outdated Werkzeug PBKDF2 iteration count",
                        "severity": "HIGH",
                        "line": call.lineno,
                        "evidence": (
                            f"Werkzeug password hashing method "
                            f"'{method_text}' uses {iterations} iterations."
                        ),
                        "recommendation": (
                            "Configure a PBKDF2 method with at least 100000 "
                            "iterations and a unique salt, or use Argon2id."
                        ),
                    })

        elif imported_name == "django.contrib.auth.hashers.make_password":
            iterations_node = get_keyword_value(call, "iterations")
            iterations = get_static_int_argument(
                call,
                assignments,
                keyword_names=("iterations",),
                positional_indices=(3,),
            )
            if iterations is None and iterations_node is not None:
                resolved = resolve_value(iterations_node, assignments)
                if (
                    isinstance(resolved, ast.Constant)
                    and isinstance(resolved.value, int)
                ):
                    iterations = resolved.value
            if (
                iterations is not None
                and iterations < 100000
                and call_is_password_context(
                    call,
                    tainted_names,
                    tree,
                    assignments,
                )
            ):
                findings.append({
                    "rule_id": "CG014",
                    "issue": "Outdated Django password-hash iteration count",
                    "severity": "HIGH",
                    "line": call.lineno,
                    "evidence": (
                        f"Django password hashing uses {iterations} iterations."
                    ),
                    "recommendation": (
                        "Use Django's maintained password-hasher defaults "
                        "and unique salt handling; tune iterations securely "
                        "for the target environment."
                    ),
                })

        elif imported_name == "hashlib.pbkdf2_hmac":
            iterations_node = (
                call.args[3]
                if len(call.args) >= 4
                else get_keyword_value(call, "iterations")
            )
            iterations = get_static_int_argument(
                call,
                assignments,
                keyword_names=("iterations",),
                positional_indices=(3,),
            )
            if iterations is None:
                resolved = resolve_value(
                    iterations_node,
                    assignments,
                ) if iterations_node is not None else None
                if (
                    isinstance(resolved, ast.Constant)
                    and isinstance(resolved.value, int)
                ):
                    iterations = resolved.value

            if (
                iterations is not None
                and iterations < 100000
                and call_is_password_context(
                    call,
                    tainted_names,
                    tree,
                    assignments,
                )
            ):
                findings.append({
                    "rule_id": "CG014",
                    "issue": "Outdated PBKDF2 iteration count",
                    "severity": "HIGH",
                    "line": call.lineno,
                    "evidence": (
                        f"PBKDF2 password hashing uses {iterations} "
                        "iterations; 100000 or more is required by this rule."
                    ),
                    "recommendation": (
                        "Use PBKDF2-HMAC with at least 100000 iterations "
                        "(preferably tuned to policy) and a unique salt."
                    ),
                })

        elif imported_name == "hashlib.scrypt":
            n_node = get_keyword_value(call, "n")
            n = get_static_int_argument(
                call,
                assignments,
                keyword_names=("n",),
                positional_indices=(),
            )
            if n is None:
                resolved = resolve_value(n_node, assignments) if n_node is not None else None
                if (
                    isinstance(resolved, ast.Constant)
                    and isinstance(resolved.value, int)
                ):
                    n = resolved.value
            if (
                n is not None
                and n < 16384
                and call_is_password_context(
                    call,
                    tainted_names,
                    tree,
                    assignments,
                )
            ):
                findings.append({
                    "rule_id": "CG014",
                    "issue": "Outdated scrypt cost parameter",
                    "severity": "HIGH",
                    "line": call.lineno,
                    "evidence": (
                        f"scrypt password hashing uses cost parameter n={n}; "
                        "16384 or higher is required by this rule."
                    ),
                    "recommendation": (
                        "Use benchmark-adjusted scrypt parameters (for example "
                        "n=16384 or higher) with a unique salt."
                    ),
                })

    # De-duplicate repeated findings for the same call and rule.
    unique = {}
    for finding in findings:
        key = (finding["line"], finding["issue"])
        unique.setdefault(key, finding)
    return list(unique.values())


def get_name_tokens(name):
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return set(re.findall(r"[a-z0-9]+", separated.lower()))


def has_crypto_context_name(name):
    tokens = get_name_tokens(name)
    return bool(tokens.intersection(CRYPTO_CONTEXT_WORDS)) or (
        "initialization" in tokens and "vector" in tokens
    ) or ("session" in tokens and "id" in tokens)


def get_assignment_target_names(target):
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, ast.Attribute):
        return {target.attr}
    if isinstance(target, (ast.Tuple, ast.List)):
        names = set()
        for element in target.elts:
            names.update(get_assignment_target_names(element))
        return names
    return set()


def get_assignment_records(tree, random_call_ids):
    records = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = set()
            for target in node.targets:
                targets.update(get_assignment_target_names(target))
            value = node.value
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            targets = get_assignment_target_names(node.target)
            value = node.value
        elif isinstance(node, ast.AugAssign):
            targets = get_assignment_target_names(node.target)
            value = node.value
        else:
            continue

        if value is None:
            continue

        source_names = {
            child.id for child in ast.walk(value)
            if isinstance(child, ast.Name)
        }
        source_calls = {
            id(child) for child in ast.walk(value)
            if isinstance(child, ast.Call) and id(child) in random_call_ids
        }
        records.append((targets, source_names, source_calls))

    return records


def find_insecure_random_findings(source_code, tree):
    bindings = get_import_bindings(tree)
    random_calls = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if resolve_imported_name(node.func, bindings) in INSECURE_RANDOM_APIS:
            random_calls.append(node)

    if not random_calls:
        return []

    random_calls.sort(key=lambda node: (node.lineno, node.col_offset))
    random_call_ids = {id(node) for node in random_calls}
    records = get_assignment_records(tree, random_call_ids)
    tainted_names = {}

    for targets, _, source_calls in records:
        for target in targets:
            tainted_names.setdefault(target, set()).update(source_calls)

    changed = True
    while changed:
        changed = False
        for targets, source_names, _ in records:
            inherited_calls = set()
            for name in source_names:
                inherited_calls.update(tainted_names.get(name, set()))
            for target in targets:
                known_calls = tainted_names.setdefault(target, set())
                new_calls = inherited_calls - known_calls
                if new_calls:
                    known_calls.update(new_calls)
                    changed = True

    contexts_by_call = {call_id: set() for call_id in random_call_ids}
    for name, call_ids in tainted_names.items():
        if has_crypto_context_name(name):
            for call_id in call_ids:
                contexts_by_call[call_id].add(f"variable '{name}'")

    def mark_expression_context(expression, context):
        for child in ast.walk(expression):
            if isinstance(child, ast.Call) and id(child) in random_call_ids:
                contexts_by_call[id(child)].add(context)
            elif isinstance(child, ast.Name):
                for call_id in tainted_names.get(child.id, set()):
                    contexts_by_call[call_id].add(context)

    parent_by_node = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parent_by_node[child] = parent

    cipher_key_apis = {
        "Crypto.Cipher.AES.new",
        "Crypto.Cipher.DES.new",
        "Crypto.Cipher.DES3.new",
        "Crypto.Cipher.ARC4.new",
    }

    for random_call in random_calls:
        parent = parent_by_node.get(random_call)
        while parent is not None:
            if isinstance(parent, ast.keyword) and parent.arg:
                if has_crypto_context_name(parent.arg):
                    mark_expression_context(
                        parent.value,
                        f"cryptographic keyword '{parent.arg}'",
                    )
            elif isinstance(parent, ast.Call):
                called_name = resolve_imported_name(parent.func, bindings)
                short_name = (
                    parent.func.id
                    if isinstance(parent.func, ast.Name)
                    else parent.func.attr
                    if isinstance(parent.func, ast.Attribute)
                    else ""
                )

                if has_crypto_context_name(short_name):
                    for argument in parent.args:
                        mark_expression_context(
                            argument,
                            f"security-related call '{short_name}'",
                        )

                aes_mode = get_aes_mode(parent)
                if (
                    aes_mode is None
                    and called_name == "Crypto.Cipher.AES.new"
                ):
                    mode_node = (
                        parent.args[1]
                        if len(parent.args) >= 2
                        else get_keyword_value(parent, "mode")
                    )
                    if isinstance(mode_node, ast.Attribute):
                        aes_mode = mode_node.attr
                    else:
                        imported_mode = resolve_imported_name(
                            mode_node, bindings
                        ) if mode_node is not None else None
                        if imported_mode:
                            aes_mode = imported_mode.rsplit(".", 1)[-1]

                if aes_mode is not None:
                    key_argument = (
                        get_keyword_value(parent, "key")
                        if get_keyword_value(parent, "key") is not None
                        else parent.args[0] if parent.args else None
                    )
                    if key_argument is not None:
                        mark_expression_context(
                            key_argument,
                            "AES key argument",
                        )
                    iv_argument = (
                        get_cbc_iv(parent) if aes_mode == "MODE_CBC" else None
                    )
                    if iv_argument is not None:
                        mark_expression_context(
                            iv_argument,
                            "AES-CBC IV argument",
                        )
                    nonce_argument = (
                        get_gcm_nonce(parent) if aes_mode == "MODE_GCM" else None
                    )
                    if nonce_argument is not None:
                        mark_expression_context(
                            nonce_argument,
                            "AES-GCM nonce argument",
                        )
                elif called_name in cipher_key_apis or called_name in {
                    "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
                    "cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES",
                    "cryptography.hazmat.primitives.ciphers.algorithms.ARC4",
                    "cryptography.hazmat.decrepit.ciphers.algorithms.ARC4",
                }:
                    key_argument = (
                        get_keyword_value(parent, "key")
                        if get_keyword_value(parent, "key") is not None
                        else parent.args[0] if parent.args else None
                    )
                    if key_argument is not None:
                        mark_expression_context(
                            key_argument,
                            "cryptographic cipher key argument",
                        )
                    if (
                        called_name in {
                            "Crypto.Cipher.DES.new",
                            "Crypto.Cipher.DES3.new",
                        }
                        and len(parent.args) >= 3
                    ):
                        mode_node = (
                            parent.args[1]
                            if len(parent.args) >= 2
                            else get_keyword_value(parent, "mode")
                        )
                        if isinstance(mode_node, ast.Attribute):
                            positional_mode = mode_node.attr
                        elif mode_node is not None:
                            positional_mode = resolve_imported_name(
                                mode_node, bindings
                            )
                        else:
                            positional_mode = None
                        if positional_mode and positional_mode.endswith(
                            "MODE_CBC"
                        ):
                            mark_expression_context(
                                parent.args[2],
                                "CBC IV argument",
                            )

            parent = parent_by_node.get(parent)

    api_names = {
        id(call): resolve_imported_name(call.func, bindings)
        for call in random_calls
    }
    findings = []

    for call in random_calls:
        contexts = contexts_by_call[id(call)]
        if not contexts:
            continue

        api_name = api_names[id(call)]
        source_call = ast.get_source_segment(source_code, call)
        evidence = f"Python random API '{api_name}'"
        if source_call:
            evidence += f" invoked as {source_call}"
        evidence += "; cryptographic context: " + ", ".join(sorted(contexts))

        findings.append({
            "rule_id": "CG008",
            "issue": "Cryptographic material generated with non-cryptographic randomness",
            "severity": "HIGH",
            "line": call.lineno,
            "api": api_name,
            "evidence": evidence,
            "recommendation": (
                "Use the secrets module for security-sensitive values "
                "(for example token_bytes, randbelow, or choice), or "
                "os.urandom when raw cryptographic bytes are required."
            ),
        })

    return findings


def find_hardcoded_aes_key_findings(tree, assignments, existing_findings):
    bindings = get_import_bindings(tree)
    password_finding_lines = {
        finding.get("line")
        for finding in existing_findings
        if finding.get("rule_id") == "CG001"
    }
    uses_by_literal = {}

    aes_calls = sorted(
        (
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and resolve_imported_name(node.func, bindings)
            == "Crypto.Cipher.AES.new"
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )

    for call in aes_calls:
        key_node = get_cbc_key(call)
        if key_node is None:
            continue

        literal = resolve_value(key_node, assignments)
        if not isinstance(literal, ast.Constant):
            continue
        if not isinstance(literal.value, (str, bytes)):
            continue

        assigned_names = {
            name
            for name, value in assignments.items()
            if value is literal
        }
        password_assignment = any(
            "password" in name.lower() for name in assigned_names
        )
        if (
            literal.lineno in password_finding_lines
            and password_assignment
        ):
            continue

        literal_id = id(literal)
        usage = uses_by_literal.setdefault(
            literal_id,
            {
                "literal": literal,
                "key_names": set(),
                "call_lines": set(),
            },
        )
        if isinstance(key_node, ast.Name):
            usage["key_names"].add(key_node.id)
        usage["call_lines"].add(call.lineno)

    findings = []
    for usage in sorted(
        uses_by_literal.values(),
        key=lambda item: (
            item["literal"].lineno,
            item["literal"].col_offset,
        ),
    ):
        literal = usage["literal"]
        value = literal.value
        literal_type = "bytes" if isinstance(value, bytes) else "string"
        unit = "bytes" if isinstance(value, bytes) else "characters"
        key_names = sorted(usage["key_names"])
        key_usage = (
            "via variable(s) " + ", ".join(repr(name) for name in key_names)
            if key_names else "passed directly"
        )
        call_lines = sorted(usage["call_lines"])
        if len(call_lines) == 1:
            call_evidence = f"AES.new call on line {call_lines[0]}."
        else:
            call_evidence = (
                "AES.new calls on lines "
                + ", ".join(str(line) for line in call_lines)
                + "."
            )

        findings.append({
            "rule_id": "CG009",
            "issue": "Hardcoded AES cryptographic key",
            "severity": "HIGH",
            "line": literal.lineno,
            "api": "Crypto.Cipher.AES.new",
            "evidence": (
                f"Hardcoded {literal_type} literal ({len(value)} {unit}) "
                f"used as an AES key {key_usage}; {call_evidence}"
            ),
            "recommendation": (
                "Do not embed AES key material in source code. Obtain keys "
                "from a secrets manager or an appropriate key-management "
                "system."
            ),
        })

    return findings


def get_imported_aes_mode(call, bindings, assignments):
    mode_node = (
        call.args[1]
        if len(call.args) >= 2
        else get_keyword_value(call, "mode")
    )
    if mode_node is None:
        return None

    mode_node = resolve_value(mode_node, assignments)
    if isinstance(mode_node, ast.Attribute):
        return mode_node.attr
    if isinstance(mode_node, ast.Name):
        imported_mode = resolve_imported_name(mode_node, bindings)
        if imported_mode:
            return imported_mode.rsplit(".", 1)[-1]

    return None


def get_aes_iv_nonce_nodes(call, mode):
    iv_node = get_keyword_value(call, "iv")
    nonce_node = get_keyword_value(call, "nonce")

    if mode in AES_IV_MODES:
        if iv_node is None and len(call.args) >= 3:
            iv_node = call.args[2]
        return [("iv", iv_node)] if iv_node is not None else []

    if mode in AES_NONCE_MODES:
        if nonce_node is None and len(call.args) >= 3:
            nonce_node = call.args[2]
        return [("nonce", nonce_node)] if nonce_node is not None else []

    if mode is None:
        return [
            (kind, node)
            for kind, node in (("iv", iv_node), ("nonce", nonce_node))
            if node is not None
        ]

    return []


def cg002_reports_hardcoded_aes_parameter(
    call,
    parameter,
    tree,
    existing_findings,
):
    expected_mode = "MODE_CBC" if parameter == "iv" else "MODE_GCM"
    if get_aes_mode(call) != expected_mode:
        return False

    cipher_name = get_assignment_name(tree, call)
    if get_cipher_usage(tree, cipher_name, call) == "decrypt_only":
        return False

    detail_name = "iv_details" if parameter == "iv" else "nonce_details"
    return any(
        finding.get("rule_id") == "CG002"
        and finding.get("line") == call.lineno
        and finding.get(detail_name, {}).get("status") == "hardcoded_value"
        for finding in existing_findings
    )


def find_hardcoded_aes_iv_nonce_findings(
    tree,
    assignments,
    existing_findings,
):
    bindings = get_import_bindings(tree)
    password_finding_lines = {
        finding.get("line")
        for finding in existing_findings
        if finding.get("rule_id") == "CG001"
    }
    uses_by_literal = {}

    aes_calls = sorted(
        (
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and resolve_imported_name(node.func, bindings)
            == "Crypto.Cipher.AES.new"
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )

    for call in aes_calls:
        cipher_name = get_assignment_name(tree, call)
        if get_cipher_usage(tree, cipher_name, call) == "decrypt_only":
            continue

        mode = get_imported_aes_mode(call, bindings, assignments)
        for parameter, parameter_node in get_aes_iv_nonce_nodes(call, mode):
            literal = resolve_value(parameter_node, assignments)
            if not isinstance(literal, ast.Constant):
                continue
            if not isinstance(literal.value, (str, bytes)):
                continue

            assigned_names = {
                name
                for name, value in assignments.items()
                if value is literal
            }
            if (
                literal.lineno in password_finding_lines
                and any(
                    "password" in name.lower()
                    for name in assigned_names
                )
            ):
                continue

            if cg002_reports_hardcoded_aes_parameter(
                call,
                parameter,
                tree,
                existing_findings,
            ):
                continue

            usage = uses_by_literal.setdefault(
                id(literal),
                {
                    "literal": literal,
                    "uses": set(),
                },
            )
            parameter_name = (
                f"via variable '{parameter_node.id}'"
                if isinstance(parameter_node, ast.Name)
                else "passed directly"
            )
            mode_name = (
                mode[5:] if mode and mode.startswith("MODE_") else mode or "AES"
            )
            usage["uses"].add(
                (
                    parameter,
                    mode_name,
                    parameter_name,
                    call.lineno,
                )
            )

    findings = []
    for usage in sorted(
        uses_by_literal.values(),
        key=lambda item: (
            item["literal"].lineno,
            item["literal"].col_offset,
        ),
    ):
        literal = usage["literal"]
        value = literal.value
        literal_type = "bytes" if isinstance(value, bytes) else "string"
        unit = "bytes" if isinstance(value, bytes) else "characters"
        parameters = {item[0] for item in usage["uses"]}
        issue_parameter = (
            "IV/nonce"
            if len(parameters) > 1
            else "IV" if parameters == {"iv"} else "nonce"
        )
        use_evidence = "; ".join(
            f"AES-{mode_name} {parameter} {parameter_name} "
            f"at AES.new line {call_line}"
            for parameter, mode_name, parameter_name, call_line
            in sorted(usage["uses"])
        )

        findings.append({
            "rule_id": "CG010",
            "issue": f"Hardcoded AES {issue_parameter}",
            "severity": "MEDIUM",
            "line": literal.lineno,
            "mode": (
                next(iter({item[1] for item in usage["uses"]}))
                if len({item[1] for item in usage["uses"]}) == 1
                else None
            ),
            "api": "Crypto.Cipher.AES.new",
            "evidence": (
                f"Hardcoded {literal_type} literal "
                f"({len(value)} {unit}) used as {use_evidence}."
            ),
            "recommendation": (
                "Do not hardcode AES IVs or nonces. Generate a fresh "
                "unpredictable IV or a unique nonce for each encryption "
                "using the cipher library's secure generation support, "
                "secrets, or os.urandom as appropriate."
            ),
        })

    return findings


def is_crypto_key_name(name):
    tokens = get_name_tokens(name)
    if not tokens or tokens.intersection(NON_KEY_NAME_WORDS):
        return False
    markers = {"credential", "iv", "key", "nonce", "salt", "secret", "token"}
    return bool(
        tokens.intersection(markers)
        and (
            tokens.intersection(CRYPTO_KEY_NAME_QUALIFIERS)
            or tokens.intersection(markers - {"key"})
        )
    )


def get_value_name_references(node):
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, ast.Attribute):
        return get_value_name_references(node.value)
    if isinstance(node, ast.Subscript):
        return get_value_name_references(node.value)
    if isinstance(node, ast.Call):
        names = set()
        for argument in node.args:
            names.update(get_value_name_references(argument))
        for keyword in node.keywords:
            names.update(get_value_name_references(keyword.value))
        return names
    if isinstance(node, ast.keyword):
        return get_value_name_references(node.value)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        names = set()
        for element in node.elts:
            names.update(get_value_name_references(element))
        return names
    if isinstance(node, ast.Dict):
        names = set()
        for value in node.values:
            names.update(get_value_name_references(value))
        return names
    if isinstance(node, ast.BinOp):
        return (
            get_value_name_references(node.left)
            | get_value_name_references(node.right)
        )
    if isinstance(node, ast.UnaryOp):
        return get_value_name_references(node.operand)
    if isinstance(node, ast.IfExp):
        return (
            get_value_name_references(node.body)
            | get_value_name_references(node.orelse)
        )
    return set()


def get_crypto_key_fields(node):
    fields = set()
    if isinstance(node, ast.Subscript):
        if (
            isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
            and is_crypto_key_name(node.slice.value)
        ):
            fields.add(node.slice.value)
        fields.update(get_crypto_key_fields(node.value))
    elif isinstance(node, ast.Attribute):
        if is_crypto_key_name(node.attr):
            fields.add(node.attr)
        fields.update(get_crypto_key_fields(node.value))
    elif isinstance(node, ast.Dict):
        for key in node.keys:
            if (
                isinstance(key, ast.Constant)
                and isinstance(key.value, str)
                and is_crypto_key_name(key.value)
            ):
                fields.add(key.value)
    return fields


def get_storage_container_names(node):
    if isinstance(node, ast.Subscript):
        return get_value_name_references(node.value)
    if isinstance(node, ast.Attribute):
        return get_value_name_references(node.value)
    return set()


def get_crypto_key_argument(call, bindings):
    qualified_name = resolve_imported_name(call.func, bindings)
    if qualified_name == "Crypto.Cipher.AES.new":
        return get_keyword_value(call, "key") or (
            call.args[0] if call.args else None
        )
    if qualified_name in {"hmac.new", "Crypto.Hash.HMAC.new"}:
        return get_keyword_value(call, "key") or (
            call.args[0] if call.args else None
        )
    return None


def get_crypto_key_provenance(tree):
    bindings = get_import_bindings(tree)
    assignments = get_assignments(tree)
    provenance = {}
    key_literal_values = set()
    assignment_records = []
    storage_containers = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = (
                node.targets
                if isinstance(node, ast.Assign)
                else [node.target]
            )
            value = node.value
            sources = get_value_name_references(value)
            fields = get_crypto_key_fields(value)

            for target in targets:
                target_names = get_assignment_target_names(target)
                containers = get_storage_container_names(target)
                target_fields = get_crypto_key_fields(target)
                all_targets = target_names | containers
                all_fields = fields | target_fields

                if all_fields:
                    storage_containers.update(all_targets)

                assignment_records.append(
                    (all_targets, sources, all_fields)
                )

        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "set"
                and len(node.args) >= 2
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and is_crypto_key_name(node.args[0].value)
            ):
                containers = get_storage_container_names(node.func.value)
                if not containers:
                    containers = get_value_name_references(node.func.value)
                storage_containers.update(containers)
                assignment_records.append((
                    containers,
                    get_value_name_references(node.args[1]),
                    {node.args[0].value},
                ))

            key_argument = get_crypto_key_argument(node, bindings)
            if key_argument is not None:
                for name in get_value_name_references(key_argument):
                    provenance.setdefault(name, set()).add(name)

                literal = resolve_value(key_argument, assignments)
                if (
                    isinstance(literal, ast.Constant)
                    and isinstance(literal.value, (str, bytes))
                ):
                    key_literal_values.add(literal.value)

    for name in set().union(*(record[0] for record in assignment_records)):
        if is_crypto_key_name(name):
            provenance.setdefault(name, set()).add(name)

    changed = True
    while changed:
        changed = False
        for targets, sources, fields in assignment_records:
            inherited = set(fields)
            for source in sources:
                inherited.update(provenance.get(source, set()))

            if not inherited:
                continue
            for target in targets:
                target_provenance = provenance.setdefault(target, set())
                previous_size = len(target_provenance)
                target_provenance.update(inherited)
                if len(target_provenance) != previous_size:
                    changed = True

                if target not in storage_containers and any(
                    source in storage_containers for source in sources
                ):
                    storage_containers.add(target)
                    changed = True

    return provenance, key_literal_values, storage_containers, bindings


def get_expression_key_provenance(
    node,
    provenance,
    key_literal_values,
):
    sources = set()
    for name in get_value_name_references(node):
        sources.update(provenance.get(name, set()))

    for value_node in ast.walk(node):
        if (
            isinstance(value_node, ast.Constant)
            and isinstance(value_node.value, (str, bytes))
            and value_node.value in key_literal_values
        ):
            sources.add("literal used as cryptographic key")
    return sources


def get_logger_names(tree, bindings):
    logger_names = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = (
                node.targets
                if isinstance(node, ast.Assign)
                else [node.target]
            )
            value = node.value
            if (
                isinstance(value, ast.Call)
                and resolve_imported_name(value.func, bindings)
                in {"logging.getLogger", "logging.Logger"}
            ):
                for target in targets:
                    logger_names.update(get_assignment_target_names(target))

        if isinstance(node, ast.Name):
            tokens = get_name_tokens(node.id)
            if "logger" in tokens or "log" in tokens:
                logger_names.add(node.id)
    return logger_names


def get_key_exposure_sink(call, bindings, logger_names, storage_containers):
    qualified_name = resolve_imported_name(call.func, bindings)
    if qualified_name in SERIALIZER_APIS:
        payload = call.args[0] if call.args else (
            get_keyword_value(call, "obj")
            or get_keyword_value(call, "data")
        )
        return "serialization", [payload] if payload is not None else [], None

    if qualified_name and qualified_name.startswith("logging."):
        if qualified_name.rsplit(".", 1)[-1] in LOGGING_METHODS:
            values = list(call.args)
            values.extend(keyword.value for keyword in call.keywords)
            return "logging", values, None

    if isinstance(call.func, ast.Attribute):
        method = call.func.attr
        receiver = call.func.value

        if method in LOGGING_METHODS:
            receiver_names = get_value_name_references(receiver)
            if receiver_names.intersection(logger_names):
                values = list(call.args)
                values.extend(keyword.value for keyword in call.keywords)
                return "logging", values, None

        if method in FILE_WRITE_METHODS:
            values = [call.args[0]] if call.args else []
            include_receiver = bool(
                get_value_name_references(receiver)
                .intersection(storage_containers)
            )
            return (
                "file write",
                values,
                receiver if include_receiver else None,
            )

    return None


def find_key_exposure_findings(tree):
    provenance, key_literal_values, storage_containers, bindings = (
        get_crypto_key_provenance(tree)
    )
    logger_names = get_logger_names(tree, bindings)
    parents = {
        id(child): parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }

    candidates = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        sink = get_key_exposure_sink(
            call,
            bindings,
            logger_names,
            storage_containers,
        )
        if sink is None:
            continue

        category, payload_nodes, receiver = sink
        sources = set()
        for payload in payload_nodes:
            sources.update(
                get_expression_key_provenance(
                    payload,
                    provenance,
                    key_literal_values,
                )
            )
        if receiver is not None:
            sources.update(
                get_expression_key_provenance(
                    receiver,
                    provenance,
                    key_literal_values,
                )
            )
        if sources:
            candidates.append({
                "call": call,
                "category": category,
                "sources": sources,
            })

    candidate_by_call = {
        id(candidate["call"]): candidate for candidate in candidates
    }
    covered_calls = set()
    for candidate in candidates:
        parent = parents.get(id(candidate["call"]))
        while parent is not None:
            ancestor = candidate_by_call.get(id(parent))
            if ancestor and ancestor["sources"].intersection(
                candidate["sources"]
            ):
                covered_calls.add(id(candidate["call"]))
                break
            parent = parents.get(id(parent))

    findings = []
    for candidate in sorted(
        candidates,
        key=lambda item: (
            item["call"].lineno,
            item["call"].col_offset,
        ),
    ):
        call = candidate["call"]
        if id(call) in covered_calls:
            continue

        source_names = ", ".join(
            f"'{name}'"
            for name in sorted(candidate["sources"])
        )
        sink_name = (
            resolve_imported_name(call.func, bindings)
            or (
                f"{call.func.value.id}.{call.func.attr}"
                if isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
                else getattr(call.func, "id", "call")
            )
        )
        findings.append({
            "rule_id": "CG011",
            "issue": (
                f"Cryptographic key exposed through "
                f"{candidate['category']}"
            ),
            "severity": "HIGH",
            "line": call.lineno,
            "evidence": (
                f"Identifiable cryptographic key material from "
                f"{source_names} reaches {candidate['category']} "
                f"({sink_name}) at line {call.lineno}; "
                "key contents are not shown."
            ),
            "recommendation": (
                "Do not write, log, or serialize raw cryptographic keys. "
                "Keep keys in a secret manager or operating-system "
                "keystore, and use a separate wrapping key if persistence "
                "is required."
            ),
        })
    return findings


def get_aes_mode(node):
    if not isinstance(node, ast.Call):
        return None

    if not isinstance(node.func, ast.Attribute):
        return None

    if node.func.attr != "new":
        return None

    if not isinstance(node.func.value, ast.Name):
        return None

    if node.func.value.id != "AES":
        return None

    mode_node = (
        node.args[1]
        if len(node.args) >= 2
        else get_keyword_value(node, "mode")
    )

    if isinstance(mode_node, ast.Attribute):
        return mode_node.attr

    return None


def get_cbc_iv(node):
    iv = get_keyword_value(node, "iv")

    if iv is not None:
        return iv

    if len(node.args) >= 3:
        return node.args[2]

    return None


def get_cbc_key(node):
    key = get_keyword_value(node, "key")

    if key is not None:
        return key

    return node.args[0] if node.args else None


def get_gcm_nonce(node):
    nonce = get_keyword_value(node, "nonce")

    if nonce is not None:
        return nonce

    if len(node.args) >= 3:
        return node.args[2]

    return None


def get_assignment_name(tree, call_node):
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and node.value is call_node:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    return target.id

        elif isinstance(node, ast.AnnAssign) and node.value is call_node:
            if isinstance(node.target, ast.Name):
                return node.target.id

    return None


def _source_position(node):
    return node.lineno, node.col_offset


def _cipher_instance_context(tree, cipher_call):
    cipher_name = get_assignment_name(tree, cipher_call)
    if cipher_name is None:
        return None

    parent_map = get_ast_parent_map(tree)
    scope_id = get_lexical_scope_id(cipher_call, parent_map, tree)
    start = _source_position(cipher_call)
    end = None

    for node in ast.walk(tree):
        if not isinstance(
            node,
            (ast.Assign, ast.AnnAssign, ast.NamedExpr),
        ):
            continue
        if getattr(node, "value", None) is cipher_call:
            continue
        targets = (
            node.targets
            if isinstance(node, ast.Assign)
            else (node.target,)
        )
        if not any(
            cipher_name in get_assignment_target_names(target)
            for target in targets
        ):
            continue
        if get_lexical_scope_id(node, parent_map, tree) != scope_id:
            continue
        position = _source_position(node)
        if position > start and (end is None or position < end):
            end = position

    return {
        "name": cipher_name,
        "scope_id": scope_id,
        "start": start,
        "end": end,
        "parent_map": parent_map,
    }


def _cipher_instance_calls(tree, context, method_names=None):
    if context is None:
        return []
    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(
            node.func,
            ast.Attribute,
        ):
            continue
        receiver = node.func.value
        if not isinstance(receiver, ast.Name):
            continue
        if receiver.id != context["name"]:
            continue
        if method_names and node.func.attr not in method_names:
            continue
        if get_lexical_scope_id(
            node,
            context["parent_map"],
            tree,
        ) != context["scope_id"]:
            continue
        position = _source_position(node)
        if position <= context["start"]:
            continue
        if context["end"] is not None and position >= context["end"]:
            continue
        calls.append(node)
    return sorted(calls, key=_source_position)


_INSTANCE_CONTROL_FLOW = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
) + ((ast.Match,) if hasattr(ast, "Match") else ())


def _name_binding_identity(node, tree, parent_map=None):
    if not isinstance(node, ast.Name):
        return None
    parent_map = parent_map or get_ast_parent_map(tree)
    scope_id = get_lexical_scope_id(node, parent_map, tree)
    position = _source_position(node)
    assignments = []
    for assignment in ast.walk(tree):
        if not isinstance(
            assignment,
            (ast.Assign, ast.AnnAssign, ast.NamedExpr),
        ):
            continue
        targets = (
            assignment.targets
            if isinstance(assignment, ast.Assign)
            else (assignment.target,)
        )
        if not any(
            node.id in get_assignment_target_names(target)
            for target in targets
        ):
            continue
        if get_lexical_scope_id(
            assignment,
            parent_map,
            tree,
        ) != scope_id:
            continue

        current = parent_map.get(id(assignment))
        while current is not None and id(current) != scope_id:
            if isinstance(current, _INSTANCE_CONTROL_FLOW):
                return None
            current = parent_map.get(id(current))
        assignment_position = _source_position(assignment)
        if assignment_position < position:
            assignments.append((assignment_position, assignment))

    if assignments:
        return scope_id, id(max(assignments, key=lambda item: item[0])[1])

    current = parent_map.get(id(node))
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            parameters = list(current.args.posonlyargs)
            parameters.extend(current.args.args)
            parameters.extend(current.args.kwonlyargs)
            if current.args.vararg is not None:
                parameters.append(current.args.vararg)
            if current.args.kwarg is not None:
                parameters.append(current.args.kwarg)
            if any(parameter.arg == node.id for parameter in parameters):
                return scope_id, "parameter", node.id
            break
        if isinstance(current, ast.ClassDef):
            break
        current = parent_map.get(id(current))
    return scope_id, "symbol", node.id


def _assigned_bindings(tree, call):
    bindings = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and node.value is call:
            targets = node.targets
        elif isinstance(node, ast.AnnAssign) and node.value is call:
            targets = (node.target,)
        else:
            continue
        for target in targets:
            for name in get_assignment_target_names(target):
                bindings[name] = id(node)
    return bindings


def _name_nodes(node):
    return [
        child for child in ast.walk(node)
        if isinstance(child, ast.Name)
    ]


def get_cipher_usage(tree, cipher_name, cipher_node=None):
    if cipher_name is None:
        return "unknown"

    if cipher_node is not None:
        context = _cipher_instance_context(tree, cipher_node)
        methods = {
            node.func.attr
            for node in _cipher_instance_calls(tree, context)
        }
    else:
        methods = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            if not isinstance(node.func.value, ast.Name):
                continue
            if node.func.value.id == cipher_name:
                methods.add(node.func.attr)

    if methods.intersection({"encrypt", "encrypt_and_digest"}):
        return "encrypt"

    if methods.intersection({"decrypt", "decrypt_and_verify"}):
        return "decrypt_only"

    return "unknown"


def find_cbc_iv_reuse(tree):
    encryptions = []
    parent_map = get_ast_parent_map(tree)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or get_aes_mode(node) != "MODE_CBC":
            continue

        cipher_name = get_assignment_name(tree, node)
        if get_cipher_usage(tree, cipher_name, node) == "decrypt_only":
            continue

        iv_node = get_cbc_iv(node)
        if not isinstance(iv_node, ast.Name):
            continue

        key_node = get_cbc_key(node)
        iv_identity = _name_binding_identity(node=iv_node, tree=tree, parent_map=parent_map)
        key_identity = _name_binding_identity(node=key_node, tree=tree, parent_map=parent_map)
        context = _cipher_instance_context(tree, node)
        if (
            iv_identity is None
            or key_identity is None
            or context is None
        ):
            continue
        encryptions.append((
            node,
            iv_node.id,
            key_node.id if isinstance(key_node, ast.Name) else None,
            context["scope_id"],
            iv_identity,
            key_identity,
        ))

    reuse_points = {}

    for index, first in enumerate(encryptions):
        first_node, first_iv, first_key, first_scope, first_iv_id, first_key_id = first
        for second in encryptions[index + 1:]:
            (
                second_node,
                _,
                second_key,
                second_scope,
                second_iv_id,
                second_key_id,
            ) = second
            if (
                first_scope != second_scope
                or first_iv_id != second_iv_id
                or first_key_id != second_key_id
            ):
                continue

            message = (
                f"Potential CBC IV reuse: IV identifier '{first_iv}' appears "
                "in separate AES-CBC encryption initializations"
            )
            if first_key is not None and first_key == second_key:
                message += f" with key identifier '{first_key}'"
            message += "; static analysis cannot prove runtime reuse."

            reuse_points.setdefault(id(first_node), []).append(message)
            reuse_points.setdefault(id(second_node), []).append(message)

    return reuse_points


# ============================================================
# RANDOMNESS INSPECTION
# ============================================================

SECURE_RANDOM_FUNCTIONS = {
    "get_random_bytes",
    "token_bytes",
    "urandom",
}


def inspect_random_value(node, assignments):
    resolved = resolve_value(node, assignments)

    if isinstance(resolved, ast.Call):
        if get_call_name(resolved) in SECURE_RANDOM_FUNCTIONS:
            length = None

            if resolved.args and isinstance(resolved.args[0], ast.Constant):
                length = resolved.args[0].value

            return {
                "status": "secure_random_generator",
                "length": length,
                "secure_generator_observed": True,
            }

    if isinstance(resolved, ast.Constant):
        return {
            "status": "hardcoded_value",
            "length": (
                len(resolved.value)
                if isinstance(resolved.value, (bytes, str))
                else None
            ),
            "secure_generator_observed": False,
        }

    return {
        "status": "explicit_value",
        "length": None,
        "secure_generator_observed": False,
    }


# ============================================================
# CBC ANALYSIS HELPERS
# ============================================================

def get_hmac_calls(tree):
    calls = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and get_call_name(node) == "digest":
            parent = node.func

            if isinstance(parent, ast.Attribute):
                hmac_call = parent.value

                if isinstance(hmac_call, ast.Call):
                    if get_call_name(hmac_call) == "new":
                        calls.append(hmac_call)

    return calls


def get_ast_parent_map(tree):
    return {
        id(child): parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }


def get_lexical_scope_id(node, parent_map, tree):
    parent = parent_map.get(id(node))
    while parent is not None:
        if isinstance(
            parent,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
        ):
            return id(parent)
        parent = parent_map.get(id(parent))
    return id(tree)


def get_unambiguous_name_aliases(tree, parent_map):
    assignments_by_name = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            targets = [node.target]
            value = node.value
        else:
            continue

        if value is None:
            continue
        scope_id = get_lexical_scope_id(node, parent_map, tree)
        for target in targets:
            if not isinstance(target, ast.Name):
                continue
            key = (scope_id, target.id)
            assignments_by_name.setdefault(key, []).append(
                value.id if isinstance(value, ast.Name) else None
            )

    return {
        key: values[0]
        for key, values in assignments_by_name.items()
        if len(values) == 1 and values[0] is not None
    }


def get_key_identifier(node, scope_id, aliases):
    if not isinstance(node, ast.Name):
        return None

    identifier = node.id
    seen = set()
    while (scope_id, identifier) in aliases:
        if identifier in seen:
            return None
        seen.add(identifier)
        identifier = aliases[(scope_id, identifier)]
    return scope_id, identifier


def get_hmac_key_argument(call):
    keyword_key = get_keyword_value(call, "key")
    if keyword_key is not None:
        return keyword_key
    return call.args[0] if call.args else None


def find_encryption_mac_key_reuse_findings(tree):
    bindings = get_import_bindings(tree)
    parent_map = get_ast_parent_map(tree)
    aliases = get_unambiguous_name_aliases(tree, parent_map)
    key_uses = {}

    for call in ast.walk(tree):
        if not isinstance(call, ast.Call) or get_aes_mode(call) != "MODE_CBC":
            continue
        cipher_name = get_assignment_name(tree, call)
        if get_cipher_usage(tree, cipher_name, call) == "decrypt_only":
            continue

        key_node = get_cbc_key(call)
        scope_id = get_lexical_scope_id(call, parent_map, tree)
        identifier = get_key_identifier(key_node, scope_id, aliases)
        if identifier is None:
            continue

        use = key_uses.setdefault(
            identifier,
            {
                "aes_lines": set(),
                "aes_names": set(),
                "hmac_lines": set(),
                "hmac_names": set(),
            },
        )
        use["aes_lines"].add(call.lineno)
        use["aes_names"].add(key_node.id)

    supported_hmac_apis = {"hmac.new", "Crypto.Hash.HMAC.new"}
    for call in get_hmac_calls(tree):
        if resolve_imported_name(call.func, bindings) not in supported_hmac_apis:
            continue

        key_node = get_hmac_key_argument(call)
        scope_id = get_lexical_scope_id(call, parent_map, tree)
        identifier = get_key_identifier(key_node, scope_id, aliases)
        if identifier is None:
            continue

        use = key_uses.get(identifier)
        if use is None or not use["aes_lines"]:
            continue
        use["hmac_lines"].add(call.lineno)
        use["hmac_names"].add(key_node.id)

    findings = []
    for (_, shared_identifier), use in key_uses.items():
        if not use["hmac_lines"]:
            continue

        aes_names = ", ".join(
            f"'{name}'" for name in sorted(use["aes_names"])
        )
        hmac_names = ", ".join(
            f"'{name}'" for name in sorted(use["hmac_names"])
        )
        aes_lines = ", ".join(
            str(line) for line in sorted(use["aes_lines"])
        )
        hmac_lines = ", ".join(
            str(line) for line in sorted(use["hmac_lines"])
        )
        findings.append({
            "rule_id": "CG013",
            "issue": "Potential AES and HMAC key reuse",
            "severity": "HIGH",
            "line": min(use["aes_lines"]),
            "evidence": (
                f"AES-CBC key identifier(s) {aes_names} and HMAC key "
                f"identifier(s) {hmac_names} trace to shared identifier "
                f"'{shared_identifier}' through direct variable use or "
                "simple assignments. AES-CBC initialization line(s): "
                f"{aes_lines}; HMAC generation line(s): {hmac_lines}. "
                "Static analysis cannot establish runtime key equality."
            ),
            "recommendation": (
                "Use independent keys for encryption and HMAC. If deriving "
                "both from one secret, use a secure key-derivation function "
                "with distinct labels and domain separation."
            ),
        })

    return findings


def get_ciphertext_variables(tree):
    variables = set()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue

        if not isinstance(node.value, ast.Call):
            continue

        if get_call_name(node.value) != "encrypt":
            continue

        for target in node.targets:
            if isinstance(target, ast.Name):
                variables.add(target.id)

    return variables


def hmac_protects_iv_and_ciphertext(tree, iv_node):
    if not isinstance(iv_node, ast.Name):
        return False

    ciphertext_variables = get_ciphertext_variables(tree)

    for call in get_hmac_calls(tree):
        if len(call.args) < 2:
            continue

        protected_names = {
            child.id
            for child in ast.walk(call.args[1])
            if isinstance(child, ast.Name)
        }

        if (
            iv_node.id in protected_names
            and protected_names.intersection(ciphertext_variables)
        ):
            return True

    return False


def _hmac_digest_bindings(tree, hmac_call):
    bindings = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or get_call_name(node) != "digest":
            continue
        if not isinstance(node.func, ast.Attribute):
            continue
        if node.func.value is not hmac_call:
            continue
        bindings.update(_assigned_bindings(tree, node))
    return bindings


def _checked_compare_calls(tree, bindings, scope_id, parent_map):
    checked = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        if get_lexical_scope_id(node, parent_map, tree) != scope_id:
            continue
        for call in ast.walk(node.test):
            if not isinstance(call, ast.Call):
                continue
            if get_call_name(call) != "compare_digest":
                continue
            if any(
                (name.id, _name_binding_identity(name, tree, parent_map))
                in {
                    (bound_name, (scope_id, binding_id))
                    for bound_name, binding_id in bindings.items()
                }
                for argument in call.args
                for name in _name_nodes(argument)
            ):
                checked.append(call)
    return checked


def _cbc_authentication_observed(tree, cipher_node, iv_node):
    context = _cipher_instance_context(tree, cipher_node)
    if context is None:
        return False, False, False, False

    parent_map = context["parent_map"]
    ciphertext_bindings = _assigned_bindings_for_methods(
        tree,
        context,
        {"encrypt"},
    )
    if not ciphertext_bindings:
        return False, False, False, False

    ciphertext_ids = {
        (name, (context["scope_id"], binding_id))
        for name, binding_id in ciphertext_bindings
    }
    iv_identity = _name_binding_identity(iv_node, tree, parent_map)
    hmac_generated = False
    hmac_protects = False
    hmac_verified = False
    verification_before_decryption = False

    for hmac_call in get_hmac_calls(tree):
        if get_lexical_scope_id(
            hmac_call,
            parent_map,
            tree,
        ) != context["scope_id"]:
            continue
        if len(hmac_call.args) < 2:
            continue
        message = hmac_call.args[1]
        message_names = _name_nodes(message)
        protects_ciphertext = any(
            (name.id, _name_binding_identity(name, tree, parent_map))
            in ciphertext_ids
            for name in message_names
        )
        if not protects_ciphertext:
            continue
        hmac_generated = True
        protects_iv = (
            iv_identity is not None
            and any(
                _name_binding_identity(name, tree, parent_map)
                == iv_identity
                for name in message_names
            )
        )
        hmac_protects = hmac_protects or protects_iv

        hmac_bindings = _hmac_digest_bindings(tree, hmac_call)
        if not hmac_bindings:
            continue
        comparison_calls = _checked_compare_calls(
            tree,
            hmac_bindings,
            context["scope_id"],
            parent_map,
        )
        if not comparison_calls:
            continue
        hmac_verified = True

        for comparison in comparison_calls:
            comparison_position = _source_position(comparison)
            for decrypt_call in ast.walk(tree):
                if (
                    not isinstance(decrypt_call, ast.Call)
                    or get_call_name(decrypt_call) != "decrypt"
                    or get_lexical_scope_id(
                        decrypt_call,
                        parent_map,
                        tree,
                    ) != context["scope_id"]
                    or _source_position(decrypt_call) <= comparison_position
                ):
                    continue
                if any(
                    (name.id, _name_binding_identity(name, tree, parent_map))
                    in ciphertext_ids
                    for argument in decrypt_call.args
                    for name in _name_nodes(argument)
                ):
                    verification_before_decryption = True

    return (
        hmac_generated,
        hmac_protects,
        hmac_verified,
        verification_before_decryption,
    )


def find_checked_hmac_verification(tree):
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue

        for child in ast.walk(node.test):
            if isinstance(child, ast.Call):
                if get_call_name(child) == "compare_digest":
                    return True

    return False


def check_decryption_order(tree):
    verification_lines = []
    decryption_lines = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if get_call_name(node) == "compare_digest":
                verification_lines.append(node.lineno)

            if get_call_name(node) == "decrypt":
                decryption_lines.append(node.lineno)

    return bool(
        verification_lines
        and decryption_lines
        and min(verification_lines) < min(decryption_lines)
    )


# ============================================================
# GCM ANALYSIS HELPERS
# ============================================================

def _assigned_bindings_for_methods(tree, context, method_names):
    bindings = set()
    for call in _cipher_instance_calls(tree, context, method_names):
        bindings.update(_assigned_bindings(tree, call).items())
    return bindings


def get_gcm_encryptions(tree):
    encryptions = []
    parent_map = get_ast_parent_map(tree)

    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue

        cipher_call = node.value
        if not isinstance(cipher_call, ast.Call):
            continue

        if get_aes_mode(cipher_call) != "MODE_GCM":
            continue

        context = _cipher_instance_context(tree, cipher_call)
        if context is None:
            continue
        nonce_node = get_gcm_nonce(cipher_call)
        key_node = get_cbc_key(cipher_call)
        nonce_identity = _name_binding_identity(
            nonce_node,
            tree,
            parent_map,
        )
        key_identity = _name_binding_identity(
            key_node,
            tree,
            parent_map,
        )
        for encryption_call in _cipher_instance_calls(
            tree,
            context,
            {"encrypt_and_digest"},
        ):
            encryptions.append({
                "cipher": context["name"],
                "cipher_call": cipher_call,
                "nonce": nonce_node,
                "key": key_node,
                "nonce_identity": nonce_identity,
                "key_identity": key_identity,
                "scope_id": context["scope_id"],
                "line": cipher_call.lineno,
                "call": encryption_call,
            })

    return encryptions


def check_gcm_authentication(tree, cipher_node=None):
    if cipher_node is not None:
        context = _cipher_instance_context(tree, cipher_node)
        if context is None:
            return False, False

        encryption_calls = _cipher_instance_calls(
            tree,
            context,
            {"encrypt_and_digest"},
        )
        if not encryption_calls:
            return False, False

        output_bindings = {
            id(call): _assigned_bindings(tree, call)
            for call in encryption_calls
        }
        for encrypt_call in encryption_calls:
            expected = output_bindings[id(encrypt_call)]
            if not expected:
                continue
            expected_names = {
                (name, (context["scope_id"], binding_id))
                for name, binding_id in expected.items()
            }
            for decrypt_call in ast.walk(tree):
                if (
                    not isinstance(decrypt_call, ast.Call)
                    or get_call_name(decrypt_call) != "decrypt_and_verify"
                    or get_lexical_scope_id(
                        decrypt_call,
                        context["parent_map"],
                        tree,
                    ) != context["scope_id"]
                ):
                    continue
                references = {
                    (name.id, _name_binding_identity(
                        name,
                        tree,
                        context["parent_map"],
                    ))
                    for argument in decrypt_call.args
                    for name in _name_nodes(argument)
                }
                if expected_names.issubset(references):
                    return True, True
        return True, False

    encryption = False
    decryption = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            method = get_call_name(node)

            if method == "encrypt_and_digest":
                encryption = True

            elif method == "decrypt_and_verify":
                decryption = True

    return encryption, decryption


# ============================================================
# CRYPTOGUARD - REPORT FORMATTING
# ============================================================

def _redact_report_value(value):
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, dict):
        return {
            key: _redact_report_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_report_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_report_value(item) for item in value)
    return value


def format_report(findings):
    """
    Convert scanner findings into a readable terminal report.

    This function does not change or remove the structured findings.
    It only creates a human-readable representation of them.
    """
    if not findings:
        return (
            "\n"
            + "=" * 72
            + "\n"
            + "  CRYPTOGUARD SCAN REPORT\n"
            + "=" * 72
            + "\n\n"
            + "  No security findings detected.\n"
            + "\n"
            + "=" * 72
            + "\n"
            + "  CRYPTOGUARD SCAN COMPLETE\n"
            + "=" * 72
        )

    lines = []
    separator = "=" * 72
    safe_findings = [
        _redact_report_value(finding)
        for finding in findings
    ]

    lines.extend([
        "",
        separator,
        "  CRYPTOGUARD SCAN REPORT",
        separator,
    ])

    for index, finding in enumerate(safe_findings, 1):
        lines.extend([
            "",
            f"  Finding {index}",
            f"  Rule ID       : {finding.get('rule_id', 'N/A')}",
            f"  Issue         : {finding.get('issue', 'Unspecified issue')}",
            f"  Severity      : {finding.get('severity', 'UNKNOWN')}",
        ])

        if finding.get("line") is not None:
            lines.append(f"  Line          : {finding['line']}")

        if finding.get("evidence") is not None:
            lines.append(f"  Evidence      : {finding['evidence']}")

        # CBC-specific report details
        if "iv_details" in finding:
            lines.append(
                f"  IV details                      : {finding['iv_details']}"
            )
            lines.append(
                f"  IV reused                       : "
                f"{finding.get('iv_reused', finding.get('same_iv_variable_reused', 'N/A'))}"
            )
            if finding.get("iv_reuse_status"):
                lines.append(
                    f"  IV reuse analysis               : "
                    f"{finding['iv_reuse_status']}"
                )
            lines.append(
                f"  HMAC generated                  : "
                f"{finding.get('hmac_generation_observed', finding.get('hmac_generated', 'N/A'))}"
            )
            lines.append(
                f"  HMAC protects IV + ciphertext   : "
                f"{finding.get('hmac_protects_iv_and_ciphertext', 'N/A')}"
            )
            lines.append(
                f"  HMAC verification               : "
                f"{finding.get('hmac_verification_observed', finding.get('hmac_verification', 'N/A'))}"
            )
            lines.append(
                f"  Verification before decryption  : "
                f"{finding.get('verification_before_decryption', 'N/A')}"
            )

        # GCM-specific report details
        if "nonce_details" in finding:
            lines.append(
                f"  Nonce details                   : {finding['nonce_details']}"
            )
            lines.append(
                f"  Nonce reused                    : "
                f"{finding.get('nonce_reused', finding.get('same_nonce_variable_reused', 'N/A'))}"
            )
            if finding.get("nonce_reuse_status"):
                lines.append(
                    f"  Nonce reuse analysis             : "
                    f"{finding['nonce_reuse_status']}"
                )
            lines.append(
                f"  Encryption authentication       : "
                f"{finding.get('encryption_authentication_observed', 'N/A')}"
            )
            lines.append(
                f"  Decryption authentication       : "
                f"{finding.get('decryption_authentication_observed', 'N/A')}"
            )

        review_points = finding.get("review_points")

        if review_points:
            lines.append("  Review points:")
            for point in review_points:
                lines.append(f"    - {point}")
        elif "review_points" in finding:
            lines.append("  Review points: None")

        if finding.get("recommendation"):
            lines.append(
                f"  Recommendation: {finding['recommendation']}"
            )

    # Summary
    rule_counts = Counter(
        finding.get("rule_id", "UNKNOWN") for finding in safe_findings
    )
    severity_counts = Counter(
        finding.get("severity", "UNKNOWN").upper()
        for finding in safe_findings
    )

    lines.extend([
        "",
        separator,
        "  CRYPTOGUARD SCAN SUMMARY",
        separator,
        f"  Total findings : {len(safe_findings)}",
        "",
        "  Findings by rule:",
    ])

    for rule_id in sorted(rule_counts):
        lines.append(f"    {rule_id:<12}: {rule_counts[rule_id]}")

    lines.append("")
    lines.append("  Findings by severity:")

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"):
        if severity_counts.get(severity):
            lines.append(f"    {severity:<12}: {severity_counts[severity]}")

    lines.extend([
        "",
        separator,
        "  CRYPTOGUARD SCAN COMPLETE",
        separator,
    ])

    return "\n".join(lines)


def scan_and_format(source_code):
    """
    Convenience function: scan Python source and return a formatted report.

    The structured findings remain available separately through scan_code().
    """
    findings = scan_code(source_code)
    return format_report(findings)


if __name__ == "__main__":
    print(
        "CryptoGuard scanner module loaded. "
        "Import scan_code(), format_report(), or scan_and_format() "
        "from your test runner or extension."
    )