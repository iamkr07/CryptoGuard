
import unittest

from scanner import scan_code


# ============================================================
# TEST 1: AES-CBC WITH IV AND HMAC
# ============================================================

cbc_test = '''
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import hmac
import hashlib

key = get_random_bytes(32)
iv = get_random_bytes(16)

cipher = AES.new(key, AES.MODE_CBC, iv=iv)
ciphertext = cipher.encrypt(data)

mac = hmac.new(
    key,
    iv + ciphertext,
    hashlib.sha256
).digest()

if hmac.compare_digest(mac, received_mac):
    decrypt_cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    plaintext = decrypt_cipher.decrypt(ciphertext)
'''


def check_cbc(findings):
    if not findings:
        return False

    finding = findings[0]

    return (
        finding.get("rule_id") == "CG002"
        and finding.get("iv_details", {}).get("length") == 16
        and finding.get("iv_details", {}).get(
            "secure_generator_observed"
        ) is True
        and finding.get("hmac_generated") is True
        and finding.get("hmac_protects_iv_and_ciphertext") is True
        and finding.get("hmac_verification_observed") is True
        and finding.get("verification_before_decryption") is True
        and not finding.get("review_points")
    )


# ============================================================
# TEST 2: CORRECT AES-GCM IMPLEMENTATION
# ============================================================

gcm_correct_test = '''
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

key = get_random_bytes(32)
nonce = get_random_bytes(16)

cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
ciphertext, tag = cipher.encrypt_and_digest(data)

decrypt_cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
plaintext = decrypt_cipher.decrypt_and_verify(ciphertext, tag)
'''


def check_correct_gcm(findings):
    if not findings:
        return False

    finding = findings[0]

    return (
        finding.get("rule_id") == "CG002"
        and finding.get("nonce_details", {}).get(
            "secure_generator_observed"
        ) is True
        and finding.get("nonce_reused") is False
        and finding.get("encryption_authentication_observed") is True
        and finding.get("decryption_authentication_observed") is True
        and not finding.get("review_points")
    )


# ============================================================
# TEST 3: AES-GCM NONCE VARIABLE REUSE
# ============================================================

gcm_nonce_reuse_test = '''
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

key = get_random_bytes(32)
nonce = get_random_bytes(16)

cipher1 = AES.new(key, AES.MODE_GCM, nonce=nonce)
ciphertext1, tag1 = cipher1.encrypt_and_digest(data1)

cipher2 = AES.new(key, AES.MODE_GCM, nonce=nonce)
ciphertext2, tag2 = cipher2.encrypt_and_digest(data2)
'''


def check_gcm_nonce_reuse(findings):
    return (
        len(findings) == 2
        and all(
            finding.get("nonce_reused") is True
            and finding.get("nonce_reuse_status") == "potential_reuse"
            and finding.get("severity") == "HIGH"
            for finding in findings
        )
    )


# ============================================================
# TEST 4: AES-GCM WITHOUT AUTHENTICATION METHODS
# ============================================================

gcm_missing_auth_test = '''
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

key = get_random_bytes(32)
nonce = get_random_bytes(16)

cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
ciphertext = cipher.encrypt(data)
'''


def check_missing_gcm_auth(findings):
    if not findings:
        return False

    finding = findings[0]
    review_points = finding.get("review_points", [])

    return (
        finding.get("encryption_authentication_observed") is False
        and finding.get("decryption_authentication_observed") is False
        and any(
            "encrypt_and_digest" in point
            for point in review_points
        )
        and any(
            "decrypt_and_verify" in point
            for point in review_points
        )
    )


# ============================================================
# CBC IV REUSE REGRESSION TESTS
# ============================================================

cbc_iv_reuse_test = '''
from Crypto.Cipher import AES

key = load_key()
iv = make_iv()

cipher1 = AES.new(key, AES.MODE_CBC, iv=iv)
cipher1.encrypt(data1)

cipher2 = AES.new(key, AES.MODE_CBC, iv=iv)
cipher2.encrypt(data2)
'''


def check_cbc_iv_reuse(findings):
    return (
        len(findings) == 2
        and all(
            finding.get("iv_reuse_suspected") is True
            and finding.get("same_iv_variable_reused") is True
            and finding.get("iv_reused") is None
            and any(
                "Potential CBC IV reuse" in point
                and "cannot prove runtime reuse" in point
                for point in finding.get("review_points", [])
            )
            for finding in findings
        )
    )


cbc_distinct_ivs_test = '''
from Crypto.Cipher import AES

key = load_key()
iv1 = make_iv()
iv2 = make_iv()

cipher1 = AES.new(key, AES.MODE_CBC, iv=iv1)
cipher1.encrypt(data1)

cipher2 = AES.new(key, AES.MODE_CBC, iv=iv2)
cipher2.encrypt(data2)
'''


def check_cbc_distinct_ivs(findings):
    return (
        len(findings) == 2
        and all(
            finding.get("iv_reuse_suspected") is False
            and finding.get("same_iv_variable_reused") is False
            and finding.get("iv_reused") is None
            for finding in findings
        )
    )


cbc_distinct_keys_test = '''
from Crypto.Cipher import AES

key1 = load_key_one()
key2 = load_key_two()
iv = make_iv()

cipher1 = AES.new(key1, AES.MODE_CBC, iv=iv)
cipher1.encrypt(data1)

cipher2 = AES.new(key2, AES.MODE_CBC, iv=iv)
cipher2.encrypt(data2)
'''


def check_cbc_distinct_keys(findings):
    return (
        len(findings) == 2
        and all(
            finding.get("iv_reuse_suspected") is False
            and finding.get("same_iv_variable_reused") is False
            for finding in findings
        )
    )


class ScannerTests(unittest.TestCase):
    def assert_scan(self, source_code, expected_count, check, message):
        findings = scan_code(source_code)
        self.assertEqual(len(findings), expected_count)
        self.assertTrue(check(findings), message)

    def assert_weak_rule(
        self,
        source_code,
        rule_id,
        expected_lines,
        evidence_markers,
    ):
        findings = scan_code(source_code)
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("rule_id") for finding in findings],
            [rule_id] * len(expected_lines),
        )
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        self.assertTrue(
            all(finding.get("severity") == "HIGH" for finding in findings)
        )
        self.assertTrue(
            all(
                any(
                    marker in finding.get("evidence", "")
                    for marker in evidence_markers
                )
                for finding in findings
            )
        )

    def assert_cg008(self, source_code, expected_lines, expected_apis):
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG008"
        ]
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        self.assertTrue(
            all(finding.get("severity") == "HIGH" for finding in findings)
        )
        self.assertTrue(
            all(
                expected_api in finding.get("evidence", "")
                for finding, expected_api in zip(findings, expected_apis)
            )
        )

    def assert_cg009(self, source_code, expected_lines, evidence_markers):
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG009"
        ]
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        self.assertTrue(
            all(finding.get("severity") == "HIGH" for finding in findings)
        )
        self.assertTrue(
            all(
                all(
                    marker in finding.get("evidence", "")
                    for marker in evidence_markers[index]
                )
                for index, finding in enumerate(findings)
            )
        )

    def assert_cg010(self, source_code, expected_lines, evidence_markers):
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG010"
        ]
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        self.assertTrue(
            all(finding.get("severity") == "MEDIUM" for finding in findings)
        )
        for finding, markers in zip(findings, evidence_markers):
            self.assertTrue(
                all(marker in finding.get("evidence", "") for marker in markers)
            )

    def assert_cg011(self, source_code, expected_lines, evidence_markers):
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG011"
        ]
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        self.assertTrue(
            all(finding.get("severity") == "HIGH" for finding in findings)
        )
        for finding, markers in zip(findings, evidence_markers):
            self.assertTrue(
                all(marker in finding.get("evidence", "") for marker in markers)
            )

    def assert_cg012(self, source_code, expected_lines, evidence_markers):
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG012"
        ]
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        self.assertTrue(
            all(finding.get("severity") == "HIGH" for finding in findings)
        )
        for finding, markers in zip(findings, evidence_markers):
            self.assertTrue(
                all(marker in finding.get("evidence", "") for marker in markers)
            )

    def assert_cg013(self, source_code, expected_lines, evidence_markers):
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG013"
        ]
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        self.assertTrue(
            all(finding.get("severity") == "HIGH" for finding in findings)
        )
        for finding, markers in zip(findings, evidence_markers):
            self.assertTrue(
                all(marker in finding.get("evidence", "") for marker in markers)
            )

    def assert_cg014(self, source_code, expected_lines, evidence_markers):
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG014"
        ]
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        self.assertTrue(
            all(finding.get("severity") == "HIGH" for finding in findings)
        )
        for finding, markers in zip(findings, evidence_markers):
            self.assertTrue(
                all(marker in finding.get("evidence", "") for marker in markers)
            )

    def assert_cg015(self, source_code, expected_lines, evidence_markers):
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG015"
        ]
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        for finding, markers in zip(findings, evidence_markers):
            self.assertTrue(
                all(marker in finding.get("evidence", "") for marker in markers)
            )

    def assert_cg016(self, source_code, expected_lines, evidence_markers):
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG016"
        ]
        self.assertEqual(len(findings), len(expected_lines))
        self.assertEqual(
            [finding.get("line") for finding in findings],
            expected_lines,
        )
        for finding, markers in zip(findings, evidence_markers):
            self.assertTrue(
                all(marker in finding.get("evidence", "") for marker in markers)
            )

    def test_cbc_with_iv_and_hmac(self):
        findings = [
            finding
            for finding in scan_code(cbc_test)
            if finding.get("rule_id") == "CG002"
        ]
        self.assertEqual(len(findings), 1)
        self.assertTrue(check_cbc(findings), "CBC security checks failed")

    def test_scan_code_includes_mlkem_recognition_findings_once(self):
        source_code = '''
import mlkem as kem
keypair = kem.keygen(parameter_set="ML-KEM-768")
encapsulation = kem.encaps(keypair.public_key)
secret = kem.decaps(keypair.private_key, encapsulation.ciphertext)
'''
        findings = scan_code(source_code)
        mlkem_findings = [
            finding
            for finding in findings
            if finding.get("rule_id") == "MLKEM001"
        ]
        self.assertEqual(len(mlkem_findings), 3)
        self.assertEqual(
            [finding.get("operation") for finding in mlkem_findings],
            ["KeyGen", "Encaps", "Decaps"],
        )
        self.assertEqual(
            [finding.get("parameter_set") for finding in mlkem_findings],
            ["ML-KEM-768", None, None],
        )
        self.assertEqual(
            [finding.get("line") for finding in mlkem_findings],
            [3, 4, 5],
        )
        self.assertTrue(
            all(
                finding.get("severity") == "INFO"
                and finding.get("status") == "recognized_api_usage"
                and finding.get("fips203_assessment") == "not_assessed"
                and finding.get("api")
                and finding.get("evidence")
                for finding in mlkem_findings
            )
        )
        self.assertIn("ML-KEM-768", mlkem_findings[0]["evidence"])

    def test_mlkem_integration_preserves_existing_rule_findings(self):
        source_code = '''
password = "example"
from Crypto.Cipher import AES
cipher = AES.new(key, AES.MODE_ECB)
import mlkem
result = mlkem.keygen("ML-KEM-512")
'''
        findings = scan_code(source_code)
        self.assertEqual(
            [
                finding.get("rule_id")
                for finding in findings
                if finding.get("rule_id") in {"CG001", "CG002"}
            ],
            ["CG001", "CG002"],
        )
        self.assertEqual(
            [
                finding.get("parameter_set")
                for finding in findings
                if finding.get("rule_id") == "MLKEM001"
            ],
            ["ML-KEM-512"],
        )

    def test_cg013_flags_the_existing_same_key_cbc_hmac_pattern(self):
        self.assert_cg013(
            cbc_test,
            [10],
            [["key", "AES-CBC", "HMAC", "line(s): 13"]],
        )

    def test_cg013_tracks_direct_key_aliases(self):
        source_code = '''
from Crypto.Cipher import AES
import hmac
key = get_key()
aes_key = key
mac_key = aes_key
iv = get_random_bytes(16)
cipher = AES.new(aes_key, AES.MODE_CBC, iv=iv)
ciphertext = cipher.encrypt(data)
mac = hmac.new(
    key=mac_key,
    msg=iv + ciphertext,
    digestmod=hashlib.sha256,
).digest()
'''
        self.assert_cg013(
            source_code,
            [8],
            [
                [
                    "aes_key",
                    "mac_key",
                    "shared identifier 'key'",
                    "line(s): 10",
                ],
            ],
        )

    def test_cg013_does_not_flag_distinct_aes_and_hmac_keys(self):
        source_code = '''
from Crypto.Cipher import AES
import hmac
aes_key = load_aes_key()
mac_key = load_mac_key()
iv = get_random_bytes(16)
cipher = AES.new(aes_key, AES.MODE_CBC, iv=iv)
ciphertext = cipher.encrypt(data)
mac = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
'''
        self.assert_cg013(source_code, [], [])

    def test_cg013_deduplicates_repeated_shared_key_usage(self):
        source_code = '''
from Crypto.Cipher import AES
import hmac
first = AES.new(key, AES.MODE_CBC, iv=iv1)
first_data = first.encrypt(data1)
second = AES.new(key, AES.MODE_CBC, iv=iv2)
second_data = second.encrypt(data2)
first_mac = hmac.new(key, iv1 + first_data, digest).digest()
second_mac = hmac.new(key, iv2 + second_data, digest).digest()
'''
        self.assert_cg013(
            source_code,
            [4],
            [["key", "AES-CBC", "HMAC"]],
        )

    def test_cg013_ignores_dynamic_or_unresolved_key_expressions(self):
        source_code = '''
from Crypto.Cipher import AES
import hmac
iv = get_random_bytes(16)
cipher = AES.new(load_aes_key(), AES.MODE_CBC, iv=iv)
ciphertext = cipher.encrypt(data)
mac = hmac.new(load_mac_key(), iv + ciphertext, hashlib.sha256).digest()
'''
        self.assert_cg013(source_code, [], [])

    def test_cg014_password_fast_hash_aliases_are_detected(self):
        source_code = '''
import hashlib as h
from hashlib import sha256 as digest_password
password = get_password()
password_alias = password
first = h.md5(password_alias.encode()).hexdigest()
second = digest_password(password).hexdigest()
third = h.new("sha512", password_alias).digest()
'''
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG014"
        ]
        self.assertEqual(
            [finding.get("line") for finding in findings],
            [7, 8],
        )
        self.assertTrue(
            all(finding.get("severity") == "HIGH" for finding in findings)
        )
        self.assertEqual(
            len([
                finding
                for finding in findings
                if "MD5" in finding.get("evidence", "")
            ]),
            0,
        )

    def test_cg014_password_indicators_cover_passwd_and_credentials(self):
        source_code = '''
import hashlib
passwd = request.data
credential = passwd
md5_digest = hashlib.sha1(credential.encode()).digest()
sha_digest = hashlib.sha256(b"fixed password").digest()
'''
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG014"
        ]
        self.assertEqual(
            [finding.get("line") for finding in findings],
            [],
        )

    def test_cg014_ordinary_checksums_are_not_detected(self):
        source_code = '''
import hashlib
file_bytes = read_file()
checksum = hashlib.sha256(file_bytes).hexdigest()
data_checksum = hashlib.md5(file_bytes).digest()
'''
        self.assertEqual(
            [
                finding
                for finding in scan_code(source_code)
                if finding.get("rule_id") == "CG014"
            ],
            [],
        )

    def test_cg014_approved_password_hashing_is_not_reported(self):
        source_code = '''
import hashlib
import bcrypt
from argon2 import PasswordHasher
password = get_password()
salt = get_salt()
argon = PasswordHasher(time_cost=3, memory_cost=65536)
argon_hash = argon.hash(password)
bcrypt_hash = bcrypt.hashpw(password, bcrypt.gensalt(rounds=12))
pbkdf_hash = hashlib.pbkdf2_hmac("sha256", password, salt, 200000)
scrypt_hash = hashlib.scrypt(password, salt=salt, n=32768, r=8, p=1)
'''
        self.assertEqual(
            [
                finding
                for finding in scan_code(source_code)
                if finding.get("rule_id") == "CG014"
            ],
            [],
        )

    def test_cg014_detects_outdated_password_kdf_configuration(self):
        source_code = '''
import hashlib
import bcrypt
password = get_password()
salt = get_salt()
weak_bcrypt = bcrypt.hashpw(password, bcrypt.gensalt(rounds=4))
weak_pbkdf = hashlib.pbkdf2_hmac("sha256", password, salt, 1000)
weak_scrypt = hashlib.scrypt(password, salt=salt, n=1024, r=8, p=1)
'''
        self.assert_cg014(
            source_code,
            [6, 7, 8],
            [
                ["bcrypt", "work factor", "4"],
                ["PBKDF2", "1000", "iterations"],
                ["scrypt", "n=1024", "16384"],
            ],
        )

    def test_cg014_detects_outdated_embedded_bcrypt_cost(self):
        source_code = '''
import bcrypt
password = get_password()
weak_hash = bcrypt.hashpw(password, b"$2b$04$abcdefghijklmnopqrstuu")
'''
        self.assert_cg014(
            source_code,
            [4],
            [["bcrypt", "work factor", "4"]],
        )

    def test_cg014_weak_hash_rules_remain_separate(self):
        source_code = '''
import hashlib
password = get_password()
md5_hash = hashlib.md5(password.encode()).hexdigest()
sha1_hash = hashlib.sha1(password.encode()).hexdigest()
'''
        findings = scan_code(source_code)
        cg014 = [
            finding
            for finding in findings
            if finding.get("rule_id") == "CG014"
        ]
        cg003 = [
            finding
            for finding in findings
            if finding.get("rule_id") == "CG003"
        ]
        cg004 = [
            finding
            for finding in findings
            if finding.get("rule_id") == "CG004"
        ]
        self.assertEqual(
            [finding.get("line") for finding in cg014],
            [],
        )
        self.assertEqual(
            [finding.get("line") for finding in cg003],
            [4],
        )
        self.assertEqual(
            [finding.get("line") for finding in cg004],
            [5],
        )

    def test_cg015_pycryptodome_pkcs1_encryption_is_detected(self):
        source_code = '''
from Crypto.Cipher import PKCS1_v1_5
cipher = PKCS1_v1_5.new(public_key).encrypt(data)
'''
        self.assert_cg015(
            source_code,
            [3],
            [["PKCS#1 v1.5", "OAEP"]],
        )

    def test_cg015_secure_pycryptodome_oaep_is_not_detected(self):
        source_code = '''
from Crypto.Cipher import PKCS1_OAEP
cipher = PKCS1_OAEP.new(public_key).encrypt(data)
'''
        self.assert_cg015(source_code, [], [])

    def test_cg015_cryptography_pkcs1_encryption_alias_is_detected(self):
        source_code = '''
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
ciphertext = public_key.encrypt(data, rsa_padding.PKCS1v15())
'''
        self.assert_cg015(
            source_code,
            [3],
            [["PKCS#1 v1.5", "OAEP"]],
        )

    def test_cg015_cryptography_secure_oaep_and_pss_are_not_detected(self):
        source_code = '''
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
ciphertext = public_key.encrypt(
    data,
    padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    ),
)
signature = rsa_key.sign(
    data,
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
    hashes.SHA256(),
)
'''
        self.assert_cg015(source_code, [], [])

    def test_cg015_crypto_rsa_weak_signing_and_dynamic_padding(self):
        source_code = '''
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
signature = rsa_key.sign(
    data,
    padding.PKCS1v15(),
    hashes.SHA1(),
)
other_signature = private_key.sign(data, selected_padding, hashes.SHA256())
'''
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG015"
        ]
        weak = [
            finding
            for finding in findings
            if "weak hash" in finding.get("issue", "").lower()
        ]
        self.assertEqual(
            [finding.get("line") for finding in weak],
            [4],
        )

    def test_cg015_pycryptodome_weak_signature_hash_and_unchecked_verify(self):
        source_code = '''
from Crypto.Hash import SHA1
from Crypto.Signature import pkcs1_15
hash_value = SHA1.new(data)
pkcs1_15.new(public_key).verify(hash_value, signature)
'''
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG015"
        ]
        self.assertTrue(
            any(
                "weak hash" in finding.get("issue", "").lower()
                for finding in findings
            )
        )
        self.assertTrue(
            any(
                "not checked" in finding.get("issue", "").lower()
                for finding in findings
            )
        )

    def test_cg015_missing_ecc_verification_and_weak_ecdsa_hash(self):
        source_code = '''
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
signature = private_key.sign(data, ec.ECDSA(hashes.SHA1()))
'''
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG015"
        ]
        self.assertTrue(
            any(
                "ECDSA" in finding.get("issue", "")
                for finding in findings
            )
        )
        self.assertTrue(
            any(
                "verification pattern" in finding.get("issue", "")
                for finding in findings
            )
        )

    def test_cg015_mismatched_rsa_sign_verify_padding_is_detected(self):
        source_code = '''
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
signature = rsa_key.sign(
    data,
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
    hashes.SHA256(),
)
rsa_key.verify(
    signature,
    data,
    padding.PKCS1v15(),
    hashes.SHA256(),
)
'''
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG015"
        ]
        self.assertTrue(
            any(
                "padding configuration mismatch" in finding.get("issue", "")
                for finding in findings
            )
        )

    def test_cg015_secure_ecc_and_dynamic_values_are_not_reported(self):
        source_code = '''
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
signature_dynamic = private_key.sign(data, ec.ECDSA(selected_hash))
'''
        self.assert_cg015(source_code, [], [])

    def test_cg016_pycryptodome_gcm_decrypt_without_tag_is_detected(self):
        source_code = '''
from Crypto.Cipher import AES as Cipher
cipher = Cipher.new(key, Cipher.MODE_GCM, nonce=nonce)
plaintext = cipher.decrypt(ciphertext)
'''
        self.assert_cg016(
            source_code,
            [4],
            [["decrypt", "without", "mac_tag", "verify"]],
        )

    def test_cg016_pycryptodome_gcm_secure_decryption_patterns_are_negative(self):
        source_code = '''
from Crypto.Cipher import AES
first = AES.new(key, AES.MODE_GCM, nonce=nonce)
plaintext = first.decrypt_and_verify(ciphertext, received_tag)
second = AES.new(key, AES.MODE_GCM, nonce=nonce)
plaintext2 = second.decrypt(ciphertext)
second.verify(received_tag)
'''
        self.assert_cg016(source_code, [], [])

    def test_cg016_hmac_ordinary_equality_is_detected(self):
        source_code = '''
import hmac
if mac == received_mac:
    accept(mac)
if status != "ready":
    retry()
'''
        self.assert_cg016(
            source_code,
            [3],
            [["==", "constant-time", "compare_digest"]],
        )

    def test_cg016_constant_time_hmac_comparison_is_negative(self):
        source_code = '''
import hmac
if hmac.compare_digest(mac, received_mac):
    accept(mac)
'''
        self.assert_cg016(source_code, [], [])

    def test_cg016_pycryptodome_pbkdf2_weak_and_omitted_count_is_detected(self):
        source_code = '''
from Crypto.Protocol.KDF import PBKDF2 as derive
weak = derive(password, salt, dkLen=32, count=1000)
default_count = derive(password, salt, dkLen=32)
'''
        self.assert_cg016(
            source_code,
            [3, 4],
            [
                ["1000", "PBKDF2"],
                ["default", "1000", "PBKDF2"],
            ],
        )

    def test_cg016_dynamic_pbkdf2_count_is_not_reported(self):
        source_code = '''
from Crypto.Protocol.KDF import PBKDF2
derived = PBKDF2(password, salt, dkLen=32, count=configured_count)
'''
        self.assert_cg016(source_code, [], [])

    def test_cg016_ordinary_code_is_not_reported(self):
        source_code = '''
status = "ready"
if status != "done":
    update()
items = ["alpha", "beta"]
if items[0] == "alpha":
    use(items)
'''
        self.assert_cg016(source_code, [], [])

    def test_correct_gcm_authentication(self):
        self.assert_scan(
            gcm_correct_test,
            1,
            check_correct_gcm,
            "GCM authentication checks failed",
        )

    def test_gcm_nonce_reuse(self):
        self.assert_scan(
            gcm_nonce_reuse_test,
            2,
            check_gcm_nonce_reuse,
            "GCM nonce reuse was not detected correctly",
        )

    def test_gcm_without_authentication(self):
        self.assert_scan(
            gcm_missing_auth_test,
            1,
            check_missing_gcm_auth,
            "Missing GCM authentication was not detected",
        )

    def test_potential_cbc_iv_reuse(self):
        self.assert_scan(
            cbc_iv_reuse_test,
            2,
            check_cbc_iv_reuse,
            "CBC IV reuse suspicion was not reported clearly",
        )

    def test_distinct_cbc_iv_variables(self):
        self.assert_scan(
            cbc_distinct_ivs_test,
            2,
            check_cbc_distinct_ivs,
            "Distinct CBC IV variables were incorrectly flagged",
        )

    def test_same_cbc_iv_with_distinct_keys(self):
        self.assert_scan(
            cbc_distinct_keys_test,
            2,
            check_cbc_distinct_keys,
            "Distinct CBC key variables were incorrectly flagged",
        )

    def test_cbc_authentication_is_associated_with_each_cipher_instance(self):
        source = '''
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import hmac
import hashlib

key1 = get_random_bytes(32)
key2 = get_random_bytes(32)
mac_key = get_random_bytes(32)
iv1 = get_random_bytes(16)
iv2 = get_random_bytes(16)
cipher1 = AES.new(key1, AES.MODE_CBC, iv=iv1)
ciphertext1 = cipher1.encrypt(data1)
mac1 = hmac.new(mac_key, iv1 + ciphertext1, hashlib.sha256).digest()
if hmac.compare_digest(mac1, received_mac):
    decrypt1 = AES.new(key1, AES.MODE_CBC, iv=iv1)
    plaintext1 = decrypt1.decrypt(ciphertext1)
cipher2 = AES.new(key2, AES.MODE_CBC, iv=iv2)
ciphertext2 = cipher2.encrypt(data2)
'''
        findings = [
            item for item in scan_code(source)
            if item.get("rule_id") == "CG002"
            and "iv_details" in item
        ]

        self.assertEqual(len(findings), 2)
        first, second = findings
        self.assertTrue(first["hmac_generated"])
        self.assertTrue(first["hmac_protects_iv_and_ciphertext"])
        self.assertTrue(first["hmac_verification"])
        self.assertTrue(first["verification_before_decryption"])
        self.assertFalse(second["hmac_generated"])
        self.assertFalse(second["hmac_protects_iv_and_ciphertext"])
        self.assertFalse(second["hmac_verification"])
        self.assertFalse(second["verification_before_decryption"])

    def test_cbc_instances_in_separate_functions_do_not_share_iv_reuse_state(self):
        source = '''
from Crypto.Cipher import AES
def first(key, iv, data):
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    return cipher.encrypt(data)
def second(key, iv, data):
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    return cipher.encrypt(data)
'''
        findings = [
            item for item in scan_code(source)
            if item.get("rule_id") == "CG002"
            and "iv_details" in item
        ]

        self.assertEqual(len(findings), 2)
        self.assertTrue(all(
            not item["same_iv_variable_reused"]
            for item in findings
        ))

    def test_cbc_conditional_iv_bindings_remain_unresolved_for_reuse(self):
        source = '''
from Crypto.Cipher import AES
if use_first:
    iv = first_iv
else:
    iv = second_iv
key = get_key()
cipher1 = AES.new(key, AES.MODE_CBC, iv=iv)
cipher1.encrypt(data1)
cipher2 = AES.new(key, AES.MODE_CBC, iv=iv)
cipher2.encrypt(data2)
'''
        findings = [
            item for item in scan_code(source)
            if item.get("rule_id") == "CG002"
            and "iv_details" in item
        ]

        self.assertEqual(len(findings), 2)
        self.assertTrue(all(
            not item["same_iv_variable_reused"]
            and item["iv_reuse_status"] == "unresolved"
            for item in findings
        ))

    def test_gcm_authentication_does_not_bleed_between_instances(self):
        source = '''
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
key1 = get_random_bytes(32)
key2 = get_random_bytes(32)
nonce1 = get_random_bytes(16)
nonce2 = get_random_bytes(16)
secure = AES.new(key1, AES.MODE_GCM, nonce=nonce1)
ciphertext1, tag1 = secure.encrypt_and_digest(data1)
decrypt_secure = AES.new(key1, AES.MODE_GCM, nonce=nonce1)
plaintext1 = decrypt_secure.decrypt_and_verify(ciphertext1, tag1)
insecure = AES.new(key2, AES.MODE_GCM, nonce=nonce2)
ciphertext2 = insecure.encrypt(data2)
'''
        findings = [
            item for item in scan_code(source)
            if item.get("rule_id") == "CG002"
            and "nonce_details" in item
        ]

        self.assertEqual(len(findings), 2)
        self.assertTrue(findings[0]["encryption_authentication_observed"])
        self.assertTrue(findings[0]["decryption_authentication_observed"])
        self.assertFalse(findings[1]["encryption_authentication_observed"])
        self.assertFalse(findings[1]["decryption_authentication_observed"])

    def test_gcm_same_nonce_with_distinct_keys_is_not_called_reuse(self):
        source = '''
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
key1 = get_random_bytes(32)
key2 = get_random_bytes(32)
nonce = get_random_bytes(16)
cipher1 = AES.new(key1, AES.MODE_GCM, nonce=nonce)
ciphertext1, tag1 = cipher1.encrypt_and_digest(data1)
cipher2 = AES.new(key2, AES.MODE_GCM, nonce=nonce)
ciphertext2, tag2 = cipher2.encrypt_and_digest(data2)
'''
        findings = [
            item for item in scan_code(source)
            if item.get("rule_id") == "CG002"
            and "nonce_details" in item
        ]

        self.assertEqual(len(findings), 2)
        self.assertTrue(all(
            not item["nonce_reused"]
            and item["nonce_reuse_status"] == "not_observed"
            for item in findings
        ))

    def test_md5_calls_are_detected_once_each(self):
        source_code = '''
import hashlib as hashes
from Crypto.Hash import MD5 as CryptoMD5
first = hashes.md5(data)
second = CryptoMD5.new(data)
third = hashes.new("md5", data)
'''
        self.assert_weak_rule(
    source_code, "CG003", [4, 5, 6], ("MD5",)
        )

    def test_unused_md5_imports_are_not_detected(self):
        source_code = '''
import hashlib
from Crypto.Hash import MD5
digest = hashlib.sha256(data)
'''
        self.assertEqual(scan_code(source_code), [])

    def test_sha1_calls_are_detected_once_each(self):
        source_code = '''
import hashlib as hashes
from Crypto.Hash import SHA1 as CryptoSHA1
first = hashes.sha1(data)
second = CryptoSHA1.new(data)
third = hashes.new("sha1", data)
'''
        self.assert_weak_rule(
    source_code, "CG004", [4, 5, 6], ("SHA-1",)
        )

    def test_unused_sha1_imports_are_not_detected(self):
        source_code = '''
import hashlib
from Crypto.Hash import SHA1
digest = hashlib.sha256(data)
'''
        self.assertEqual(scan_code(source_code), [])

    def test_des_cipher_calls_are_detected(self):
        source_code = '''
from Crypto.Cipher import DES as LegacyDES
cipher = LegacyDES.new(key, LegacyDES.MODE_CBC, iv)
'''
        self.assert_weak_rule(
            source_code, "CG005", [3], ("DES",)
        )

    def test_unused_des_import_is_not_detected(self):
        source_code = "from Crypto.Cipher import DES\n"
        self.assertEqual(scan_code(source_code), [])

    def test_3des_apis_are_detected(self):
        source_code = '''
from Crypto.Cipher import DES3
import cryptography.hazmat.primitives.ciphers.algorithms as algorithms
first = DES3.new(key, DES3.MODE_ECB)
second = algorithms.TripleDES(key)
'''
        self.assert_weak_rule(
            source_code, "CG006", [4, 5], ("3DES",)
        )

    def test_unused_3des_imports_are_not_detected(self):
        source_code = '''
from Crypto.Cipher import DES3
from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
'''
        self.assertEqual(scan_code(source_code), [])

    def test_rc4_apis_are_detected(self):
        source_code = '''
from Crypto.Cipher import ARC4 as StreamCipher
import cryptography.hazmat.primitives.ciphers.algorithms as algorithms
first = StreamCipher.new(key)
second = algorithms.ARC4(key)
'''
        self.assert_weak_rule(
            source_code, "CG007", [4, 5], ("RC4",)
        )

    def test_unused_rc4_imports_are_not_detected(self):
        source_code = '''
from Crypto.Cipher import ARC4
from cryptography.hazmat.primitives.ciphers.algorithms import ARC4 as RC4
'''
        self.assertEqual(scan_code(source_code), [])

    def test_random_apis_used_for_security_material_are_detected(self):
        source_code = '''
import random as rng
key = rng.random()
iv = rng.randint(0, 255)
nonce = rng.choice(values)
salt = rng.randrange(1000)
security_token = rng.getrandbits(128)
'''
        self.assert_cg008(
            source_code,
            [3, 4, 5, 6, 7],
            [
                "random.random",
                "random.randint",
                "random.choice",
                "random.randrange",
                "random.getrandbits",
            ],
        )

    def test_imported_random_api_aliases_are_detected(self):
        source_code = '''
from random import randint as choose_integer
from random import getrandbits as generate_bits
token = generate_bits(128)
key = choose_integer(0, 255)
'''
        self.assert_cg008(
            source_code,
            [4, 5],
            [
                "random.getrandbits",
                "random.randint",
            ],
        )

    def test_random_value_alias_flow_into_key_is_detected(self):
        source_code = '''
import random
entropy = random.getrandbits(256)
encryption_key = entropy
'''
        self.assert_cg008(
            source_code,
            [3],
            ["random.getrandbits"],
        )

    def test_random_calls_in_aes_key_and_iv_arguments_are_detected(self):
        source_code = '''
import random
from Crypto.Cipher import AES
first = AES.new(random.getrandbits(256), AES.MODE_CBC, iv=iv)
second = AES.new(key, AES.MODE_CBC, iv=random.randint(0, 255))
'''
        self.assert_cg008(
            source_code,
            [4, 5],
            [
                "random.getrandbits",
                "random.randint",
            ],
        )

    def test_ordinary_random_usage_is_not_detected(self):
        source_code = '''
import random as rng
number = rng.random()
roll = rng.randint(1, 6)
item = rng.choice(values)
offset = rng.randrange(100)
bits = rng.getrandbits(8)
'''
        self.assertEqual(
            [
                finding
                for finding in scan_code(source_code)
                if finding.get("rule_id") == "CG008"
            ],
            [],
        )

    def test_assigned_hardcoded_bytes_aes_key_is_detected_with_alias(self):
        source_code = '''
from Crypto.Cipher import AES as Cipher
key_material = b"0123456789abcdef"
cipher = Cipher.new(key_material, Cipher.MODE_EAX)
'''
        self.assert_cg009(
            source_code,
            [3],
            [["bytes literal", "key_material", "line 4"]],
        )

    def test_direct_aes_key_literals_are_detected_with_module_alias(self):
        source_code = '''
import Crypto.Cipher.AES as CipherModule
first = CipherModule.new("first hardcoded key", CipherModule.MODE_EAX)
second = CipherModule.new(
    key="second hardcoded key",
    mode=CipherModule.MODE_EAX,
)
'''
        self.assert_cg009(
            source_code,
    [3, 5],
            [
                ["string literal", "line 3"],
                ["string literal", "line 4"],
            ],
        )

    def test_simple_key_variable_alias_resolves_to_literal(self):
        source_code = '''
from Crypto.Cipher import AES
literal_key = b"0123456789abcdef"
key = literal_key
cipher = AES.new(key, AES.MODE_EAX)
'''
        self.assert_cg009(
            source_code,
            [3],
            [["bytes literal", "key", "line 5"]],
        )

    def test_unused_test_constants_and_ordinary_strings_are_not_flagged(self):
        source_code = '''
from Crypto.Cipher import AES
test_key = b"test-only constant"
label = "ordinary text"
cipher = AES.new(runtime_key, AES.MODE_EAX)
'''
        self.assertEqual(
            [
                finding
                for finding in scan_code(source_code)
                if finding.get("rule_id") == "CG009"
            ],
            [],
        )

    def test_password_literal_used_as_key_is_not_duplicated(self):
        source_code = '''
from Crypto.Cipher import AES
password = "hardcoded password"
cipher = AES.new(password, AES.MODE_EAX)
'''
        findings = scan_code(source_code)
        self.assertEqual(
            [finding.get("rule_id") for finding in findings],
            ["CG001"],
        )

    def test_hardcoded_cbc_ivs_support_aliases_and_both_argument_forms(self):
        source_code = '''
from Crypto.Cipher import AES as Cipher
fixed_iv = b"fixed cbc initialization vector"
first = Cipher.new(key, Cipher.MODE_CBC, iv=fixed_iv)
second = Cipher.new(key, Cipher.MODE_CBC, b"inline cbc iv")
first.encrypt(data1)
second.encrypt(data2)
'''
        self.assert_cg010(
            source_code,
            [3, 5],
            [
                ["bytes literal", "fixed_iv", "line 4"],
                ["bytes literal", "passed directly", "line 5"],
            ],
        )
        evidence = [
            finding["evidence"]
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG010"
        ]
        self.assertTrue(
            all(
                "fixed cbc initialization vector" not in item
                and "inline cbc iv" not in item
                for item in evidence
            )
        )

    def test_hardcoded_gcm_nonces_support_module_aliases_and_argument_forms(self):
        source_code = '''
import Crypto.Cipher.AES as CipherModule
fixed_nonce = "hardcoded nonce"
first = CipherModule.new(
    key=runtime_key,
    mode=CipherModule.MODE_GCM,
    nonce=fixed_nonce,
)
second = CipherModule.new(
    runtime_key,
    CipherModule.MODE_GCM,
    b"inline bytes nonce",
)
first.encrypt_and_digest(data1)
second.encrypt_and_digest(data2)
'''
        self.assert_cg010(
            source_code,
            [3, 12],
            [
                ["string literal", "fixed_nonce", "line 4"],
                ["bytes literal", "nonce", "line 9"],
            ],
        )
        evidence = [
            finding["evidence"]
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG010"
        ]
        self.assertTrue(
            all(
                "hardcoded nonce" not in item
                and "inline bytes nonce" not in item
                for item in evidence
            )
        )

    def test_dynamic_iv_and_nonce_values_are_not_flagged(self):
        source_code = '''
from Crypto.Cipher import AES as Cipher
from Crypto.Random import get_random_bytes
from secrets import token_bytes
iv = get_random_bytes(16)
nonce = token_bytes(12)
cbc = Cipher.new(key, Cipher.MODE_CBC, iv=iv)
gcm = Cipher.new(key, Cipher.MODE_GCM, nonce=nonce)
cbc.encrypt(data)
gcm.encrypt_and_digest(data)
'''
        self.assertEqual(
            [
                finding
                for finding in scan_code(source_code)
                if finding.get("rule_id") == "CG010"
            ],
            [],
        )

    def test_unused_constants_and_ordinary_strings_are_not_flagged(self):
        source_code = '''
from Crypto.Cipher import AES as Cipher
test_iv = b"unused test IV"
test_nonce = b"unused test nonce"
label = "ordinary string"
cbc = Cipher.new(key, Cipher.MODE_CBC, iv=runtime_iv)
gcm = Cipher.new(key, Cipher.MODE_GCM, nonce=runtime_nonce)
'''
        self.assertEqual(
            [
                finding
                for finding in scan_code(source_code)
                if finding.get("rule_id") == "CG010"
            ],
            [],
        )

    def test_cg002_hardcoded_iv_and_nonce_findings_suppress_cg010(self):
        source_code = '''
from Crypto.Cipher import AES
iv = b"fixed CBC IV"
nonce = b"fixed GCM nonce"
cbc = AES.new(key, AES.MODE_CBC, iv=iv)
cbc.encrypt(data1)
gcm = AES.new(key, AES.MODE_GCM, nonce=nonce)
gcm.encrypt_and_digest(data2)
'''
        findings = scan_code(source_code)
        cg002_findings = [
            finding
            for finding in findings
            if finding.get("rule_id") == "CG002"
        ]
        self.assertEqual(len(cg002_findings), 2)
        self.assertEqual(
            [
                finding["iv_details"]["status"]
                for finding in cg002_findings
                if "iv_details" in finding
            ],
            ["hardcoded_value"],
        )
        self.assertEqual(
            [
                finding["nonce_details"]["status"]
                for finding in cg002_findings
                if "nonce_details" in finding
            ],
            ["hardcoded_value"],
        )
        self.assertFalse(
            any(finding.get("rule_id") == "CG010" for finding in findings)
        )

    def test_decryption_only_initialization_is_not_flagged(self):
        source_code = '''
from Crypto.Cipher import AES
cipher = AES.new(key, AES.MODE_CBC, iv=b"fixed CBC IV")
plaintext = cipher.decrypt(ciphertext)
'''
        self.assertEqual(
            [
                finding
                for finding in scan_code(source_code)
                if finding.get("rule_id") == "CG010"
            ],
            [],
        )

    def test_key_alias_written_to_file_is_detected(self):
        source_code = '''
from Crypto.Cipher import AES as Cipher
key = load_key()
key_alias = key
cipher = Cipher.new(key, Cipher.MODE_EAX)
with open("debug.bin", "wb") as output:
    output.write(key_alias)
'''
        self.assert_cg011(
            source_code,
            [7],
            [["key", "file write", "line 7"]],
        )

    def test_literal_aes_key_written_to_file_is_detected_without_disclosure(self):
        source_code = '''
from Crypto.Cipher import AES
cipher = AES.new(b"sample-key-material", AES.MODE_EAX)
with open("debug.bin", "wb") as output:
    output.write(b"sample-key-material")
'''
        findings = [
            finding
            for finding in scan_code(source_code)
            if finding.get("rule_id") == "CG011"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].get("line"), 5)
        self.assertIn("file write", findings[0].get("evidence", ""))
        self.assertNotIn(
            "sample-key-material",
            findings[0].get("evidence", ""),
        )

    def test_key_logged_through_import_alias_is_detected(self):
        source_code = '''
from Crypto.Cipher import AES
from logging import warning as warn
api_key = load_api_key()
cipher = AES.new(api_key, AES.MODE_EAX)
warn("key=%s", api_key)
'''
        self.assert_cg011(
            source_code,
            [6],
            [["api_key", "logging", "line 6"]],
        )

    def test_key_serialization_is_detected_once_for_nested_file_write(self):
        source_code = '''
from Crypto.Cipher import AES
import pickle
secret_key = load_secret_key()
cipher = AES.new(secret_key, AES.MODE_EAX)
with open("payload.bin", "wb") as output:
    output.write(pickle.dumps(secret_key))
'''
        self.assert_cg011(
            source_code,
            [7],
            [["secret_key", "file write", "line 7"]],
        )

    def test_key_stored_in_config_object_and_written_is_detected(self):
        source_code = '''
from Crypto.Cipher import AES
from configparser import ConfigParser
encryption_key = load_key()
cipher = AES.new(encryption_key, AES.MODE_EAX)
config = ConfigParser()
config["crypto"] = {}
config["crypto"]["aes_key"] = encryption_key
with open("settings.ini", "w") as output:
    config.write(output)
'''
        self.assert_cg011(
            source_code,
            [10],
            [["encryption_key", "file write", "line 10"]],
        )

    def test_environment_and_secret_manager_retrieval_are_not_sinks(self):
        source_code = '''
import os
from Crypto.Cipher import AES
key = os.environ.get("AES_KEY")
aes_key = secrets_manager.get_secret("AES_KEY")
first = AES.new(key, AES.MODE_EAX)
second = AES.new(aes_key, AES.MODE_EAX)
'''
        self.assertEqual(
            [
                finding
                for finding in scan_code(source_code)
                if finding.get("rule_id") == "CG011"
            ],
            [],
        )

    def test_unrelated_data_and_unused_test_constants_are_not_exposed_keys(self):
        source_code = '''
import logging
import pickle
test_key = b"test-only constant"
label = "ordinary text"
key = "dictionary key"
with open("output.txt", "w") as output:
    output.write(label)
logging.info(label)
pickle.dumps(label)
'''
        self.assertEqual(
            [
                finding
                for finding in scan_code(source_code)
                if finding.get("rule_id") == "CG011"
            ],
            [],
        )

    def test_cg012_detects_short_static_aes_keys_only(self):
        source_code = r'''
from Crypto.Cipher import AES as Cipher
short_key = "short"
key_alias = short_key
first = Cipher.new(key_alias, Cipher.MODE_EAX)
second = Cipher.new("123456789012345", Cipher.MODE_EAX)
unicode_key = "\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9"
third = Cipher.new(unicode_key, Cipher.MODE_EAX)
fourth = Cipher.new(key=b"short", mode=Cipher.MODE_EAX)
'''
        self.assert_cg012(
            source_code,
            [5, 6, 9],
            [
                ["AES key", "5 bytes", "16, 24, or 32 bytes"],
                ["AES key", "15 bytes", "16, 24, or 32 bytes"],
                ["AES key", "5 bytes", "16, 24, or 32 bytes"],
            ],
        )
        for finding in scan_code(source_code):
            if finding.get("rule_id") == "CG012":
                self.assertNotIn("short", finding.get("evidence", ""))
                self.assertNotIn("123456789012345", finding.get("evidence", ""))

    def test_cg012_accepts_supported_aes_key_lengths(self):
        source_code = '''
from Crypto.Cipher import AES
first = AES.new(b"0123456789abcdef", AES.MODE_EAX)
second = AES.new("0123456789abcdefghijklmn", AES.MODE_EAX)
third = AES.new(b"0123456789abcdefghijklmnopqrstuv", AES.MODE_EAX)
dynamic_key = load_key()
fourth = AES.new(dynamic_key, AES.MODE_EAX)
fifth = AES.new(load_key(), AES.MODE_EAX)
'''
        self.assert_cg012(source_code, [], [])

    def test_cg012_detects_small_rsa_sizes_through_supported_apis(self):
        source_code = '''
from Crypto.PublicKey import RSA as PyCryptoRSA
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as build_rsa
first = PyCryptoRSA.generate(1024)
second = PyCryptoRSA.generate(bits=512)
bits = 1024
third = build_rsa(65537, bits)
fourth = build_rsa(public_exponent=65537, key_size=1024)
'''
        self.assert_cg012(
            source_code,
            [4, 5, 7, 8],
            [
                ["RSA generation", "1024 bits", "2048 bits"],
                ["RSA generation", "512 bits", "2048 bits"],
                ["RSA generation", "1024 bits", "2048 bits"],
                ["RSA generation", "1024 bits", "2048 bits"],
            ],
        )

    def test_cg012_ignores_valid_dynamic_and_unrelated_rsa_values(self):
        source_code = '''
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
bits = 3072
first = RSA.generate(2048)
second = RSA.generate(bits)
third = generate_private_key(65537, 2048)
fourth = generate_private_key(public_exponent=65537, key_size=bits)
dynamic = RSA.generate(configured_key_size)
unrelated = 1024
label = "RSA key_size=512"
'''
        self.assert_cg012(source_code, [], [])

    def test_cg012_detects_only_recognized_weak_ecc_curves(self):
        source_code = '''
from Crypto.PublicKey import ECC as CryptoECC
from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec
from cryptography.hazmat.primitives.asymmetric.ec import SECP192R1 as OldCurve
first = CryptoECC.generate(curve="P-192")
second = crypto_ec.generate_private_key(OldCurve())
third = CryptoECC.generate(curve="secp192r1")
supported_crypto = CryptoECC.generate(curve="P-256")
supported_cryptography = crypto_ec.generate_private_key(crypto_ec.SECP256R1())
'''
        self.assert_cg012(
            source_code,
            [5, 6, 7],
            [
                ["weak curve", "P-192"],
                ["weak curve", "secp192r1"],
                ["weak curve", "secp192r1"],
            ],
        )

    def test_cg012_ignores_dynamic_ecc_curves_and_unrelated_strings(self):
        source_code = '''
from Crypto.PublicKey import ECC
from cryptography.hazmat.primitives.asymmetric import ec
selected_curve = load_curve()
first = ECC.generate(curve=selected_curve)
second = ec.generate_private_key(selected_curve)
unrelated = "P-192"
'''
        self.assert_cg012(source_code, [], [])

    def test_cg012_does_not_duplicate_cg008_randomness_findings(self):
        source_code = '''
import random as rng
from Crypto.Cipher import AES
key = rng.randint(0, 255)
cipher = AES.new(key, AES.MODE_EAX)
'''
        findings = scan_code(source_code)
        self.assertEqual(
            [
                finding.get("line")
                for finding in findings
                if finding.get("rule_id") == "CG008"
            ],
            [4],
        )
        self.assertEqual(
            [
                finding
                for finding in findings
                if finding.get("rule_id") == "CG012"
            ],
            [],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
