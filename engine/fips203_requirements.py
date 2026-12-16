"""Structured catalogue of FIPS 203 ML-KEM requirements.

This data is independent of source scanning and does not assert compliance.
"""

from copy import deepcopy


SOURCE_PUBLICATION = (
    "NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism "
    "Standard, final publication, August 13, 2024"
)

ERRATA_STATUS = (
    "Errata status: NIST publication page lists potential updates; the checked workbook "
    "contains potential corrections for Appendix A and Section 5.3. "
    "These corrections are not official changes and introduce no new "
    "technical requirements."
)

APPLICABILITY_VALUES = frozenset({
    "all_parameter_sets",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "KeyGen",
    "Encaps",
    "Decaps",
    "K-PKE",
    "Sampling",
    "Randomness",
    "HashXOF",
    "PolynomialNTT",
    "KeyCiphertextValidation",
    "SharedSecret",
})

DETECTABILITY_VALUES = frozenset({
    "detectable",
    "partially detectable",
    "not statically verifiable",
})


_CATALOGUE = (
    {
        "id": "F203-PSET-001",
        "reference": "FIPS 203, Section 7.1 (Key Generation); Section 7.2 (Encapsulation); Section 7.3 (Decapsulation); Section 8 (Parameter Sets)",
        "title": "Supported ML-KEM parameter sets",
        "description": "FIPS 203 specifies three approved parameter sets: ML-KEM-512, ML-KEM-768, and ML-KEM-1024. Sections 7.1, 7.2, and 7.3 use the selected set for KeyGen, Encaps, and Decaps, respectively; Section 8 specifies the sets and their parameter values.",
        "normative_requirement": "An implementation shall use one of the parameter sets specified in Section 8 and use the same selected parameter set consistently for KeyGen, Encaps, and Decaps.",
        "applicable_operation": "all_parameter_sets",
        "applicability_conditions": "When selecting or implementing an ML-KEM parameter set.",
        "expected_source_evidence": "Named parameter-set identifier or API class/function and associated parameter configuration.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Source inspection can recognize named parameter sets, but may not establish correct parameter-specific constants or a standards-conforming implementation.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-PSET-512",
        "reference": "FIPS 203, Section 8 (Parameter Sets)",
        "title": "ML-KEM-512 parameter-set applicability",
        "description": "ML-KEM-512 is an approved parameter set with a minimum security strength of 128 bits.",
        "normative_requirement": "When ML-KEM-512 is selected, use its specified parameter-set values and algorithm inputs.",
        "applicable_operation": "ML-KEM-512",
        "applicability_conditions": "Only when source identifies or configures ML-KEM-512.",
        "expected_source_evidence": "ML-KEM-512 name, alias, or parameter-set-specific API.",
        "static_analysis_detectability": "detectable",
        "assessment_limitations": "Name recognition does not verify parameter constants or arithmetic.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-PSET-768",
        "reference": "FIPS 203, Section 8 (Parameter Sets)",
        "title": "ML-KEM-768 parameter-set applicability",
        "description": "ML-KEM-768 is an approved parameter set with a minimum security strength of 192 bits.",
        "normative_requirement": "When ML-KEM-768 is selected, use its specified parameter-set values and algorithm inputs.",
        "applicable_operation": "ML-KEM-768",
        "applicability_conditions": "Only when source identifies or configures ML-KEM-768.",
        "expected_source_evidence": "ML-KEM-768 name, alias, or parameter-set-specific API.",
        "static_analysis_detectability": "detectable",
        "assessment_limitations": "Name recognition does not verify parameter constants or arithmetic.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-PSET-1024",
        "reference": "FIPS 203, Section 8 (Parameter Sets)",
        "title": "ML-KEM-1024 parameter-set applicability",
        "description": "ML-KEM-1024 is an approved parameter set with a minimum security strength of 256 bits.",
        "normative_requirement": "When ML-KEM-1024 is selected, use its specified parameter-set values and algorithm inputs.",
        "applicable_operation": "ML-KEM-1024",
        "applicability_conditions": "Only when source identifies or configures ML-KEM-1024.",
        "expected_source_evidence": "ML-KEM-1024 name, alias, or parameter-set-specific API.",
        "static_analysis_detectability": "detectable",
        "assessment_limitations": "Name recognition does not verify parameter constants or arithmetic.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-KG-001",
        "reference": "FIPS 203, Section 7.1 (ML-KEM Key Generation)",
        "title": "ML-KEM key-generation inputs",
        "description": "ML-KEM.KeyGen generates an encapsulation key and decapsulation key from standard-specified randomness inputs.",
        "normative_requirement": "The key-generation procedure shall use the randomness and internal K-PKE key-generation process specified by FIPS 203.",
        "applicable_operation": "KeyGen",
        "applicability_conditions": "When an ML-KEM key-generation API or implementation is present.",
        "expected_source_evidence": "KeyGen call, key-pair return values, randomness input, or internal key-generation invocation.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Static analysis can recognize calls but cannot reliably prove secure entropy generation or implementation correctness.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-KG-002",
        "reference": "FIPS 203, Section 7.1 (ML-KEM Key Generation)",
        "title": "Encapsulation and decapsulation key outputs",
        "description": "The key-generation procedure outputs an encapsulation key and a decapsulation key.",
        "normative_requirement": "Key generation shall produce the encapsulation key and decapsulation key required by the selected parameter set.",
        "applicable_operation": "KeyGen",
        "applicability_conditions": "When an ML-KEM key pair is generated or represented in source.",
        "expected_source_evidence": "Public/encapsulation-key assignment and private/decapsulation-key assignment or return tuple.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Variable naming and tuple structure may be ambiguous; runtime key use cannot be proven statically.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-ENC-001",
        "reference": "FIPS 203, Section 7.2 (ML-KEM Encapsulation)",
        "title": "ML-KEM encapsulation input and outputs",
        "description": "ML-KEM.Encaps accepts an encapsulation key and produces a ciphertext and shared secret.",
        "normative_requirement": "Encapsulation shall use the specified encapsulation procedure and return both the ciphertext and the shared secret.",
        "applicable_operation": "Encaps",
        "applicability_conditions": "When an ML-KEM encapsulation API or implementation is present.",
        "expected_source_evidence": "Encaps call with an encapsulation key and ciphertext/shared-secret outputs.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "API shape may vary; source inspection cannot verify cryptographic execution or key validity.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-ENC-002",
        "reference": "FIPS 203, Section 7.2 (ML-KEM Encapsulation)",
        "title": "Encapsulation randomness derivation",
        "description": "Encapsulation uses standard-specified randomness and derived values to produce a ciphertext and shared secret.",
        "normative_requirement": "Encapsulation shall use the randomness, hashing, and internal K-PKE encryption operations specified by FIPS 203.",
        "applicable_operation": "Encaps",
        "applicability_conditions": "When source implements or invokes ML-KEM encapsulation.",
        "expected_source_evidence": "Randomness sampling, hash expansion, encapsulation-key input, or K-PKE.Encrypt invocation.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Library internals and dynamically supplied implementations are often not observable.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-DEC-001",
        "reference": "FIPS 203, Section 7.3 (ML-KEM Decapsulation)",
        "title": "ML-KEM decapsulation input and output",
        "description": "ML-KEM.Decaps accepts a decapsulation key and ciphertext and produces a shared secret.",
        "normative_requirement": "Decapsulation shall use the specified decapsulation procedure for the selected parameter set.",
        "applicable_operation": "Decaps",
        "applicability_conditions": "When an ML-KEM decapsulation API or implementation is present.",
        "expected_source_evidence": "Decaps call with a decapsulation key and ciphertext.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "API shape and ciphertext provenance may be ambiguous from source alone.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-DEC-002",
        "reference": "FIPS 203, Section 7.3 (ML-KEM Decapsulation)",
        "title": "Decapsulation re-encryption check",
        "description": "The decapsulation procedure includes checking the decrypted ciphertext by re-encryption and comparison.",
        "normative_requirement": "Decapsulation shall perform the specified re-encryption and ciphertext comparison before returning a result.",
        "applicable_operation": "Decaps",
        "applicability_conditions": "When source implements or invokes ML-KEM decapsulation.",
        "expected_source_evidence": "PKE decryption, re-encryption, ciphertext encoding comparison, and conditional result selection.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Library implementations may hide the check; static control-flow recovery can be incomplete.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-DEC-003",
        "reference": "FIPS 203, Section 7.3 (ML-KEM Decapsulation)",
        "title": "Implicit rejection behavior",
        "description": "A malformed or inconsistent ciphertext shall be handled by the decapsulation procedure's specified implicit-rejection behavior.",
        "normative_requirement": "For an invalid ciphertext, decapsulation shall use the specified implicit-rejection result instead of exposing a PKE decryption failure.",
        "applicable_operation": "Decaps",
        "applicability_conditions": "When invalid or externally supplied ciphertexts can reach ML-KEM decapsulation.",
        "expected_source_evidence": "Ciphertext comparison failure branch, pseudorandom rejection shared secret, or library verifier call.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Calling a conforming library may hide invalid-ciphertext handling; custom implementations require detailed control-flow analysis.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-KPKE-001",
        "reference": "FIPS 203, Section 5.1 (K-PKE Key Generation)",
        "title": "Internal K-PKE key generation",
        "description": "The internal K-PKE component has a key-generation operation used by ML-KEM key generation.",
        "normative_requirement": "K-PKE key generation shall use the specified matrix generation, sampling, NTT, and key-encoding operations.",
        "applicable_operation": "K-PKE",
        "applicability_conditions": "Only for implementations or libraries exposing internal K-PKE operations.",
        "expected_source_evidence": "K-PKE key-generation function, public/private polynomial data, NTT operations, or seeded matrix sampling.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Most applications call a library and do not contain internal K-PKE implementation.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-KPKE-002",
        "reference": "FIPS 203, Section 5.2 (K-PKE Encryption)",
        "title": "Internal K-PKE encryption",
        "description": "The internal K-PKE encryption operation produces a PKE ciphertext used within ML-KEM encapsulation.",
        "normative_requirement": "K-PKE encryption shall use the selected parameter-set values and specified sampling, NTT, arithmetic, and encoding operations.",
        "applicable_operation": "K-PKE",
        "applicability_conditions": "Only for implementations or libraries exposing internal K-PKE encryption.",
        "expected_source_evidence": "K-PKE encrypt function, encryption randomness, polynomial operations, and ciphertext encoding.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Internal primitives are not generally exposed by application APIs and are difficult to verify fully.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-KPKE-003",
        "reference": "FIPS 203, Section 5.3 (K-PKE Decryption)",
        "title": "Internal K-PKE decryption",
        "description": "The internal K-PKE decryption operation recovers the PKE plaintext used within ML-KEM decapsulation.",
        "normative_requirement": "K-PKE decryption shall use the specified parameter-set values and polynomial/NTT operations.",
        "applicable_operation": "K-PKE",
        "applicability_conditions": "Only for implementations or libraries exposing internal K-PKE decryption.",
        "expected_source_evidence": "K-PKE decrypt function, ciphertext decoding, polynomial arithmetic, and plaintext output.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Internal primitives are usually library-internal and cannot be proven by application-level source inspection.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-VAL-001",
        "reference": "FIPS 203, Section 4.2 (General Algorithms); Section 7.3 (ML-KEM Decapsulation)",
        "title": "Key and ciphertext validation",
        "description": "ML-KEM operations depend on correctly encoded keys and ciphertexts of the selected parameter set.",
        "normative_requirement": "Implementations shall handle key and ciphertext encodings as specified and shall apply the decapsulation validation/re-encryption procedure.",
        "applicable_operation": "KeyCiphertextValidation",
        "applicability_conditions": "When source accepts, parses, encodes, or decodes ML-KEM keys or ciphertexts.",
        "expected_source_evidence": "Length checks, encoding/decoding calls, format validation, or ciphertext comparison.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Format and semantic validity can require runtime values and library behavior that source cannot establish.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-RNG-001",
        "reference": "FIPS 203, Section 3.3 (Randomness); Section 6.1 (Internal Algorithms); Section 7.1 (Key Generation); Section 7.2 (Encapsulation); Section 8 (Parameter Sets)",
        "title": "Random inputs for key generation and encapsulation",
        "description": "FIPS 203 requires ML-KEM random inputs to be generated by the cryptographic module using an approved random bit generator (RBG). The standard references SP 800-90A, SP 800-90B, and SP 800-90C for related RBG and entropy-source requirements; these external standards are distinct from FIPS 203. The minimum RBG security strength is 128 bits for ML-KEM-512, 192 bits for ML-KEM-768, and 256 bits for ML-KEM-1024.",
        "normative_requirement": "The random values required by ML-KEM.KeyGen and ML-KEM.Encaps shall be generated by the cryptographic module using an approved RBG that provides at least the minimum security strength for the selected parameter set: 128 bits for ML-KEM-512, 192 bits for ML-KEM-768, and 256 bits for ML-KEM-1024. FIPS 203 references SP 800-90A, SP 800-90B, and SP 800-90C for related RBG and entropy-source requirements.",
        "applicable_operation": "Randomness",
        "applicability_conditions": "When source explicitly supplies, derives, or otherwise exposes an algorithmic random input to ML-KEM key generation or encapsulation.",
        "expected_source_evidence": "Visible random-input arguments, statically recognized source APIs, traceable aliases and assignments, and statically identifiable parameter-set context where available.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Static analysis cannot establish that an RBG is approved or validated, its runtime entropy quality, the cryptographic-module boundary, or FIPS 203 conformance. It cannot verify the strength of a dynamically selected parameter set or runtime-generated randomness. SP 800-90A, SP 800-90B, and SP 800-90C are external referenced standards, not additional FIPS 203 requirements in this catalogue.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-HASH-001",
        "reference": "FIPS 203, Section 4.1 (Cryptographic Functions); Section 4.2 (General Algorithms)",
        "title": "SHA-3 and SHAKE cryptographic functions",
        "description": "FIPS 203 uses specified SHA-3 and SHAKE primitives for hashing and pseudorandom derivation.",
        "normative_requirement": "FIPS 203 defines SHA3-256 and SHA3-512 as fixed-length hash functions and SHAKE128 and SHAKE256 as extendable-output functions, with invocation conventions specified in Sections 4.1 and 4.2.",
        "applicable_operation": "HashXOF",
        "applicability_conditions": "When source implements or identifies a FIPS 203 hash or XOF operation.",
        "expected_source_evidence": "Recognized SHA3-256, SHA3-512, SHAKE128, or SHAKE256 API calls and, for SHAKE, output-length arguments.",
        "static_analysis_detectability": "detectable",
        "assessment_limitations": "Recognizing an API does not verify domain separation, input encoding, output length correctness, API-specific length units, or all internal call contexts.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-SAMPLE-001",
        "reference": "FIPS 203, Section 4.2 (General Algorithms); Section 5 (K-PKE Component Scheme)",
        "title": "Polynomial sampling",
        "description": "Internal K-PKE operations use standard-specified sampling procedures over polynomial representations.",
        "normative_requirement": "Polynomial and noise sampling shall follow the selected parameter set and auxiliary sampling procedures.",
        "applicable_operation": "Sampling",
        "applicability_conditions": "Only for implementations or libraries exposing K-PKE sampling internals.",
        "expected_source_evidence": "Sampling function calls, seed/XOF inputs, coefficient generation, or parameter-set-specific bounds.",
        "static_analysis_detectability": "not statically verifiable",
        "assessment_limitations": "Sampling correctness and distribution tests require implementation or runtime analysis beyond static source inspection.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
    {
        "id": "F203-NTT-001",
        "reference": "FIPS 203, Section 2.4.5 (Arithmetic With Polynomials and NTT Representations); Section 4.3.1 (Multiplication in the NTT Domain); Appendix A",
        "title": "Polynomial and NTT-related operations",
        "description": "ML-KEM implementations use specified polynomial arithmetic and number-theoretic transform conventions.",
        "normative_requirement": "Polynomial and NTT implementations shall use the specified ring, coefficients, transforms, and parameter-set conventions.",
        "applicable_operation": "PolynomialNTT",
        "applicability_conditions": "Only for source that implements internal polynomial or NTT operations.",
        "expected_source_evidence": "NTT/INVNTT calls, polynomial multiplication, ring arithmetic, or zeta-table use.",
        "static_analysis_detectability": "not statically verifiable",
        "assessment_limitations": "Correct transforms, constant tables, and edge cases cannot be established reliably from basic source recognition.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": (
            ERRATA_STATUS
            + " Potential Appendix A correction concerns zeta-table entry "
            "indexing and Algorithm 9/10 context."
        ),
    },
    {
        "id": "F203-SS-001",
        "reference": "FIPS 203, Section 7.2 (Encapsulation); Section 7.3 (Decapsulation)",
        "title": "Shared-secret derivation and output",
        "description": "Encapsulation and decapsulation produce the shared secret required for subsequent cryptographic use.",
        "normative_requirement": "Encapsulation and decapsulation shall produce the shared secret specified by FIPS 203.",
        "applicable_operation": "SharedSecret",
        "applicability_conditions": "When source uses ML-KEM encapsulation or decapsulation outputs.",
        "expected_source_evidence": "Shared-secret return or assignment from Encaps/Decaps and downstream API use.",
        "static_analysis_detectability": "partially detectable",
        "assessment_limitations": "Static analysis may identify variable flow but cannot prove secret derivation correctness or downstream key separation.",
        "source_publication": SOURCE_PUBLICATION,
        "errata_status": ERRATA_STATUS,
    },
)


FIPS203_REQUIREMENTS = tuple(deepcopy(_CATALOGUE))


def get_fips203_requirements():
    """Return a deterministic copy of the complete requirement catalogue."""
    return deepcopy(FIPS203_REQUIREMENTS)


def get_requirement(requirement_id):
    """Return a copy of one requirement entry, or None if it is unknown."""
    for requirement in FIPS203_REQUIREMENTS:
        if requirement["id"] == requirement_id:
            return deepcopy(requirement)
    return None
