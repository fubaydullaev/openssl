# Candidate Ozmst profile evidence checks

This shared tool does not install a national parameter table or register a
production OID. It inspects local public DER/PEM certificate and CSR metadata
and compares it to an explicitly provided candidate profile. No private keys,
certificate subject values, public-key bytes or signature bytes are printed.
The checker does not contact the network or verify signatures or trust chains.

Run the synthetic tests:

    python -B contrib/ozmst-profile/test_profile_evidence.py

Inspect a public PKCS#10 or X.509 sample (choose its actual type):

    python -B contrib/ozmst-profile/profile_evidence.py --kind csr --sample sample.csr
    python -B contrib/ozmst-profile/profile_evidence.py --kind certificate --sample sample.cer

Provide `--profile path/to/profile.json` to check explicitly supplied numerical
parameters and, optionally, compare the sample's encoding. The file must
contain `source` (authority, document, reference strings), `curve` (oid, p,
a, b, q, gx, gy unsigned hex strings, h integer), `hash` (oid, sbox_hex:
128 explicit K1..K8 bytes), optionally `cipher` with the same fields,
`signature_profile_oid`, and `pki` with separate `public_key` and `signature`
entries. Each PKI entry specifies `oid`, `parameter_der` (complete lowercase
hex DER, or JSON null for absent), `encoding` (raw, octet_string, or
der_integer_pair), and either exact `payload_bytes` or maximum
`integer_bytes` for the pair. All identifiers must be specified explicitly.

The checker exercises the previously implemented numerical domain bounds
(256-bit field, 255/256-bit order, cofactor 1..4), probable-prime, generator and
subgroup checks, substitution byte range, and exact sample OID/parameter
DER and public-key/signature payload shape. It reports possible octet-string
and integer-pair shapes without inferring which one an issuer intends.
These checks do not verify authority, security, certificate signatures,
private-key encoding or production-profile approval. The test profile is
synthetic and its illustrative OID association must never be used as a
production mapping.

## Outstanding authoritative data

The published OID names give identifiers, not the underlying numerical curve
or S-box definitions. We still need the authoritative tables and binding
rules for A/B/C/D and XchA/B/C, hash test/A, cipher test/A, and combined
signature test/A/B/C/D; the exact DER AlgorithmIdentifier, SPKI, PKCS#8,
signature and CMS encodings; and public issuer test specimens with expected
verification results. The 128-bit hash text describes 16-byte message
blocks, two 32-byte trailers and two trailer blocks. It requires clarification
of the actual serialized trailer sequence, checksum modulus and byte order.
The explicit-trailer adapter in the crypto forks accepts a caller-selected
32- or 64-byte byte sequence and does not assign a production interpretation.

Sources checked on 2026-12-21 include the locally retained standard text, the
[2026 research paper](https://al-fargoniy.uz/index.php/journal/article/view/1399)
and the [official E-IMZO documents page](https://e-imzo.soliq.uz/documents/).
None of these observations establishes a complete authoritative profile.
The supplied standards PDFs and CNG code are excluded.

## Published research interpretation of 128-bit framing

Orif Allanov's 2026 cryptanalysis of Ozmst 285:2024 algorithm 1 (pp. 259–260)
describes two trailer blocks, checksum reduction modulo the block width,
big-endian length encoding and initialization from the first block. This
supports studying a two-trailer 128-bit interpretation alongside the
literal 256-bit trailer widths in the standard text. The paper also reports
cryptanalytic concerns about the 128-bit mode.

The research-only helper emits a 32-byte trailer: 16-byte bit length followed
by 16-byte checksum. It counts the original message length, zero fills a
partial final block, and reduces the checksum modulo 2^128. The caller
explicitly chooses the checksum byte order for both block interpretation
and serialization; the reviewed research does not settle this detail.

    python -B contrib/ozmst-profile/framing128.py message.bin --checksum-byte-order big
    python -B contrib/ozmst-profile/test_framing128.py

The result can be supplied to existing explicitly framed crypto adapters.
The cases are independent serialization tests, not official known-answer
vectors. The helper selects no default production profile and makes no
claim of deployment security or authoritative OID binding.

Source: https://al-fargoniy.uz/index.php/journal/article/view/1399

## Public GOST reference comparison

RFC 4357 sections 11.1, 11.2 and 11.4 publish GOST reference parameters
under the original Russian OIDs. The numerical catalog contains six curve
identifiers (including exchange aliases), two digest S-boxes and five
cipher S-boxes. S-box nibbles are unpacked and transposed into K1..K8 row
order, and the curve cofactor is inferred from the Hasse interval and q.
Exact numerical matches can be compared against any explicitly supplied
candidate profile. An equal value does not establish an Ozmst OID binding.

    python -B contrib/ozmst-profile/reference_compare.py --profile candidate.json
    python -B contrib/ozmst-profile/reference_compare.py --sample sample.cer --kind certificate
    python -B contrib/ozmst-profile/test_reference_compare.py

The certificate shape check compares the RFC 4491 structural convention,
including an encapsulated 64-octet public key, two parameter OIDs, a raw
64-octet signature, and omitted signature parameters. It does not infer
coordinate or scalar byte order from lengths. The public RFC 4491 section
4.2 example certificate uses its original GOST OIDs and has a verified
self-signature with little-endian x||y, big-endian s||r and a little-endian
digest integer. The test fixture's TBSCertificate digest was computed
with the explicit RFC 4357 CryptoPro hash table using the independent
libsodium digest implementation. The Python arithmetic checks the fixture
and rejects two altered inputs. No certificate trust-chain validation or
national-profile assignment is implied.

Sources: https://www.rfc-editor.org/rfc/rfc4357 and
https://www.rfc-editor.org/rfc/rfc4491#section-4.2.

Independent native checks exercised all six original RFC curve identifiers
with the three private scalars 1, 2 and q-1 and six boundary digest values:
108 generated signatures verified and 108 zero-signature inputs rejected.
The same companion verified the public RFC 4491 signature after explicit
byte-order conversion, and the public Annex C test-table fixture exactly
matches RFC 4357 digest TestParamSet. These are scoped reference checks. The five RFC cipher tables each passed 16 direct-reference block comparisons and decryption round trips (80 each).

## Public specimen candidate search and legacy E-IMZO evidence

The public ImzoKit SDK's legacy mobile hash vectors identify the CryptoPro
digest table. Independently hashing its published eleven byte-input tests with
our native explicit-table implementation matched ten with RFC 4357 digest
OID 1.2.643.2.2.30.1; the test table 1.2.643.2.2.30.0 matched none. The
empty-message case differed: the current explicit-table implementation
absorbs an extra zero block, while the public SDK expects the conventional
two-trailer empty digest. This is a legacy compatibility observation; it
does not identify a production Ozmst 285:2024 parameter OID. Existing
explicit-table API behavior has been preserved.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

For a public DER CSR or self-issued X.509 certificate, the candidate search
uses the supplied Ozmst-enabled libsodium library to hash the actual signed
DER using both RFC 4357 digest tables. It enumerates the four distinct
reference curves (retaining the aliases), raw or OCTET STRING key
encodings, coordinate order and byte order, raw or DER pair signature
encodings, scalar order and digest integer byte order. It accepts matches
only after curve/subgroup validation and signature verification.

    python -B contrib/ozmst-profile/candidate_pki_search.py --sample public.csr --kind csr --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_candidate_pki_search.py

The synthetic CSR has explicitly invented national OID associations for
testing and contains no real subject identity. Its digests were calculated
using the native explicit-table hash implementation. No private key,
subject attributes, public key values or signature bytes from an input
specimen are printed. A match is evidence about that specimen and the
finite reference catalog; no match may mean the specimen uses another
curve, table, encoding or algorithm. Certificate chain trust and national
production assignments are outside this search.

Public E-IMZO download and documentation pages and the government-issued
certificate registry law were reviewed. No publicly downloadable,
independently authenticated Ozmst 2024 DER specimen or numeric production
crosswalk was established by that search. Existing standards PDFs are
local and are excluded from the published test artifacts.

Reproduce the legacy vector comparison using the pinned public JSON linked
above (download it separately):

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll

The synthetic CSR and RFC 4491 public certificate each produced a single
verified candidate combination in a full-message native digest run:
CryptoPro-A/XchA alias pair, CryptoPro digest table, wrapped little-endian
x||y public key, raw big-endian s||r signature, little-endian digest integer.
Only the RFC sample has an independently published GOST encoding.

## Explicit legacy empty-message compatibility

The five crypto implementations expose an explicit two-trailer empty-input
choice. Existing explicit-table constructors/functions and test registrations
retain the extra zero message block for an empty input; all other input
lengths produce identical outputs under the two choices.

- GOST OpenSSL provider: supply uint `ozmst-empty-block=0` with the explicit
  digest initialization parameters, along with the caller's S-box.
- Bouncy Castle Java: `new OZMST285Algorithm2Digest(sBox, false)`.
- Bouncy Castle C#: `new OzMSt285Algorithm2Digest(sBox, false)`.
- Botan: `OZMST285_Alg2_Explicit(sbox, false)` (internal explicit prototype).
- libsodium: `crypto_hash_ozmst285_alg2_ex(..., 0)` or
  `crypto_hash_ozmst285_alg2_final_ex(..., 0)`; the original API retains mode 1.

The Java and C# choice is immutable per digest instance, copied when
creating a copy and retained by reset. Botan new-object and copy operations
preserve the mode. The EVP setting is copied with the context and may be
selected during explicit initialization. The libsodium streaming mode is
selected at finalization without changing the state structure.

The public legacy E-IMZO vector comparison can now be run with the
explicit native option:

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll --legacy-empty

The explicit CryptoPro table matches all eleven public legacy examples
with mode 0. Mode 1 retains its earlier empty digest and matches ten.
This interoperability choice does not bind the national 2024 hash OID;
the caller must continue to supply an explicit table.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

Additional production research (2026-12-22): Presidential resolution PQ-293,
Appendix 2 topic 7, schedules research and implementation of asymmetric
parameter-generation algorithms through 2028. The 2026 Xayitov/Isakov paper
reports research curve construction under Ozmst 286 requirements. These
materials contain no official association of specific national production
curve OIDs with numerical parameters. The public legacy digest evidence
also does not establish the 2024 S-box assignments.

Sources: https://lex.uz/docs/-7067656 and
https://spaceknowladge.com/index.php/JOISR/article/download/6420/6653/12013

## TC26 reference expansion and cross-library interoperability

The extended catalog adds the 256-bit TC26 A curve from RFC 7836 Appendix
A.2 (cofactor four) and the original TC26 B/C/D OIDs from RFC 9215
Appendix C, whose numerical domains equal CryptoPro A/B/C respectively.
The base RFC 4357 catalog remains available separately. The public
specimen scanner now searches five distinct numerical domains under ten
original reference identifiers, preserving aliases. The profile comparator
reports TC26 numerical matches separately. No national Ozmst alias is
assigned. The 2024 national production bindings remain unverified.

The test-only `tc26-cases.vec` contains 36 cases across TC26 A–D with
three deliberately public scalar values and three digest boundary values.
`tc26-signatures.vec` contains 180 generated signatures from the five
independent OpenSSL, Botan, Java, C# and libsodium implementations. The
actual backends completed 900 verification operations and 3,600 invalid
scalar rejections. The standalone Python test independently verifies all
180 signatures and checks the case and participant inventory.

    python -B contrib/ozmst-profile/test_tc26_reference.py
    python -B contrib/ozmst-profile/test_tc26_signature_exchange.py

The public legacy digest corpus `legacy-hash-interop.vec` encodes the
eleven pinned ImzoKit inputs as exact bytes or a deterministic 100,000-byte
pattern. The five actual backends passed all eleven in both compatibility
modes (110 checks). Language-specific runners are included in their
respective crypto forks, with the shared native Python runner available
in every fork. The original-policy empty digest is intentionally
different; all nonempty outputs coincide.

    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll

The C/C++ and managed runners need the Ozmst-enabled provider or the
appropriate fork build. They take the shared vector file as their first
argument. The signature exchange uses public synthetic scalars and
previously verified scoped native/managed backend builds; this evidence
does not establish full upstream test-suite coverage or PKI trust.

Sources: https://www.rfc-editor.org/rfc/rfc7836#appendix-A.2
and https://www.rfc-editor.org/rfc/rfc9215#appendix-C.

## Synthetic PKI signature exchange

The public test corpus contains 180 complete objects produced from 36
synthetic TBS/content inputs with five real signature backends: 60
PKCS#10 CSRs, 80 X.509 certificates (issuer and leaf pairs), and 40
attached CMS SignedData objects with an external signer certificate.
This exercises issuer-key verification, CMS issuer-and-serial binding
and both raw and OCTET STRING public-key encapsulation. Every profile
contains an explicitly selected TC26 reference curve and CryptoPro
digest table. The national OIDs used in these fixtures are deliberately
test-only associations; they must not be used as production mappings.

The narrow explicit verifier checks exact algorithm identifiers,
signed DER/content, signer subgroup membership and signature arithmetic.
It supports direct attached CMS id-data with one signer, no signed
attributes, and a separately supplied signer certificate. It verifies
the certificate issuer name; certificate signatures are tested separately.
It does not perform certificate trust or policy validation.

All 180 synthetic objects verify independently with the native explicit
digest adapter. All extracted signatures were tested through the five
actual cryptographic backends (900 positive, 3600 boundary rejections).
The 36 exact signed-message digests matched all five backends under
both empty-message modes (360 comparisons). OpenSSL and Java/C# ASN.1
PKI parsers each completed 180 byte-for-byte structural DER round trips;
Botan's generic recursive DER decoder also completed 180. These scoped
backend comparisons used the retained verified builds. They do not
establish automatic native national PKI algorithm registration.

    python -B contrib/ozmst-profile/test_pki_exchange.py --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll --vectors contrib/ozmst-profile/pki-hash.vec --count 36
    python -B contrib/ozmst-profile/prepare_pki_exchange.py export --output local-test-folder

The language-specific digest runners take pki-hash.vec and the expected
count 36. The language-specific DER runners consume the generated
pki-der.vec file. The prepare/assemble actions generate the test TBS
inputs and package public test signatures; pki-cases.vec and
pki-signatures.vec record the actual 36 cases and 180 signatures.
No certificate from a real person or an operational private key is
included. The published test scalars are deliberately synthetic.

Public structural specifications:
https://www.rfc-editor.org/rfc/rfc2986,
https://www.rfc-editor.org/rfc/rfc5280, and
https://www.rfc-editor.org/rfc/rfc5652.
Public searches of the national algorithm and parameter OIDs yielded
no authoritative 2024 national curve, S-box or PKI profile assignment.

## Extended CMS, key containers and constrained certificate paths

The explicit-profile CMS verifier supports attached or detached id-data
with one signer, direct signatures or DER signed attributes. It validates
contentType and messageDigest, optional signingTime syntax, attribute
uniqueness and canonical SET ordering, and signs/verifies the universal
SET tag encoding as required by RFC 5652. The caller supplies detached
content and the external signer certificate; missing or mismatched content
and signer identity are rejected.

The bounded leaf-first path checker verifies exact issuer names, validity
intervals, pinned self-signed root, CA BasicConstraints and path length,
KeyUsage keyCertSign if present, and each certificate signature. It requires
a single explicit profile and rejects unsupported critical extensions.
Revocation, full RFC 5280 name/policy constraints and application trust
stores remain outside this prototype.

The synthetic PrivateKeyInfo uses a caller-selected algorithm identifier
and a wrapped 32-byte little-endian scalar. This is an explicitly chosen
test encoding. PKCS8 encryption uses PBES2/PBKDF2-HMAC-SHA256 with AES-256-CBC
and PKCS7 padding. PFX v3 contains one encrypted shrouded private-key bag,
three public X.509 certificate bags, matching localKeyId and an RFC 7292
SHA-256 password integrity MAC. The MAC is verified before key decryption
and the decoded private scalar is checked against the leaf public key.
No operational private keys are included; the fixture password and
private scalars are deliberately public synthetic values.

The shared fixture contains 180 signed objects (60 certificates, 120 CMS
objects, 60 detached), 20 three-certificate chains, and 20 encrypted
PKCS8/PFX sets. All five backend signature implementations verified 900
extracted signatures and rejected 3600 invalid scalar inputs. The 52
exact content/DER hashes passed both modes in all five backends (520
comparisons). OpenSSL, Java/C#, and Botan reproduced 720 DER encodings.
OpenSSL standard PKCS8/PFX APIs, Java/C# parsers with standard crypto,
and the Botan and libsodium native AES adapters decrypted all 20 key
sets. The actual MAC and association checks were exercised.

    python -B contrib/ozmst-profile/test_extended_pki.py --digest path/to/libsodium.dll --aes path/to/libsodium.dll
    python -B contrib/ozmst-profile/prepare_extended_pki.py export --output local-test-folder

The Botan AES bridge is selected explicitly with --botan-bridge (and
--runtime-dir if a Windows runtime DLL directory is required). The
OpenSSL and BC key-container interop runners consume exported
key-containers.vec. The digest runners take extended-hash.vec and the
expected count 52; DER runners consume exported extended-der.vec.
The prepare/assemble actions reproduce synthetic container creation
with freshly generated salts and IVs. The published signatures and
test cases record actual scoped backend exchanges.

This is a constrained interoperability implementation with explicitly
selected test mappings. It does not register national private-key
encoding, certificate trust or production OID defaults. Multiple CMS
signers, embedded signer-certificate/CRL sets, arbitrary content types,
full certificate-path policy and actual hardware/application integration
are still separate work.

Sources: https://www.rfc-editor.org/rfc/rfc5652,
https://www.rfc-editor.org/rfc/rfc5208,
https://www.rfc-editor.org/rfc/rfc7292, and
https://www.rfc-editor.org/rfc/rfc5280.

## Multiple signers and revocation interoperability

The explicit-profile CMS verifier now accepts multiple issuer-and-serial
signers with embedded X.509 certificates and direct complete CRLs. All
signers must validate, roots must be provided independently, and CRL
issuer, validity, signature, key usage and revoked serials are checked.
The corpus contains 36 signature cases and 180 signatures from the five
existing backend implementations, assembled into 20 two-signer groups
with attached, detached and revoked variants.

    python -B contrib/ozmst-profile/test_multi_cms.py --digest path/to/libsodium.dll

This fixture checks valid attached/detached CMS, revoked signers, wrong
content, absent trust, duplicate signer IDs, corrupted CRLs and expired
CRLs. The Java PKIX test bridge uses the standard BC path validator on the
same public synthetic certificates and CRLs (40 accepted, 20 revoked).
The separate application operator test exercises CSR creation, enrollment
verification and tamper rejection (20 each). The OpenSC test fixture
exercises a synthetic PKCS#11 raw-signing session with explicit test key
and vendor mechanism, including size queries, retry and logout.

The bridge registrations are process-local, with synthetic numeric
profiles only. The portable verifier supports bounded direct chains and
direct complete CRLs; generalized CMS certificate choices, indirect/delta
CRLs and all path-policy combinations are outside its scope. Physical
token drivers and deployed CA/signing servers require separate validation.
National curve, S-box and PKI production assignments remain unverified.
Sources: https://www.rfc-editor.org/rfc/rfc5652 and
https://www.rfc-editor.org/rfc/rfc5280.

## Additional certificate-path policies and CRL formats

The portable explicit-profile verifier processes complete version 1 and
version 2 CRLs, numbered direct complete/delta pairs, reason codes,
invalidity dates, and key identifiers. It validates both CRL signatures
and validity intervals, requires matching delta/base issuer and authority
key identifiers, rejects incompatible numbering, and processes
removeFromCRL for certificate holds. Unsupported scopes and indirect
CRLs fail closed in this portable verifier.

    python -B contrib/ozmst-profile/test_crl_formats.py --digest path/to/libsodium.dll --signer path/to/ozmst286.dll

The signed fixtures are generated with the published public synthetic
keys and four explicit TC26 candidate curves. They cover version 1
complete CRLs, delta revocation/removal, missing bases, mismatched
authority identifiers, zero CRL number, corrupted signatures, permanent
revocation and unsupported scopes.

The Java application adapter uses BC's standard PKIX validator for
explicit policy, policy mapping, anyPolicy inhibition, DNS name
constraints, delegated CRL issuers, indirect and delta CRLs, and target
constraints. The Java regression exercised 140 valid and 180 invalid
cases. All registrations and numeric curve mappings are synthetic.
The OpenSC dynamic fixture tests the vendor mechanism using a public
scalar, with key discovery, non-exportability checks, signature-size
queries, repeated initialization and independent EC verification.
A physical token and deployed CA/signing-server tests remain pending.

Recent research on O‘zMSt 286:2024 discusses candidate domain generation
and verifiability of international curves. These publications and the
Uzbek draft cryptographic-module requirements do not establish national
production OID assignments or production S-box tables.

References:
- https://www.rfc-editor.org/rfc/rfc5280
- https://spaceknowladge.com/index.php/JOISR/article/view/6421
- https://spaceknowladge.com/index.php/JOISR/article/view/6420
- https://project.tris.uz/doc-list/226

## Native PKIX interoperability with explicit synthetic OZmst profiles

The test adapter verifies the original certificate/CRL signatures with
the experimental OZmst provider and runs OpenSSL's standard X509_STORE
path engine. On OpenSSL 3.6, automatic legacy key decoding is disabled.
The harness explicitly decodes the public key and attaches it through
the existing API, verifies both complete DER and TBS remain byte-identical,
and registers the test-only ASN.1 signature methods within the process.
It never suppresses path validation errors. The optional Botan build
uses Botan's explicit digest and signature primitives with the same
OpenSSL path engine, without loading the OZmst provider.

    g++ -std=c++20 -Wno-deprecated-declarations openssl_policy.cpp -lcrypto -o openssl-policy.exe
    ./openssl-policy.exe /path/to/provider-module-directory multi-cases.vec policy-cases.vec

For the Botan cryptographic backend, compile with
-DOZMST_BOTAN_BACKEND, Botan's public/internal include paths and its
OZmst-enabled static library as well as libcrypto. On Windows, link
ws2_32, bcrypt, crypt32, advapi32 and userenv if required by the Botan
build. Pass unused as the first runtime argument in this mode.

The regenerated Java corpus has 280 actual policy cases with signed
Freshest CRL distribution information on the complete CA CRL. Both
native backends accepted 120 and rejected 160, including delta and
delegated indirect revocation. Each also accepted 20 target usage
checks and rejected 80 wrong usage, wrong trust, certificate tamper
and CRL tamper cases. OpenSSL requires the signed Freshest CRL
advertisement before selecting a delta CRL. The earlier Java/C# corpus
without that extension is retained in Git history. No network CRL
retrieval is needed; all CRLs are supplied locally.

The optional Botan mode uses OpenSSL's path policy and revocation
engine. Botan's own PKIX implementation has separate limitations
around delegated CRLs and certificate policy processing. Neither
test profile mapping establishes a national production default.

### Same-name CA rollover with EJBCA complete CRLs

The bundled rotation.vec contains seven public synthetic certificates
and four signed DER CRLs in hex. Two independent software CA deployments
used the same subject DN. The link certificate binds the replacement
key to the old CA. Only the selected root is trusted in each check.
The test uses the final list's thisUpdate for reproducibility. Each
snapshot is evaluated individually, so acceptance with a historical CRL
does not establish freshness for a live deployment.

The ten controls check the original, current and unrelated paths,
a missing link, acceptance before revocation, rejection after revocation,
an unrelated same-name signer, and altered signatures on the link and
CRL. The foreign list must validate for its own leaf. The validator checks
specific status codes, including certificate revocation.

To recreate the input, use the two isolated EJBCA software-token
deployments described in the EJBCA fork's VerifyRotationRevocation
example. The linked directory contains old.pem, new.pem, link.der,
PreviousLeaf.pem, CurrentLeaf.pem, initial.crl, before.crl and after.crl.
The independent directory supplies new.pem, CurrentLeaf.pem and before.crl.
Use public synthetic evidence only and review any regenerated file before
sharing it. The synthetic OID assignments do not imply national approval.

    python rotation_evidence.py LINKED_DIRECTORY UNRELATED_DIRECTORY > regenerated.vec


    g++ -std=c++20 -Wno-deprecated-declarations openssl_policy.cpp -lcrypto -o openssl-policy.exe
    ./openssl-policy.exe /path/to/provider-module-directory multi-cases.vec --rotation rotation.vec

The test uses OpenSSL's extended CRL support with a single trust
anchor. The default OZmSt provider backend and the optional Botan
signature backend both passed. The expected negatives distinguish a
CRL path error from an invalid CRL signature and a revoked leaf.

### Revocation of a replacement CRL signer

Run from contrib/ozmst-profile with the explicit test build described
above. The linked-lists.vec rows contain only synthetic public test data.
Each of 20 rows holds three DER certificates followed by 34 DER CRLs in
hex. Fields 0, 1 and 2 are the pinned CA, a same-name CA link signed by
that anchor, and the previous leaf. Indices 3 through 36 are the lists
referenced in the runner. The positive inputs include Freshest CRL on
the link and leaf. The .invalid distribution point is never contacted.
The validation time is 2026-12-22 00:00 UTC. All keys and parameter
associations are disposable test values.

The 48 cases per row distinguish target revocation from loss of the
signer's authority. They include complete and delta revocation of the
link by its original issuer, complementary reason masks, partial
coverage, a wrong signing key, incompatible releases, valid hold
removal, and stale-list fallback. Only the original root is trusted.
An intact leaf signature does not establish the CRL signer's status.

The linked runner checks signed contents before store selection. It rejects
contradictory evidence in either order for the same signing key, authority
identifier, distribution scope, list kind and number. Repeated copies pass.
The synthetic controls include wrong-key and alternate-authority evidence.
This additional policy applies only to the direct rollover runner.


    ./openssl-policy.exe /path/to/provider-module-directory multi-cases.vec --linked-lists linked-lists.vec

The runner calls X509_verify_cert separately for the CA link and the
previous leaf. A target-only check can accept a valid leaf signature
when the CRL signing certificate has been revoked. Each key identifier
group receives its own store with extended CRL and delta support enabled.
The test runner pairs the single complete list per issuer-key and IDP
scope in these fixtures, rejects unpaired deltas and requires a prior
hold for removeFromCRL. It checks the failing target for revocation.
These additional rules are local to the explicit-profile test runner.
Applications using a provider alone must configure their own path and
revocation checks.

The OpenSSL provider and the optional Botan cryptographic backend each
passed 760 cases. The signed record is shared with the Botan fork. To
regenerate it, run the Botan profile's prepare_botan_delta.py with
--rollover and the synthetic digest and signature test libraries. The
format is a fixed test inventory with one base per key and scope.

## Named CRL rollover

The offline named-lists.vec corpus covers 51 checks per synthetic profile
(1020 total). The synthetic delegated signer runner verifies the link and
delegate against their supporting lists. It filters wrong-key alternatives
before native selection and rejects contradictory authenticated bodies for
one scope, authority, number and list kind. Both orders exercise complete,
partitioned and delta conflicts plus duplicates. This policy is local to
the runner and uses fixed fixture indices for the support lists. Only the original issuer is pinned. Cases include a same-name
replacement key, delegated CRL signing, independent signer status, named
distribution points, reason coverage and delta lists. Pass multi-cases.vec --named-rollover named-lists.vec to the native policy runner.

The fixtures use public test keys and reserved names. They establish no
production parameter assignments or hardware compatibility.

Run openssl-policy.exe MODULE_DIR multi-cases.vec --issuer-controls issuer-controls.vec
for 240 checks of issuer transitions and serial reuse. The offline named
runner checks signed entry order before lookup, requires a critical issuer
marker with one directoryName per transition, and rejects duplicate issuer
and serial pairs. Each profile has eight invalid lists, two valid paths and
two revocations. The additional checks are local to the test runner. Other
applications using the provider need their own path validation policy.

### Native equal-time CRL selection

Build from the fork root with a freshly built shared library and GCC:

    g++ -std=c++20 -Iinclude contrib/ozmst-profile/crl_selection.cpp ./libcrypto.dll.a -o regression.exe
    ./regression.exe /path/to/named-lists.vec

The synthetic named corpus is shared with the SignServer fork. The test
uses ephemeral RSA signatures to isolate native store selection. It checks
clear, revoked, wrong-key-only, both mixed orders for both leaf states and
a duplicate. The tie-break applies only at equal scores and update times
with the same issuer certificate. Two authenticated lists with matching
numbers, authority identifiers and issuing distribution points but distinct
signed bodies produce X509_V_ERR_CRL_VERIFY_FAILED. The 480 decisions
include both orders with and without a wrong-key alternative. No national signature mapping is inferred.

With delta processing enabled and Freshest CRL evidence, the native
selector ranks current deltas authenticated by the selected issuer by
CRL number. Differing signed bodies at the highest authenticated number
fail validation. If no candidate authenticates, normal validation checks
the first compatible candidate so that a wrong-key-only list still fails.
The runner re-parses generated alternatives after signing to refresh
cached extension values. The extra cases cover a newer number, duplicates,
contradictory deltas and wrong signing keys for both leaf states.

### OpenSSL 4.2 synthetic provider path

Build this isolated test executable against the fork headers and library:

    g++ -std=c++20 -DOZMST_NATIVE_FIXTURES -Iinclude contrib/ozmst-profile/openssl_policy.cpp ./libcrypto.dll.a -o native-policy.exe

Run with a dedicated module directory containing the opt-in synthetic SPKI
test build of ozmstprov. The regular explicit-key module alone cannot decode
the certificate profile. Keep the matching fork DLL first on PATH. From
contrib/ozmst-profile, use the resulting executable for each argument set:

    native-policy.exe MODULES multi-cases.vec --named-rollover named-lists.vec
    native-policy.exe MODULES multi-cases.vec --issuer-controls issuer-controls.vec
    native-policy.exe MODULES multi-cases.vec --linked-lists linked-lists.vec
    native-policy.exe MODULES multi-cases.vec --rotation rotation.vec
    native-policy.exe MODULES multi-cases.vec policy-cases.vec

This build uses the native DER decoder and EVP signature dispatch. The
process-local digest aliases select synthetic parameter combinations.
The test provider reports zero security bits. The fixture mode explicitly
uses authentication level zero and requires level one to reject the
rollover key in every named profile. The default runner retains level one.
Do not install the test module or use these settings to verify real keys.
The runner still applies its own evidence checks before native selection.

The synthetic provider runner also checks both signature identifiers on
each certificate and CRL before path building. It requires an algorithm
from the four fixture profiles and absent parameters. The native library
can verify a correctly signed object with matching explicit NULL fields,
so this additional rule lives in fixture_algorithm.h. Its scope is the
synthetic corpus. Profile-to-key agreement remains a provider check.
