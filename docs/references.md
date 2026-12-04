# What KeyClerk builds on

The standards KeyClerk implements, the conventions it follows in how it is made and released, and the projects whose
work it stands on, each with a link. Tags are the ones the decision records and the code use; `tests/test_references.py`
fails when a standard the engine names, or a package it depends on, has no entry here. The edge protocol, the
contract an edge implements, has its own list: github.com/keyclerk/edge-protocol, its References section.

## Standards KeyClerk implements

### Identity and access
- [OIDC] N. Sakimura et al., *OpenID Connect Core 1.0*: sign-in at the desk, ID tokens as approval proofs.
  <https://openid.net/specs/openid-connect-core-1_0.html>
- [RFC6749] D. Hardt, *The OAuth 2.0 Authorization Framework*: the reconciler's client credentials, API clients.
  <https://www.rfc-editor.org/rfc/rfc6749>
- [RFC9449] D. Fett et al., *OAuth 2.0 Demonstrating Proof of Possession (DPoP)*: sender-constrained API tokens.
  <https://www.rfc-editor.org/rfc/rfc9449>
- [RFC7519] M. Jones, J. Bradley, N. Sakimura, *JSON Web Token (JWT)*. <https://www.rfc-editor.org/rfc/rfc7519>
- [RFC7523] M. Jones, B. Campbell, C. Mortimore, *JSON Web Token (JWT) Profile for OAuth 2.0 Client Authentication
  and Authorization Grants*: the reconciler's clients authenticating with a key (private_key_jwt).
  <https://www.rfc-editor.org/rfc/rfc7523>
- [RFC7515] M. Jones, J. Bradley, N. Sakimura, *JSON Web Signature (JWS)*: RS256 tokens from the broker.
  <https://www.rfc-editor.org/rfc/rfc7515>
- [RFC7517] M. Jones, *JSON Web Key (JWK)*: the broker's published keys. <https://www.rfc-editor.org/rfc/rfc7517>
- [RFC7638] M. Jones, N. Sakimura, *JSON Web Key (JWK) Thumbprint*: the DPoP key a token is bound to; a client key's id.
  <https://www.rfc-editor.org/rfc/rfc7638>
- [RFC7643] P. Hunt et al., *System for Cross-domain Identity Management: Core Schema*.
  <https://www.rfc-editor.org/rfc/rfc7643>
- [RFC7644] P. Hunt et al., *System for Cross-domain Identity Management: Protocol*: how the reconciler writes groups.
  <https://www.rfc-editor.org/rfc/rfc7644>
- [WEBAUTHN] W3C, *Web Authentication: An API for accessing Public Key Credentials, Level 3*: the PRF extension a
  passkey derives a person's key with. <https://www.w3.org/TR/webauthn-3/>

### Cryptography
- [RFC8032] S. Josefsson, I. Liusvaara, *Edwards-Curve Digital Signature Algorithm (EdDSA)*: Ed25519, every signature
  on records, links, checkpoints and bundles. <https://www.rfc-editor.org/rfc/rfc8032>
- [RFC7748] A. Langley, M. Hamburg, S. Turner, *Elliptic Curves for Security*: X25519, envelopes to people.
  <https://www.rfc-editor.org/rfc/rfc7748>
- [SP800-186] NIST, *Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters*:
  P-256, phoned unlock. <https://doi.org/10.6028/NIST.SP.800-186>
- [SP800-56A] NIST, *Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography*,
  revision 3: ECDH on P-256. <https://doi.org/10.6028/NIST.SP.800-56Ar3>
- [SEC1] Certicom Research, *SEC 1: Elliptic Curve Cryptography*, version 2.0: point encoding.
  <https://www.secg.org/sec1-v2.pdf>
- [RFC5869] H. Krawczyk, P. Eronen, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
  <https://www.rfc-editor.org/rfc/rfc5869>
- [RFC2104] H. Krawczyk, M. Bellare, R. Canetti, *HMAC: Keyed-Hashing for Message Authentication*.
  <https://www.rfc-editor.org/rfc/rfc2104>
- [FIPS180-4] NIST, *Secure Hash Standard (SHS)*, FIPS 180-4: SHA-256, the hashes and commitments.
  <https://doi.org/10.6028/NIST.FIPS.180-4>
- [SP800-38D] NIST, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*:
  AES-256-GCM. <https://doi.org/10.6028/NIST.SP.800-38D>
- [RFC6962] B. Laurie, A. Langley, E. Kasper, *Certificate Transparency*: the Merkle tree hashing of the signed change
  log (section 2.1). <https://www.rfc-editor.org/rfc/rfc6962>
- [RFC9162] B. Laurie, E. Messeri, R. Stradling, *Certificate Transparency Version 2.0*: the consistency proofs a
  witness checks (section 2.1.4). <https://www.rfc-editor.org/rfc/rfc9162>
- [C2SP] C2SP, *signed-note*, *tlog-checkpoint*, *tlog-cosignature* and *tlog-witness*, version 1.1.0: the change
  log's checkpoint as a note and the witness protocol (`keyclerk.store.note`, `keyclerk.witness`). <https://c2sp.org>
- [TORCHWOOD] F. Valsorda, *filippo.io/torchwood*, and Go's *golang.org/x/mod/sumdb/note* and *tlog*: the independent
  implementations the C2SP vectors come from (`tools/interop/c2sp`). <https://pkg.go.dev/filippo.io/torchwood>
- [TPM2] Trusted Computing Group, *TPM 2.0 Library*: the attestation an edge proves itself with.
  <https://trustedcomputinggroup.org/resource/tpm-library-specification/>

### Data, interfaces and formats
- [RFC8259] T. Bray, *The JavaScript Object Notation (JSON) Data Interchange Format*.
  <https://www.rfc-editor.org/rfc/rfc8259>
- [RFC8176] M. Jones, P. Hunt, A. Nadalin, *Authentication Method Reference Values*: the sign-in's `amr`, which an
  accepted invitation records to show a second factor. <https://www.rfc-editor.org/rfc/rfc8176>
- [RFC3834] K. Moore, *Recommendations for Automatic Responses to Electronic Mail*: the home's mail to a lobby
  requester is marked `Auto-Submitted: auto-generated`, so no auto-reply comes back.
  <https://www.rfc-editor.org/rfc/rfc3834>
- [JSONSCHEMA] JSON Schema, *Draft 2020-12*: the records, configuration and trust-input schemas.
  <https://json-schema.org/draft/2020-12>
- [YAML] *YAML Ain't Markup Language, version 1.2.2*: the records and configuration as code.
  <https://yaml.org/spec/1.2.2/>
- [RFC3339] G. Klyne, C. Newman, *Date and Time on the Internet: Timestamps*. <https://www.rfc-editor.org/rfc/rfc3339>
- [RFC4648] S. Josefsson, *The Base16, Base32, and Base64 Data Encodings*. <https://www.rfc-editor.org/rfc/rfc4648>
- [RFC4251] T. Ylonen, C. Lonvick, *The Secure Shell (SSH) Protocol Architecture*: the string encoding a public key
  blob is read in (section 5). <https://www.rfc-editor.org/rfc/rfc4251>
- [RFC8709] B. Harris, L. Velvindron, *Ed25519 and Ed448 Public Key Algorithms for the Secure Shell (SSH) Protocol*:
  the ssh-ed25519 key format. <https://www.rfc-editor.org/rfc/rfc8709>
- [OPENSSH-U2F] OpenSSH, *PROTOCOL.u2f*: the sk-ssh-ed25519 and sk-ecdsa-sha2-nistp256 key formats a phoned unlock
  binds to. <https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f>
- [RFC9110] R. Fielding, M. Nottingham, J. Reschke, *HTTP Semantics*. <https://www.rfc-editor.org/rfc/rfc9110>
- [RFC9111] R. Fielding, M. Nottingham, J. Reschke, *HTTP Caching*: the lobby's dynamic pages are no-store (decision
  0036). <https://www.rfc-editor.org/rfc/rfc9111>
- [RFC9421] A. Backman, J. Richer, M. Sporny, *HTTP Message Signatures*: weighed for the lobby's signed calls (decision
  0036). <https://www.rfc-editor.org/rfc/rfc9421>
- [RFC7239] A. Petersson, M. Nilsson, *Forwarded HTTP Extension*: the client address behind a listed proxy
  (`api.forwarded_header`). <https://www.rfc-editor.org/rfc/rfc7239>
- [OPENAPI] OpenAPI Initiative, *OpenAPI Specification 3.1.0*: the API contract (`keyclerk/schema/api.openapi.json`).
  <https://spec.openapis.org/oas/v3.1.0>
- [PROMETHEUS] Prometheus, *Exposition formats*: the metrics. <https://prometheus.io/docs/instrumenting/exposition_formats/>
- [REGO] Open Policy Agent, *Policy Language (Rego)*: every rule the engine decides with.
  <https://www.openpolicyagent.org/docs/latest/policy-language/>
- [OPA-WASM] Open Policy Agent, *WebAssembly*: the policies compiled and evaluated in process.
  <https://www.openpolicyagent.org/docs/latest/wasm/>
- [WASM] W3C, *WebAssembly Core Specification*. <https://www.w3.org/TR/wasm-core-2/>
- [QR] ISO/IEC 18004:2015, *QR Code bar code symbology specification*: visit codes.
  <https://www.iso.org/standard/62021.html>
- [OSDP] Security Industry Association, *Open Supervised Device Protocol*: the door-controller connector.
  <https://www.securityindustry.org/industry-standards/open-supervised-device-protocol/>
- [RFC5424] R. Gerhards, *The Syslog Protocol*, and [RFC5425] F. Miao, Y. Ma, J. Salowey, *Transport Layer Security
  (TLS) Transport Mapping for Syslog*: the SIEM export (`keyclerk.siem`). <https://www.rfc-editor.org/rfc/rfc5424>,
  <https://www.rfc-editor.org/rfc/rfc5425>
- [STDWEBHOOKS] Standard Webhooks, *Specification*: how SOAR webhooks are signed (`keyclerk.soar`).
  <https://www.standardwebhooks.com/>
- [CLOUDEVENTS] CNCF, *CloudEvents 1.0*: the envelope of every event a webhook carries. <https://cloudevents.io/>
- [OCSF] Open Cybersecurity Schema Framework, version 1.3.0: the classes of the audit events a SIEM reads.
  <https://schema.ocsf.io/1.3.0/>

## Conventions and guidance KeyClerk follows
- [EUPL] European Union Public Licence, version 1.2: KeyClerk's licence.
  <https://interoperable-europe.ec.europa.eu/collection/eupl/eupl-text-eupl-12>
- [REUSE] Free Software Foundation Europe, *REUSE Specification*: every file carries its licence.
  <https://reuse.software/spec/>
- [SPDX] The Linux Foundation, *SPDX License List*: licence identifiers. <https://spdx.org/licenses/>
- [ADR] M. Nygard, *Documenting Architecture Decisions* (2011): the decision records in `docs/decisions`.
  <https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions>
- [SCORECARD] OpenSSF, *Scorecard*: the repository's supply-chain checks. <https://github.com/ossf/scorecard>
- [BESTPRACTICES] OpenSSF, *Best Practices Badge*. <https://www.bestpractices.dev/>
- [SLSA] SLSA, *Provenance, version 1.0*: what a release's attestation states. <https://slsa.dev/spec/v1.0/provenance>
- [TRUSTED-PUBLISHING] Python Packaging Authority, *Trusted Publishers*: releases to PyPI without a stored token.
  <https://docs.pypi.org/trusted-publishers/>
- [EDPB-02-2025] European Data Protection Board, *Guidelines 02/2025 on processing of personal data through
  blockchain technologies*: applied by analogy to an append-only log in decision 0028.
  <https://www.edpb.europa.eu/documents/guideline/guidelines-022025-on-processing-of-personal-data-through-blockchain_en>
- [SSF] OpenID Foundation, *Shared Signals Framework* and CAEP: the planned access-ended signals.
  <https://openid.net/wg/sharedsignals/>

## Software KeyClerk stands on

### At run time
- [PYTHON] The Python Software Foundation, *Python*. <https://www.python.org/>
- [KEYCLOAK] Keycloak: the identity broker KeyClerk governs, through its SCIM endpoint and admin API.
  <https://github.com/keycloak/keycloak>
- [OPA] Open Policy Agent: the policy engine whose Rego and WebAssembly compiler the policies are built with.
  <https://github.com/open-policy-agent/opa>
- [WASMTIME] Bytecode Alliance, *wasmtime-py*: the WebAssembly runtime the compiled policies run in.
  <https://github.com/bytecodealliance/wasmtime-py>
- [CRYPTOGRAPHY] Python Cryptographic Authority, *cryptography*: every key and signature.
  <https://github.com/pyca/cryptography>
- [PYYAML] *PyYAML*. <https://github.com/yaml/pyyaml>
- [JSONSCHEMA-PY] *jsonschema* for Python. <https://github.com/python-jsonschema/jsonschema>
- [SEGNO] *Segno*: QR codes. <https://github.com/heuer/segno>
- [SQLITE] *SQLite*: the signed change log's store. <https://sqlite.org/>

### To build, test and release it
- [PYTEST] *pytest*. <https://github.com/pytest-dev/pytest>
- [HYPOTHESIS] *Hypothesis*: property-based and state-machine tests. <https://github.com/HypothesisWorks/hypothesis>
- [LIBOSDP] *LibOSDP*: the OSDP stack the door-controller tests drive. <https://github.com/goToMain/libosdp>
- [RUFF] Astral, *Ruff*: the linter. <https://github.com/astral-sh/ruff>
- [UV] Astral, *uv*: the hash-locked requirement files. <https://github.com/astral-sh/uv>
- [REUSE-TOOL] Free Software Foundation Europe, *reuse*: the licence check. <https://github.com/fsfe/reuse-tool>
- [CLUSTERFUZZLITE] Google, *ClusterFuzzLite*: continuous fuzzing in CI. <https://github.com/google/clusterfuzzlite>
- [ATHERIS] Google, *Atheris*: the Python fuzzing engine. <https://github.com/google/atheris>
- [ATTEST] GitHub, *attest-build-provenance*: the release's signed provenance.
  <https://github.com/actions/attest-build-provenance>

## Prior art behind high availability (decision 0031)
- [TLAPLUS] L. Lamport, *Specifying Systems* (2002) and the TLA+ tools: the language of the core signer's failover
  specification, `docs/specs/SignerFailover.tla`. <https://lamport.azurewebsites.net/tla/tla.html>
- [SMALLSCOPE] D. Jackson, *Software Abstractions* (MIT Press, 2006; revised 2012): the small scope hypothesis, why an
  exhaustive check at small bounds (two signers, three links) finds the design errors that matter.
  <https://mitpress.mit.edu/9780262528900/software-abstractions/>
- [SUNLIGHT] F. Valsorda, *Sunlight*: a Certificate Transparency log that keeps one writer without leader election,
  through a store with compare-and-swap semantics holding the latest checkpoint. <https://github.com/FiloSottile/sunlight>
- [KLEPPMANN] M. Kleppmann, *How to do distributed locking* (2016): fencing tokens checked by the resource; a paused
  process acts on a stale belief, so clocks may drive timeouts only, never safety.
  <https://martin.kleppmann.com/2016/02/08/how-to-do-distributed-locking.html>
- [CHUBBY] M. Burrows, *The Chubby lock service for loosely-coupled distributed systems* (OSDI 2006): sequencers the
  resource checks, beside leases. <https://research.google/pubs/the-chubby-lock-service-for-loosely-coupled-distributed-systems/>
- [LEASES] C. Gray, D. Cheriton, *Leases: an efficient fault-tolerant mechanism for distributed file cache consistency*
  (SOSP 1989): leases are safe only with bounded clock drift, which 0031 avoids depending on.
  <https://dl.acm.org/doi/10.1145/74850.74870>
- [RAFT] D. Ongaro, J. Ousterhout, *In Search of an Understandable Consensus Algorithm* (USENIX ATC 2014): terms and a
  majority; the consensus 0031 does not need for a single writer. <https://raft.github.io/raft.pdf>
- [QNETD] Red Hat, *Configuring quorum devices* (RHEL 10): a third host as tie-breaker for a two-node cluster, on a
  separate host and ideally a separate network. <https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/configuring_and_managing_high_availability_clusters/configuring-quorum-devices>
- [RFC2281] T. Li, B. Cole, P. Morton, D. Li, *Cisco Hot Standby Router Protocol (HSRP)*, and [RFC5798] S. Nadas,
  *Virtual Router Redundancy Protocol (VRRP) Version 3*: two-way automatic takeover on a hold timer, with no third
  vote; right for an address, wrong for a signer, where two active sides sign two histories.
  <https://www.rfc-editor.org/rfc/rfc2281>, <https://www.rfc-editor.org/rfc/rfc5798>

## Named for context
- [RFC8785] A. Rundgren, B. Jordan, S. Erdtman, *JSON Canonicalization Scheme (JCS)*: a different canonical form,
  named to say KeyClerk does not use it. <https://www.rfc-editor.org/rfc/rfc8785>
- [RFC9901] D. Fett, K. Yasuda, B. Campbell, *Selective Disclosure for JSON Web Tokens (SD-JWT)*: the format a wallet's
  PID and attestations take, which decision 0034 receives. <https://www.rfc-editor.org/rfc/rfc9901>
- [WARPGATE] Warpgate: an access gateway an edge can drive with the leases it applies; the pull request template is
  adapted from its own. <https://github.com/warp-tech/warpgate>
- [SPIFFE] SPIFFE: workload identity, which a workload's account in KeyClerk can carry. <https://spiffe.io/>
- [OTEL] OpenTelemetry: where an organisation's device telemetry belongs, never in KeyClerk's records.
  <https://opentelemetry.io/>
