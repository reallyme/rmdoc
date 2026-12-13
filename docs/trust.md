<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Trust and certificates

This guide covers issuer trust, certificate profiles, reader credentials and
deployment trust. Certificate parsing, path building, signature verification
and CRL/OCSP evaluation are provided by ReallyMe SSI. `mdoc-trust` and
`mdoc-mdl` add the ISO/IEC 18013-5 certificate profiles, mDL scope rules and
the binding of trust decisions to the exact credential being verified. No DER
parser, PKIX engine, trust-list fetcher or network client is implemented here.

## Issuer authentication

`resolve_ssi_issuer_path` builds and validates the document-signer path with
SSI. `authenticate_ssi_issuer_with_trust` composes that path with the issuerAuth
signature, exact issuer-item digests and MSO validity. A trusted path alone
never produces successful issuer authentication.

Issuer authentication takes an explicit, nonempty, duplicate-free issuer suite
policy. Supported suites are ES256/P-256, ES384/P-384 and ES512/P-521. SSI
binds the selected key to the original signer certificate's named curve and
uncompressed public key before COSE verification.

### Time

ISO/IEC 18013-5:2021 clauses 9.3.1 and 9.3.3 (draft 12.8.1 and 12.8.3)
separate issuer authentication from path validation:

- The certificate path is validated at the MSO signing time supplied by SSI.
  This timestamp becomes authenticated only when the same issuerAuth succeeds.
- The selected IACA must also be valid at the trusted presentation time.
- Certificate status is evaluated at the trusted presentation time.

A document signer that expired after signing can therefore pass, while an
expired IACA or revoked status still fails.

### Configuration

Issuer trust configuration must require the PKIX baseline, a
digitalSignature leaf, an explicit leaf EKU allowlist, configured CA anchors
and status for the leaf and intermediates. Direct end-entity trust is not
supported for IACA issuers. A self-signed certificate received in `x5chain`
never becomes a configured anchor, and the mDL issuer chain omits the IACA
(2021 clause 9.1.2.4 and Annex B.1.1; [RFC 9360 section 2](https://www.rfc-editor.org/rfc/rfc9360.html#section-2)).

### Provisioning a native invocation

`IssuerTrustProvision::mdl_from_iaca_der` takes the deployment's approved IACA
certificates, a trust-source identity and SSI CRL or OCSP providers. It
requires leaf and intermediate status, applies SSI's strict status policy (or
fallback only when a source is unavailable), requires OCSP `nextUpdate` or a
maximum age, and requires a positive, nonzero signer serial. A zero serial
fails before any status I/O. `IssuerTrustProvision::new` accepts an explicit
SSI policy instead. Source:
[`configure_issuer_trust.rs`](../crates/mdoc-trust/src/configure_issuer_trust.rs).

### Status

Revoked and suspended certificates reject. Missing, stale, unknown,
unsupported or unauthenticated status is indeterminate and cannot produce
successful issuer authentication. The reader never fetches URLs found in a
certificate; the injected status service decides what evidence to consult and
must authenticate it and bind it to the exact certificate. Certificate status
is distinct from credential status in the MSO and from legal issuer
authorisation.

ISO/IEC 18013-5:2021 Annex B.2 requires a full IACA CRL and limits its
extensions. Deployments should compare authenticated CRL revision numbers
before installing a newer list.

### Document scope

The `MobileDrivingLicence` scope additionally requires the document-signer
purpose with no alternative role, exact IACA and signer country equality, and
state equality when the IACA contains a state. Generic mdocs keep their
deployment-selected certificate purposes and do not inherit mDL jurisdiction
rules. Selecting mDL scope for another document type is rejected before trust
work.

## Certificate profiles

The profile checks run over SSI's authenticated certificate owners and inspect
the original names, SPKI, GeneralNames and distribution points without
rebuilding the DER.

| Role | API | Checks |
| --- | --- | --- |
| Selected IACA | [`verify_mdl_iaca_certificate`](../crates/mdoc-trust/src/verify_iaca_certificate.rs) | Table B.1: version, positive bounded serial, issuer/subject, validity ceiling, named uncompressed EC key, signature algorithm, CA-only usage, basic constraints, criticality, method-one SKI, subject and contacts |
| IACA and document signer | [`verify_mdl_issuer_certificate_profile`](../crates/mdoc-trust/src/verify_certificate_profiles.rs) | Tables B.1 and B.3 under one direct-IACA path: signer lifetime, role and usage, key identifiers, subject, contacts and every CRL point |
| Current reader | [`verify_reader_certificate_profile`](../crates/mdoc-trust/src/verify_certificate_profiles.rs) | Table B.6: subject, contacts, CRL points and conditional OCSP policy |
| IACA link | [`verify_iaca_link_certificate_profile`](../crates/mdoc-trust/src/verify_iaca_link_certificate.rs) | Table B.2: names and SPKI against old and new IACA, AKI/SKI, CA fields, conditional directoryName SAN, validity, contacts, CRL, signatures and status |

The caller selects `IsoEncodingProfile::Iso2021` or `Edition2Draft`. Both use
clauses B.1.2–B.1.4 for IACA, link and signer roles. The reader table is
B.1.7 in 2021 and B.1.5 in the draft. The IACA CRL distribution point is
mandatory in 2021 and optional in the draft; link and signer pointers remain
mandatory. Every present pointer keeps its field restrictions, and this
difference never waives configured certificate status.

High-level mDL verification checks the composed issuer profile before the
verified-content callback runs, for proximity, remote and decrypted
documents. The issuer lane supports direct issuance by the selected IACA;
indirect paths are rejected. Generic mdoc authentication applies its own
deployment-selected certificate policy.

### Document-signer fields

`verify_mdl_document_signer_fields` checks the available Table B.3 predicates
on an authenticated mDL trust context: nonempty commonName, at most 457 days
of validity, digitalSignature-only key usage, critical key usage and EKU,
noncritical other extensions, SKI/AKI/CRL distribution points, method-one SKI
and issuer linkage, CRL URI presence, issuer-contact presence and permitted
ECDSA certificate signatures. Reader certificates share the implementation
with a 1187-day bound.

### Names and endpoints

- Every recognised DirectoryString attribute is checked, so a valid
  commonName cannot hide a malformed second commonName. Signer and IACA
  countryName and serialNumber use PrintableString; country is a unique
  two-letter uppercase value.
- Contacts must be a nonempty mailbox or absolute URI where the role requires
  contact information. Reader contact presence depends on trusted
  classification of the issuing CA as an IACA; unknown classification fails.
- Mailbox syntax follows RFC 2821. URIs must be absolute and satisfy the
  authority-host profile in [RFC 5280 sections 4.2.1.6–4.2.1.7](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.6).
- CRL distribution points must omit reasons and cRLIssuer and use nonempty
  fullName URIs. Every URI in every point is validated.

### IACA links

A link certificate binds the old IACA subject, new IACA issuer and new SPKI.
A changed IACA name requires a matching directoryName SAN, and link expiry
cannot exceed the old root's expiry. SSI verifies the link signature under the
old root, and link status is mandatory at presentation time. Validating a link
never installs the new root; promoting a root is a deployment decision.

### Issuer subject binding

[`bind_mdl_issuer_certificate`](../crates/mdoc-mdl/src/bind_issuer_certificate.rs)
compares disclosed mDL country and jurisdiction claims with the selected
document-signer certificate (2021 clause 7.2.1 and Table B.3; draft 13.4.2).
Each result is `NotDisclosed`, `Matched` or `CountryPrefixOnly`. A prefix match
is not an exact subdivision match or proof of issuer qualification.

## Reader credentials

`resolve_ssi_reader_credential` validates a locally configured reader
certificate path at the current trusted time. The configuration must require
the reader EKU `1.0.18013.5.1.6`, positive serials, the strict PKIX and CA
anchor baseline, and leaf and intermediate status. Expired reader
certificates are rejected. The draft additionally recommends EKU
`1.0.23220.4.1.6`; certificates carrying both are accepted.

The reader key selects ES256/P-256 (-7), ES384/P-384 (-35) or ES512/P-521
(-36) from the certificate's named curve. Compressed or wrong-length keys are
rejected. The signer must advertise the same suite and public key, and the
library verifies each signature before the request is deliverable, so a
signer that advertises one key but signs with another is rejected.

### OCSP service policy

`verify_reader_ocsp_profile` checks the conditional AIA/OCSP requirement in
Table B.6 using a trusted `ReaderCaServiceProvider`. The provider determines,
from deployment configuration, whether the issuing CA offers OCSP. An absent
AIA extension does not establish that OCSP is not offered, and an outage never
becomes `NotOffered`.

- If OCSP is offered, the certificate must contain a matching OCSP URI.
  Matching is exact, without case folding or normalisation. Configured
  endpoints are limited to 2048 printable ASCII bytes.
- Every OCSP access description must use a nonempty URI GeneralName with
  valid absolute syntax; a valid match cannot hide another invalid location.
- `NotOffered` rejects any OCSP access description.

These checks establish the certificate fields only. SSI certificate status
remains independently required.

## Deployment trust

`SsiMdlDeployment` connects issuer qualification, credential administrative
status and jurisdictional driving decisions to the reader. Install the same
worker-local instance as `issuers`, `profile_trust`, `credential_status` and
`driving_rules` in `BatchVerificationProviders`. The aggregate operation still
authenticates every issuer, MSO, disclosed item and device proof before
releasing values.

### Provisioning

Provisioning messages are defined in
[`deployment_trust.proto`](../crates/proto/schema/reallyme/mdoc/v1/deployment_trust.proto).
Use `TrustedDeploymentSnapshot::decode_from_trusted_source` for binary
Protobuf or `from_trusted_source` for generated messages. Local resource
limits: snapshot 4 MiB, message depth 8, 64 issuer qualifications and 1,024
entries per decision collection.

The host must establish the source's authenticity, operator authorisation,
regulatory authority, anti-rollback policy and applicability before building a
snapshot. A source ID identifies provisioning; it does not authenticate bytes.
An issuer website, self-signed trust list, valid X.509 path or wallet-supplied
policy cannot grant regulatory qualification, and wallet commands cannot
install provisioning.

The snapshot contains approved IACA DER, an explicit profile, exact
country and jurisdiction, observation and applicability windows, and pinned
identities for the administrative and jurisdiction services (an empty pin
disables the service). Each issuer qualification has its own `not_before`,
`observed_at` and exclusive `valid_until`; refreshing a bundle does not renew
an old qualification. The IACA selected by SSI must match exactly one
provisioned record for the selected profile.

| Profile | Required provisioning |
| --- | --- |
| ISO 2021 or edition-2 draft | mDL document-signer qualification under the configured IACA |
| AAMVA 1.6 | Issuer qualification for that profile |
| US REAL ID | Qualifying issuer record; the credential's DHS compliance claim is evaluated separately |
| US REAL ID federal waiver | Waiver qualification, distinct from full compliance |
| European (Regulation (EU) 2026/2266) | Qualified or public-sector authentic-source attestation and a national or mutual-recognition basis |

These records express decisions made outside the library; they do not prove
regulatory approval on their own. Jurisdiction strings are compared exactly.

### Administrative and technical status

Administrative records bind SHA-256 of the exact received issuerAuth payload,
the original signer DER and the selected IACA DER. Only a current active record
for that exact binding is accepted. `Suspended` and `Revoked` reject; unknown,
absent, future or expired evidence never becomes active.
`DeploymentStatusTransport::observe_administration` lets the host query its
status service for credentials not known at provisioning time. Newer
observations win; equal-time contradictions reject; known revocation is
terminal.

For draft MSO status references (identifier list or indexed status list,
[Token Status List draft 12 section 6.3](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-12.html#section-6.3)),
the adapter uses SSI's authenticated CWT verification. Endpoint, mechanism,
exact COSE suite (ES256/P-256, ES384/P-384 or ES512/P-521) and permitted
certificate EKUs come from provisioning; a received URI never authorises a
request. The MSO certificate, when present, is the trust point; otherwise the
authenticated IACA is used. Authenticated revocation from either mechanism
dominates good or unavailable evidence from the other, and invalid evidence
takes precedence over an unavailable source.

Offline unknown status is accepted only when provisioning allows it and the
profile selects a short-lived MSO policy. The result is reported as
`ShortLivedTechnicalWindow`, never as fresh credential status.

### Jurisdictional decisions

`observe_jurisdiction` receives a `DrivingEvaluationContext` after issuer and
status assessment. Each decision row binds the host transaction ID, the
Document CBOR digest, the MSO payload, signer and IACA digests, the selected
profile, the effective jurisdiction, the rule kind and the exact encoded
privilege or condition. Missing, stale, future, foreign or unassessed
decisions leave the entitlement unassessed; a current denial rejects. The
library contains no unofficial legal-code dictionary.

Instances belong to one worker-local transaction. Do not keep them as a global
cache or reuse a transaction ID. Re-entrant evaluation fails with a fixed
reason.

`BatchVerificationProviders.calendar` can delegate issuer-calendar date
conversion to the host; `None` selects UTC. All policy uses the single
post-exchange clock sample.

### Certificate status adapter

`SsiDeploymentCertificateStatus::new(IssuerStatusSources)` reuses SSI's
OCSP/CRL composition. Unsafe fallback, absent sources and unbounded OCSP
freshness are rejected. Network adapters own HTTPS validation, endpoint
allowlists, response limits, deadlines, cancellation and authentication of
their responses. No live registry, government credential or regulatory
approval is bundled with the library.

## Limits

Serial randomness, assigned country or jurisdiction, issuer programme
qualification, contact ownership, root provisioning and holder consent need
authoritative external evidence and cannot be inferred from a certificate.
Recognising a key field in Table B.1 does not imply support for every named
curve or curve/hash combination; see [standards](standards.md#algorithms). The
permanent tests use synthetic authorities and controlled time and are not
evidence of live regulatory approval.
