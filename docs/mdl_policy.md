<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# mDL policy

`mdoc-mdl` interprets ISO mDL, AAMVA and European data elements and evaluates
issuer-authenticated regional policy, age questions and whole-batch
acceptance. Generic mdoc verification stays profile-neutral; every mDL decision
needs an explicitly selected profile and explicit trust, status and rule
providers.

The mDL document type is `org.iso.18013.5.1.mDL`. Its ISO namespace is
`org.iso.18013.5.1`, the AAMVA extension namespace is
`org.iso.18013.5.1.aamva`, and the European namespace is
`org.iso.18013.5.1.EU`. Lookups never fall back across namespaces.

## ISO data elements

Interpretation follows ISO/IEC 18013-5:2021 clauses 7.1, 7.2.1 (Table 5),
7.2.4 and 7.2.5, and draft clauses 13.4.1, 13.4.2 (Table 20), 13.4.5 and
13.4.6, as separate targets.

- `ParsedIsoAttribute` distinguishes text, dates, country codes, unsigned
  integers, booleans, binary carriers and driving privileges, and keeps the
  received bytes. Latin-1 fields use the 150-character limit.
- Dates keep the distinction between tag 1004 full-date and tag 0 timestamps.
  A full-date has no implied timezone.
- Portrait, signature and biometric carriers are exact borrowed bytes. The
  library does not validate image or biometric content.
- In 2021, Table 5 elements must be issuer-signed. The draft permits
  device-signed elements subject to device authentication and key
  authorisation.
- A missing value is missing. An explicit `false` age statement and an empty
  driving-privilege array have their own meanings.

Driving privileges keep every category, optional issue and expiry date and
every restriction code, sign and value. A category name alone grants no
driving right; codes, restrictions, jurisdiction, administrative status and
dates must all be assessed. No class conversion between ISO, domestic and
European schemes is performed.

## AAMVA 1.6

Interpretation follows the [AAMVA mDL Implementation Guidelines 1.6](https://www.aamva.org/getmedia/1bc1f2b3-bc7b-4e44-8112-127a4110ad94/mDLImplementationGuidelines-16.pdf).

- Legacy and version 2 identifiers are kept distinct; deprecated identifiers
  remain readable.
- Presence indicators require unsigned 1 and never coerce booleans or infer
  false from absence.
- `DHS_compliance` is exactly `F` or `N`. A disclosed EDL indicator together
  with non-compliance is contradictory.
- Domestic privileges keep class code and description, optional class dates,
  and restrictions and endorsements with mandatory descriptions. A domestic
  class is never converted into an ISO or European class.
- County, race and code dictionaries require the selected issuer or dataset
  policy.

## European mDL

The European model follows [Commission Implementing Regulation (EU) 2026/2266, Annex I](https://eur-lex.europa.eu/eli/reg_impl/2026/2266/oj/eng).
It uses the `driving_privileges_eu` element. Every category requires a
full-date expiry and a category from
[Directive (EU) 2025/2205, Article 6](https://eur-lex.europa.eu/eli/dir/2025/2205/oj/eng).
Comparison signs require decimal text values, checked without numeric
conversion or loss of units. Administrative information stays opaque and
requires status and legal assessment.

## Issuer-authenticated profile decisions

With the `native` or `wasm` backend, the profile verifier consumes an
`MdlDocument` and its prepared SSI input. It authenticates the issuer with an
explicit issuer-suite allowlist (ES256/P-256, ES384/P-384 or ES512/P-521),
verifies item digests and MSO validity, and obtains issuer metadata and
authorisation from the trusted provider for that same path.

`MdlProfilePolicy` selects one of ISO 2021, the edition-2 draft, AAMVA 1.6,
US REAL ID, US REAL ID federal waiver or EU 2026/2266, and one purpose:
identification, minimum age or a specific driving purpose. There are no
default authority-age or freshness settings.

| Rule | Behaviour |
| --- | --- |
| Device claims | Known ISO device-signed claims require separate device authentication and are rejected by the issuer-only profile |
| Jurisdiction | Disclosed country and jurisdiction must match the validated certificate and issuer scope; contradictory registry data rejects |
| Administrative validity | Required for a current decision. Full-date expiry includes that calendar day; timestamp expiry is exclusive |
| Issue date | In 2021, checked against the authenticated MSO `validFrom` |
| Age | Uses only an authenticated `true` threshold that safely implies the requested age. Contradictory statements reject every purpose |
| Driving | Requires one active matching category and an explicit positive jurisdictional assessment for every code, restriction, endorsement and disclosed EU administrative text. `NoDrivingConstraintRules` leaves driving unassessed but still allows identification and age |
| Status | Good, revoked and unknown are distinct. Revocation always rejects. Unknown status requires an explicit short-lived MSO allowance (at most one hour for the European profile, under Article 6 of the Regulation) |

`MdlProfileReceipt` reports the policy, document, evaluation time and status
assurance achieved. It is an issuer-claim result; device and session
authentication and the application's decision remain separate.

### US REAL ID

Select `ProfileKind::UsRealId` for general REAL ID verification. It requires:

- successful issuer signature, item digests, MSO validity and SSI certificate
  path, trust and status checks;
- issuer-authenticated `DHS_compliance` exactly `F` in
  `org.iso.18013.5.1.aamva` (absence, another namespace, the wrong type,
  lowercase or an EDL indicator do not substitute);
- an authorised US REAL ID issuer and effective US jurisdiction tied to the
  selected signer (`IssuerAuthorization::UsRealIdIssuer`), effective and within
  the configured observation age;
- current administrative validity and the selected credential-status policy.

It does not require TSA approval of the reader operator or a TSA mDL waiver.

Select `ProfileKind::UsRealIdFederalWaiver` for federal acceptance under the
waiver route in [6 CFR 37.8](https://www.ecfr.gov/current/title-6/chapter-I/part-37/subpart-A/section-37.8).
It additionally requires the 2021 ISO interpretation and current TSA approval
of the issuing state's waiver. Under [6 CFR 37.9](https://www.ecfr.gov/current/title-6/chapter-I/part-37/subpart-A/section-37.9),
TSA issues the state a certificate of waiver and publishes approvals on its
[mDL approval list](https://www.tsa.gov/real-id/mDL); effective dates, expiry,
conditions, suspension and termination all apply.

The library contains no list of approved states and fetches nothing. The
deployment distributes its approval mapping through an authenticated policy
service or signed bundle and supplies a current, signer-bound authorisation
through `MdlIssuerTrustProvider`. Unavailable or unassessed approval fails.
Selecting a waiver is a trusted service assertion, not cryptographic evidence.
Temporary lawful status is a separate optional claim. These rules do not
approve or certify a particular reader.

### European profile

The European policy requires a current authorised Union issuer, either a
qualified attestation or the public-sector authentic-source route in Article
3(2) of Regulation (EU) 2026/2266, and an explicit national or
mutual-recognition basis. Cross-border acceptance is never inferred from a
country code.

### Request policy

`validate_mdl_disclosure_request` checks the mDL document type, at most two age
thresholds and an explicit retention intention. Select `Forbid` for
transaction-only requests; any other choice requires a legal basis established
by the controller. Applications must enforce retention on storage and derived
data themselves.

## Age questions

A true `age_over_NN` answers an equal or lower requested threshold positively;
a false statement answers an equal or higher threshold negatively (2021 clause
7.2.5, draft 13.4.6). Inference in the other direction is undetermined. For
example, `age_over_21 = true` answers `age_over_18` positively, and
`age_over_21 = false` answers `age_over_65` negatively.

| Stage | API | Adds |
| --- | --- | --- |
| Witness selection | `match_mdl_age_disclosures` | Chooses the nearest eligible disclosed true statement, or else the nearest false one, for an original request target or declared alternative member. Contradictions fail |
| Issuer composition | `bind_mdl_profile_age` | Requires a successful profile receipt for the same document and an issuer-signed witness |
| Session composition | `bind_session_mdl_age` | Requires the authenticated document association from the atomic verifier and an identical trusted evaluation time |

`AtLeastRequested` and `BelowRequested` answer in opposite directions.
`Undetermined` and an absent witness mean insufficient information, never
false. Birth dates, `age_in_years` and other namespaces are not used as
substitutes. A statement refers to the authenticated MSO `validFrom`; a false
statement is never aged to the present. The standard recommends returning at
most two age statements; `returned_recommendation_exceeded` reports that
without rejecting. Selective disclosure cannot prove that no closer statement
exists in the credential.

A per-target age answer does not satisfy other requested fields, missing
documents, mandatory routes or other members of an alternative set.

## Batch acceptance

`assess_mdl_batch` evaluates a complete selected batch from an
`AuthenticatedRequestDocuments` owner and one successful profile receipt per
original association, in order, all at the same trusted time. Explicit reuse
may repeat a receipt; it never creates evidence of another credential. Each
document's certificate must satisfy the mDL certificate profile and match the
receipt's country and jurisdiction.

Policy and results are the generated `BatchAcceptancePolicy` and
`BatchAcceptanceOutcome` from
[`batch_acceptance.proto`](../crates/proto/schema/reallyme/mdoc/v1/batch_acceptance.proto).
Both choices are mandatory:

| Policy | Meaning |
| --- | --- |
| `ANSWERED` | An authenticated negative answer can cover an age query |
| `POSITIVE` | Every age target on the selected routes needs a positive answer |
| `REPORT_ONLY` | An exceeded response-size hint is reported only |
| `REJECT_EXCEEDED_HINT` | An exceeded hint on a selected request prevents acceptance |

A safe equivalent age statement can cover a direct target or a member of a
declared alternative set. Every member of a set must be covered by the same
document; the first complete declared set is used, and partial sets contribute
nothing. Direct coverage takes precedence. Documents never merge fields, and
every requested instance must pass.

`MdlBatchAssessment` exposes a generated summary with original indices,
instance counts, size assessments, uncovered fields and positive and negative
age counts. Only a complete accepted assessment yields an `AcceptedMdlBatch`
capability; decoding or editing a summary cannot create one. The comparison
budget is 8,388,608 semantic comparisons (a local resource limit).

## Aggregate batch operation

The aggregate operation accepts a generated `VerifyBatchRequest` and returns a
`VerifyBatchResponse`. Rust usage is described in
[Rust integration](rust_integration.md#aggregate-batch-operation) and native
usage in [native integration](native_integration.md#aggregate-verification).

| Command field | Meaning |
| --- | --- |
| `selection` | Generated `EncodeRequest`: profile, request order, retention intentions, draft alternatives, use cases and response-encryption parameters |
| `acceptance` | Age (`ANSWERED`/`POSITIVE`) and size-hint policy. Neither grants retention or legal acceptance |
| `associations` | Original request IDs paired with plain response positions or encrypted group and document positions. Positions are assignments to verify, not claims |
| `routes` | One document set per selected use case. Mandatory cases must be selected |
| `multiplicity`, `response_reuse` | Local policies. A reused document is one credential and must satisfy every associated request |

An explicit `UNIQUE_DOCUMENT_TYPE` association mode can omit the association
array: each plain document must match exactly one selected request of its
type, and several candidates return `AMBIGUOUS_RESPONSE`. Encrypted documents
keep their group's request binding. An absent mode requires explicit
associations; an unspecified or unknown mode is rejected.

`BatchVerificationProviders` supplies issuer path and status, a regional
profile and purpose per original request (including optional requests),
administrative status, jurisdictional rules, suite allowlists, recipient keys
for encrypted responses and optional reader signers. An empty
device-signature allowlist forbids device signatures while still allowing
P-256 device MAC; the issuer allowlist must be nonempty. Each advertised
encrypted response needs a matching `BatchRecipient`; private keys are never
command fields.

| Result | Meaning |
| --- | --- |
| `assessed` with disposition `ACCEPTED` | Every selected instance passed authentication, regional profile and batch policy at the trusted time |
| `assessed`, other disposition | Authentication and profile passed, but coverage, age or size policy failed. No values are returned |
| `no_documents` | The peer disclosed no document. No attribute value is implied |
| `invalid_request` | Decoding or command validation failed; no channel was activated |
| `failure` | Exchange, authentication, assignment, profile or resource failure. No values are returned |

Accepted results contain `BatchVerifiedAssociation` entries with original
indices, the verified device mechanism and only the exact authenticated values
chosen by the coverage routes, including age witnesses. An inferred positive
`age_over_18` therefore returns the issuer-signed `age_over_21 = true` witness
rather than an invented element.

Applications must treat only `ACCEPTED` together with their own relying-party
policy as admission, present only the returned values, and distinguish
negative answers from positive admission.

Binary command limit: 2 MiB, with 8 MiB decoded accounting and depth 16.
Returned results and projected field data each have a 2 MiB limit. These are
local resource limits.

## What policy results do not establish

Acceptance applies at one trusted evaluation time. It does not establish
holder consent, liveness, biological age, current driving privileges beyond
the assessed rules, multi-round age-query privacy, ongoing authorisation or
legal acceptance by any authority.
