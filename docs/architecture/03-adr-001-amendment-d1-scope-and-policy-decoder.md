# ADR-001 amendment — Delivery 1 link-local scope matching and policy-text decoder

**Status:** DRAFT. Not independently reviewed, not owner-approved as these bytes and not committed. It records two owner rulings (§2) and proposes the wording that implements them. Approval of this file, plan reconciliation, preflight, implementation and deployment remain separate gates. Plan-local source ID: **S15** (proposed).

**Owner rulings recorded (verbatim, session of 2 December 2026, reported by the owner in that session; not otherwise evidenced in the repository):**
- U1: "for U1 I will choose (B), enforced at match time, plus (C)".
- Decoder: "I decide option 1 for the decoder".
- OC-1 (deny-rule asymmetry in §2), after the author explained that applying zone equality to deny rules would let a scoped candidate bypass a zoneless deny: "Yes I confirm OC-1."

These are the owner's confirmations of direction and of the §2 deny-rule interpretation. They do not approve these bytes.

The owner did not state a rationale. The rationale in §1 is the author's reasoned reading of the sources and is labelled as such.

**Scope:** Delivery 1 only. Paired with no task-contract amendment: the approved task contract [S10](../tasks/01-delivery-1-manual-inspection-contract.md) §§6.2–6.3 already require every actual address, port and scope to be authorized, and this amendment narrows how one rule field is matched. It does not edit ADR-001 ([S9](01-adr-001-delivery-1-manual-inspection.md)), S10, S13, S14, the PRD or the overview. Where this amendment and S9 §6 differ in wording, §4 states which text governs.

**Authoring base:** branch `phase-01-delivery-1-manual-inspection`, HEAD `4ab967047a0b2c0465d2e02353996675d316a66a`, tree `267c3c8392033e8b6dc226a60cd5e93e4151d5a0`. At authoring start the working tree held one uncommitted change, the owner-authorized documentation-only plan status reconciliation (plan SHA-256 `d0399d028e58e70dceb76f2bb7862f278f3883d0a1d88e705c214f67a24fc9ed`). No code, test, schema or other source was changed by this authoring.

## 1. Context and effect on existing decisions

Observed at HEAD `4ab9670` (read directly):

| Fact | Locator |
| --- | --- |
| A rule's zone matches as `r.zone == "" \|\| r.zone == zone`, for allow and deny rules alike. A zoneless link-local allow therefore authorizes every interface scope. | `internal/policy/rules.go:530-538` |
| `Authorize` checks matching deny rules first, then allow rules; a policy not built by `NewPolicy` returns `ErrInvalidPolicy`. | `internal/policy/rules.go:444-475` |
| `NewRule` accepts a zone only for an IPv6 prefix inside `fe80::/10`, and accepts a zoneless link-local rule. | `internal/policy/rules.go:212-247` |
| The snapshot carries only `PolicyRecord{Digest, CanonicalText}` and checks only that the text hashes to the digest. No function rebuilds a `policy.Policy`; `grep 'func Parse\|func Decode\|func Unmarshal'` over `internal/policy` and `internal/registry` finds none. | `internal/registry/snapshot.go:142-150` |
| The only construction site outside tests is the CLI flag builder. | `internal/cli/configuration.go:667-693`, `758` |
| `docs/network-policy.md` contradicts itself: §2 says a scoped candidate "must also match the rule's interface scope", while §4 says a rule without a zone "matches with or without a scope". | `docs/network-policy.md:20`, `:48` |

Approved sources:

| Source | Text | Reading |
| --- | --- | --- |
| S9 §6 | allowlist "optionally narrowed by canonical configured target and IPv6 interface scope" (line 100) | Zone is an optional field of a rule. It does not say what an absent zone matches. |
| S9 §6 table | link-local: "scoped IPv6 must bind the approved interface" (line 107) | A scoped candidate is bound to an approved interface. |
| S9 §6 | "Connect to an already checked numeric address, with the selected port/scope" (line 114) | The dial uses the authorized scope. |
| S9 §6 / §11 | "Enlarging authority … requires Level 2 approval" (line 116); Level 2 includes "product-visible restrictions beyond this approved contract" (line 166) | Either direction of change needs an owner decision. |
| S10 §6.2 | "IPv4-mapped IPv6, scopes and overlapping classifications cannot bypass policy" (line 107) | A scope must not widen a grant. |
| S13 §2.1 | "The zone in the registered target and policy is the CLI namespace's probe-facing interface" (line 36); no "scope substitution" (line 37) | The approved Compose design already expects the policy to carry the zone for a scoped link-local dial. |
| S14 C-V03 | "wrong scope and missing grants must cause no contact" (line 77) | A scope mismatch is a no-contact case in the required evidence. |
| S9 §10 | policy "equivalent representations/enforcement code are Level 1 after approval" (line 157) | The decoder mechanism is Level 1; its placement is a scope matter. |

Author's reading (not an owner statement): the sources do not determine whether a zoneless allow covers scoped candidates, and the most permissive reading cannot be selected by default (plan §11). The owner resolved it as follows.

## 2. Decisions

| ID | Decision | Authority |
| --- | --- | --- |
| **D1-Z01** | **Scope matching at match time.** A candidate with a non-empty scope is authorized only by an **allow** rule whose zone equals that scope exactly (byte equality, case-sensitive). An allow rule without a zone matches only a candidate without a scope. A **deny** rule keeps its present matching: a deny without a zone matches every scope, and a deny with a zone matches only that scope. `NewRule` continues to accept zoneless rules. Non-link-local candidates have no scope, so their matching is unchanged. | LEVEL_2, owner ruling U1 (B). Narrows allow authority; does not narrow any deny. |
| **D1-Z02** | **Dial-side scope binding.** The dialer connects only to the exact (numeric address, port, scope) triple that was authorized. It never substitutes, defaults, infers, drops or re-derives a scope, and never dials a scoped candidate it cannot bind to that scope. The recorded contacted peer includes the scope. Required under every reading of U1. | LEVEL_2 owner ruling U1 (C); already implied by S9 §6 line 114 and S13 §2.1. |
| **D1-P01** | **Policy canonical-text decoder.** An additive, strict decoder in `internal/policy` rebuilds a `policy.Policy` from stored canonical text through `NewRule` and `NewPolicy`, and succeeds only if the rebuilt `CanonicalText()` equals the input byte for byte and the rebuilt `Digest()` equals the stored digest. Any failure returns no usable policy. No schema, `FormatVersion` or registry change. | Owner ruling "option 1". Mechanism LEVEL_1; the scope addition to a protected Chunk 6 package is owner-authorized by this ruling. The structured-persistence alternative (schema/`FormatVersion` change) is not selected and would be LEVEL_2. |

**Deny-rule asymmetry (OC-1, author's interpretation of D1-Z01, confirmed by the owner on 2 December 2026).** The ruling is stated for allow rules ("a link-local allow rule must name its zone"). Applying zone equality to deny rules too would stop a zoneless deny on `fe80::/10` from denying scoped candidates, which would enlarge authority and break deny precedence (S9 §6 line 100). The draft therefore leaves deny matching unchanged, and the owner confirmed that reading.

## 3. Requirements for the implementing step

**D1-Z01 and D1-Z02**
1. Matching: for an allow rule the zone test is `r.zone == zone`; for a deny rule it stays `r.zone == "" || r.zone == zone`. Prefix, port and target tests are unchanged.
2. Unchanged: `NewRule` validation, canonical rule text, `format=1`, `ClassificationTableVersion`, class acknowledgments, metadata overlay, deny precedence, `ErrInvalid*` meanings, and the digest of every existing policy. Authority is therefore fixed by the code version, not by the digest; D1 retains no inspection reports (`retained_by_application: false`), so no earlier report can carry a digest whose authority has since changed.
3. Consequence accepted by the owner's choice: a stored zoneless allow covering `fe80::/10` stays valid but authorizes only an unscoped link-local candidate. IPv4 `169.254.0.0/16` has no scope and is unaffected. Operators must write the zone on link-local allow rules; pilot documentation (S10 §4, usage guidance) must say so.
4. The dialer (plan Chunk 12) must apply D1-Z02, must not invent a scope for an unscoped IPv6 link-local candidate, and must record a candidate it cannot bind as a diagnostic without contacting it. How an unscoped link-local candidate is reported is a Level 1 choice.

**D1-P01**
1. Input is accepted only in the exact canonical form: header `policy format=1 classification=1`, `\n` line ends with a final newline, no `\r`, BOM, blank line, leading or trailing space, fixed field order, rule lines in canonical sorted order without duplicates, metadata-extension lines after rules. A header with another format or classification version is rejected with an error that names the stored and supported versions and tells the operator to replace the policy. (A future classification-table version bump therefore invalidates stored policies until re-imported; this is intended fail-closed behavior.)
2. The decoder is pure: no I/O, clock, environment, goroutines or network. Work and memory are linear in the input.
3. Failure returns the zero `Policy` (which `Authorize` rejects with `ErrInvalidPolicy`) and a distinguishable error. Callers map it to the existing policy configuration failure (S10 §6.1: missing or malformed policy is an execution error, never default or empty policy).
4. Exported names and file layout are Level 1. Proposed: `internal/policy/decode.go`, `decode_test.go`.
5. The registry, CLI, schema and `EffectiveSnapshot` types are not changed. The consumer is plan Chunk 12, which decodes `EffectiveSnapshot.Policy` once and captures the result immutably.

## 4. Governing text

This amendment governs, to the extent of any conflict: S9 §6 line 100 ("optionally narrowed by … IPv6 interface scope") as applied to allow rules and scoped candidates; plan §3.3 first bullet (same wording); `docs/network-policy.md` §§2, 4 and 12 (revised in the same draft set). S9, S10 and the PRD stay unedited and approved. If the owner rejects D1-Z01 or D1-P01, this file and the paired `docs/network-policy.md` and plan changes must be withdrawn together.

## 5. Requirement traceability

| Source | Disposition | Where |
| --- | --- | --- |
| PRD §6 network authority (line 88); FR-003; AC-011 probe portion; AC-014 | CURRENT_TASK | D1-Z01, D1-Z02, D1-P01; plan Chunks 11A and 12 |
| S9 §6; S10 §§6.2–6.3 | CURRENT_TASK | §§1–3 |
| V-07 (actual-address authority) | CURRENT_TASK | §6 |
| S13 §2.1 scoped IPv6 qualification; C-V03 | ALREADY_ACCEPTED, preserved | D1-Z02; real scoped dial evidence remains a Chunk 12/19/28 obligation and an environment gap (plan §11) |
| Webhook egress policy, history, scheduler | EXPLICITLY_DEFERRED (Delivery 2/3) | not touched |
| Classification table content (U2) | OUTSIDE this amendment | unchanged; a version bump has the §3 D1-P01.1 consequence |

## 6. Verification obligations (future; nothing here has run)

- **Scope matching:** zoneless allow does not authorize a scoped candidate (`ReasonNoGrant`); same-zone allow does; other-zone allow does not; zoneless deny still denies every scope; zoned deny does not deny another scope; mixed allow/deny ordering; unscoped link-local candidate; IPv4 `169.254.x.x` unchanged; golden digests and canonical text for existing test policies unchanged; the table-parity test (`TestDocumentedTableMatchesTable`) still passes.
- **Decoder:** round trip of generated policies (empty, merged ports, every acknowledgment combination, target, zone, metadata extensions, IPv6 forms); rejection of each non-canonical variant in §3 D1-P01.1, duplicate and unsorted lines, unknown kind/field/acknowledgment, host bits, mapped prefix, zone on a non-link-local prefix, deny with acknowledgments, port 0, stale or future header versions, digest mismatch; a fuzz property that any accepted input re-encodes to itself; failure returns an unusable policy.
- **Dial side (Chunk 12):** scope-mismatch and missing-grant cases cause no contact (S14 C-V03); contacted peer includes the scope; no scope substitution.
- Real scoped-IPv6 topology is unverified; if absent, report the access gap and do not silently skip (plan §11).

## 7. Open items and next boundary

- **OC-1** (deny-rule asymmetry in §2): confirmed by the owner; no open owner question remains in this draft.
- Level 1, for the implementer: decoder names, unscoped link-local reporting, optional CLI warning for a zoneless link-local allow.
- Next: independent review (`specification-readiness-authority`), owner approval and commit; then current affected preflight; then plan Chunk 11A, then Chunk 12. None starts automatically.
