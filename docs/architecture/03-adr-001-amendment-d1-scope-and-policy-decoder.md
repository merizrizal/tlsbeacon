# ADR-001 amendment — Delivery 1 link-local scope matching and policy-text decoder

**Status:** DRAFT. Committed as a draft; not owner-approved. A round-1 independent review returned `CHANGES_REQUESTED`, and this revision is an unreviewed remediation candidate that needs an independent round-2 re-review. It records the owner's rulings (§2 and the list below) and proposes the wording that implements them. Approval of this file, plan reconciliation, preflight, implementation and deployment remain separate gates. Plan-local source ID: **S15** (proposed). [Updated 2 December 2026: the round-2 re-review named above has been done and the owner approved the reviewed bytes; see the approval record below. The status words "DRAFT", "not owner-approved" and "unreviewed" describe this file before that record.]

**Approval record (2 December 2026):** After an independent round-2 draft-specification re-review (REMEDIATION pass, verdict `DRAFT_SPEC_READY`, Claude Code session `c1e648dc-ef29-4b66-bf43-3e3aa15a5bd1`, which differs from the author, round-1 reviewer and remediation sessions; its freshness rests on the owner's statement), the owner checked the three review subjects and approved them. Owner statement, reported by the owner in that session and not otherwise evidenced in the repository: "I have checked. And I approved them". The reviewed and approved bytes are those of commit `af44611c3954ae7bf4dff7a73c6f58dfb9b85f82` (tree `c260e075fbfdc6fa269d864dd8327554034b6e09`, branch `phase-01-delivery-1-manual-inspection`, parent `a0b4c17c6575097265b90b7ea5caece390a51a02`): this file `8737eb473e01519187a9b9aa1e61ecd796bdf8c7963ecb4d997ece1687243bee`, the execution plan `5b3f4b5819ad278f75e73e0d86f57315e0e6931f6248a95139db454270134144` and `docs/network-policy.md` `5e457a93fe3f1e5964b597ed7051c47e22231d85319f555d674b077da2e0f80d`. The approval is bound to those bytes. Adding this record changes this file's hash, so a later preflight must bind the hashes after the record and classify the record edit. The approval covers the text as reviewed, including §3 D1-Z01 item 5 (the consequence for a stored policy with zone `-`) and the accepted limit and Delivery 2 obligation of §3 D1-Z01 item 2. The reviewer's non-blocking observations SPEC-007 to SPEC-010 and PLAN-004 were not remediated before approval. Two of them concern statements in this file: SPEC-009 (the reason given at D1-P01 for not relying on the G3b statement misdescribes it; handoff 40 attributes G3b to the Chunk 11A ladder amendment, and its quote does not name placement) and SPEC-010 (the D-1 option text shown to the owner said that a stored zone-`-` policy "would no longer rebuild"; §3 D1-Z01 item 5 gives the corrected consequence). This approval does not authorize a preflight, an execution mode, Chunk 11A or Chunk 12 code, or deployment. Committing this record is a separate step. Elsewhere in this file, statements that this amendment awaits review or approval are superseded by this record as to review and approval only.

**Owner rulings recorded (verbatim, session of 2 December 2026, reported by the owner in that session; not otherwise evidenced in the repository):**
- U1: "for U1 I will choose (B), enforced at match time, plus (C)".
- Decoder: "I decide option 1 for the decoder".
- OC-1 (deny-rule asymmetry in §2), after the author explained that applying zone equality to deny rules would let a scoped candidate bypass a zoneless deny: "Yes I confirm OC-1."

**Owner rulings recorded in the remediation session of 2 December 2026 (reported by the owner in that session; not otherwise evidenced in the repository):**
- D-1 (zone text `-` aliases "no zone" in the canonical text): "I choose option 1", meaning Option 1 of the remediation handoff: `NewRule` rejects the zone text `-`, and the decoder maps `zone=-` to no zone (§3 D1-Z01 item 5).
- D-2 (unscoped IPv6 link-local candidate): the owner selected the option labelled "(a) Never contact (Recommended)" in the session's question dialog: such a candidate is never contacted and is recorded as a diagnostic.
- D-3 (placement of the decoder): the owner selected "Confirm Chunk 11A (Recommended)": the decoder is placed in plan Chunk 11A, a separate bounded step before Chunk 12.
- D-4 (matching-semantics visibility in reports): the owner selected "(b) Delivery 2 obligation (Recommended)": record a Delivery 2 obligation and accept the Delivery 1 limit stated in §3 D1-Z01 item 2.
- The options for D-2 to D-4 were presented with the remediation session's recommendation labels; the quoted text is the label the owner chose.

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
| **D1-Z01** | **Scope matching at match time.** A candidate with a non-empty scope is authorized only by an **allow** rule whose zone equals that scope exactly (byte equality, case-sensitive). An allow rule without a zone matches only a candidate without a scope. A **deny** rule keeps its present matching: a deny without a zone matches every scope, and a deny with a zone matches only that scope. `NewRule` continues to accept zoneless rules and rejects the zone text `-`, which the canonical text uses for an absent zone (§3 D1-Z01 item 5). Non-link-local candidates have no scope, so their matching is unchanged. | LEVEL_2, owner ruling U1 (B); the `-` rejection is owner ruling D-1 (Option 1). Narrows allow authority; does not narrow any deny. |
| **D1-Z02** | **Dial-side scope binding.** The dialer connects only to the exact (numeric address, port, scope) triple that was authorized. It never substitutes, defaults, infers, drops or re-derives a scope, and never dials a scoped candidate it cannot bind to that scope. An unscoped IPv6 link-local candidate is never contacted, even when `Authorize` allows it through a zoneless allow rule; it is recorded as a diagnostic. The recorded contacted peer includes the scope. Required under every reading of U1. | LEVEL_2 owner ruling U1 (C); already implied by S9 §6 line 114 and S13 §2.1. The unscoped-candidate rule is owner ruling D-2(a); it leaves deny matching and OC-1 unchanged. |
| **D1-P01** | **Policy canonical-text decoder.** An additive, strict decoder in `internal/policy` rebuilds a `policy.Policy` from stored canonical text through `NewRule` and `NewPolicy`, and succeeds only if the rebuilt `CanonicalText()` equals the input byte for byte and the rebuilt `Digest()` equals the stored digest. Any failure returns no usable policy. No schema, `FormatVersion` or registry change. | Owner ruling "option 1". Mechanism LEVEL_1. The ruling did not state where the work is placed; the owner confirmed on 2 December 2026 (D-3) that the scope addition to the protected Chunk 6 package `internal/policy` is placed in plan Chunk 11A, a separate bounded step before Chunk 12. The earlier statement "I authorize the changes" (handoff 40 §2, reported) is not relied on for placement, because its recorded scope is the plan status reconciliation. The structured-persistence alternative (schema/`FormatVersion` change) is not selected and would be LEVEL_2. |

**Deny-rule asymmetry (OC-1, author's interpretation of D1-Z01, confirmed by the owner on 2 December 2026).** The ruling is stated for allow rules ("a link-local allow rule must name its zone"). Applying zone equality to deny rules too would stop a zoneless deny on `fe80::/10` from denying scoped candidates, which would enlarge authority and break deny precedence (S9 §6 line 100). The draft therefore leaves deny matching unchanged, and the owner confirmed that reading.

## 3. Requirements for the implementing step

**D1-Z01 and D1-Z02**
1. Matching: for an allow rule the zone test is `r.zone == zone`; for a deny rule it stays `r.zone == "" || r.zone == zone`. Prefix, port and target tests are unchanged.
2. Unchanged: `NewRule` validation except the single narrowing in item 5, canonical rule text, `format=1`, `ClassificationTableVersion`, class acknowledgments, metadata overlay, deny precedence, `ErrInvalid*` meanings, and the digest of every policy that `NewRule` still accepts. Authority is therefore fixed by the code version, not by the digest. D1 retains no inspection reports in the application (`retained_by_application: false`), so no application-retained report can carry a digest whose authority has since changed. **Accepted limit (owner ruling D-4(b)):** the digest identifies the policy text, not the matching code version. A report saved by an operator outside the application can carry the same digest across different matching semantics, and S10 §7.2 `policy_context` does not identify the semantics version. **Delivery 2 obligation:** any retained history or exported report must bind the matching-semantics version, for example through an additive optional `policy_context` field (S10 §7.1 permits additive optional fields). Adding such a field earlier, in Chunks 16 and 17, is an optional Level 1 choice. S10 is not edited by this amendment.
3. Consequence accepted by the owner's choice: a stored zoneless allow covering `fe80::/10` stays valid but authorizes only an unscoped link-local candidate. IPv4 `169.254.0.0/16` has no scope and is unaffected. Operators must write the zone on link-local allow rules, and must write it exactly as the registered target spells its scope: zones are compared byte for byte, so a rule zone `2` does not match scope `eth0` and the candidate fails closed. Pilot documentation (S10 §4, usage guidance) must say so.
4. The dialer (plan Chunk 12) must apply D1-Z02 and must not invent a scope. An unscoped IPv6 link-local candidate (it can come only from resolver answers, because endpoint registration rejects an unscoped link-local literal with `ReasonZoneRequired`) is never contacted, even when a zoneless allow makes `Authorize` return `allowed`; the dialer, not the policy seam, enforces this. A candidate the dialer cannot bind to its scope is likewise recorded as a diagnostic without contact. How such a candidate is reported is a Level 1 choice. Deny matching is unchanged, so a zoned deny does not match an unscoped candidate (OC-1).
5. **Zone text `-` (owner ruling D-1, Option 1).** The canonical text writes an absent zone as `zone=-`, and `-` is otherwise valid zone text (1 to 15 bytes of letters, digits, `.`, `-`, `_`). Without a change, a rule with zone `-` and a zoneless rule would have equal canonical text and digest but different matching, so no decoder could be faithful. `NewRule` therefore rejects the zone text `-` with `ErrInvalidRule`, for allow and deny rules alike; the canonical text is then injective for zones, and the decoder maps `zone=-` to no zone. This is the one token narrowing of accepted rule input. Consequences to state in the implementation and the pilot guidance:
   - A policy stored before this step with a rule zone `-` (reachable through `--allow … zone=-` or `--deny … zone=-`) cannot be told apart from a zoneless rule: its stored text is byte-identical, so it decodes as a zoneless rule and passes the text and digest checks. Its effective authority changes: a zone-`-` deny becomes a zoneless deny (it denies every scope, which is narrower authority), and a zone-`-` allow becomes a zoneless allow (it authorizes only unscoped candidates, which the dialer never contacts under D1-Z02). Neither enlarges authority to a scoped candidate. Operators who used zone `-` should replace the policy; a pilot with no such stored policy is unaffected.
   - An interface literally named `-` cannot be used in a policy rule.
   - Candidate validation need not change: a candidate scope `-` matches no allow rule, because no rule can carry that zone, and a zoneless deny still matches it. Whether to also reject such a candidate as `ErrInvalidCandidate` is a Level 1 choice.
   - Endpoint registration validates zone text separately and still accepts `%-`; such a target can be registered but never authorized. A registration-side rejection is outside plan Chunk 11A's file boundary and is not required.
   - Changing the absent-zone marker instead would change every digest and need a `format` bump (Level 2). It is not selected.

**D1-P01**
1. Input is accepted only in the exact canonical form: header `policy format=1 classification=1`, `\n` line ends with a final newline, no `\r`, BOM, blank line, leading or trailing space, fixed field order, rule lines in canonical sorted order without duplicates, metadata-extension lines after rules. In a rule line, `acks=-`, `target=-` and `zone=-` decode as an empty acknowledgment set, no target and no zone; because `NewRule` rejects the zone text `-` (D1-Z01 item 5), the decoded zone is exactly the original. A header with another format or classification version is rejected with an error that names the stored and supported versions and tells the operator to replace the policy. (A future classification-table version bump therefore invalidates stored policies until re-imported; this is intended fail-closed behavior.)
2. The decoder is pure: no I/O, clock, environment, goroutines or network. Memory is linear in the input and work is O(n log n), because the rebuild through `NewPolicy` sorts the rules and port ranges. An input-size sanity bound, checked before parsing, is a Level 1 choice for the implementer.
3. Failure returns the zero `Policy` (which `Authorize` rejects with `ErrInvalidPolicy`) and a distinguishable error. Callers map it to the existing policy configuration failure (S10 §6.1: missing or malformed policy is an execution error, never default or empty policy).
4. Exported names and file layout are Level 1. Proposed: `internal/policy/decode.go`, `decode_test.go`.
5. The registry, CLI, schema and `EffectiveSnapshot` types are not changed. The consumer is plan Chunk 12, which decodes `EffectiveSnapshot.Policy` once and captures the result immutably.

## 4. Governing text

This amendment governs, to the extent of any conflict: S9 §6 line 100 ("optionally narrowed by … IPv6 interface scope") as applied to allow rules and scoped candidates; plan §3.3 first bullet (same wording); `docs/network-policy.md` §§2, 4, 5, 6, 6.1, 11 and 12 (revised in the same draft set). S9, S10 and the PRD stay unedited and approved. If the owner rejects D1-Z01 or D1-P01, this file and the paired `docs/network-policy.md` and plan changes must be withdrawn together.

## 5. Requirement traceability

| Source | Disposition | Where |
| --- | --- | --- |
| PRD §6 network authority (line 88); AC-011 probe portion; AC-014 | CURRENT_TASK | D1-Z01, D1-Z02, D1-P01; plan Chunks 11A and 12 (plan §5 PRD §6 row lists 11A) |
| FR-003 | CURRENT_TASK, carried by Chunk 12 onward (plan §5); Chunk 11A is not claimed for FR-003 | D1-Z02; plan Chunk 12 |
| S9 §6; S10 §§6.2–6.3 | CURRENT_TASK | §§1–3 |
| V-07 (actual-address authority) | CURRENT_TASK | §6 |
| S13 §2.1 scoped IPv6 qualification; C-V03 | CURRENT_TASK (future evidence; S10 line 166: there is no `ALREADY_ACCEPTED` implementation) | D1-Z02; real scoped dial evidence remains a Chunk 12/19/28 obligation and an environment gap (plan §11) |
| Webhook egress policy, history, scheduler | EXPLICITLY_DEFERRED (Delivery 2/3) | not touched |
| Classification table content (U2) | OUTSIDE this amendment | unchanged; a version bump has the §3 D1-P01.1 consequence |

## 6. Verification obligations (future; nothing here has run)

- **Scope matching:** zoneless allow does not authorize a scoped candidate (`ReasonNoGrant`); same-zone allow does; other-zone allow does not; zoneless deny still denies every scope; zoned deny does not deny another scope; mixed allow/deny ordering; unscoped link-local candidate (a zoneless allow authorizes it, a zoned deny does not match it, a zoneless deny denies it); IPv4 `169.254.x.x` unchanged; golden digests and canonical text for existing test policies unchanged; the table-parity test (`TestDocumentedTableMatchesTable`) still passes.
- **Zone text `-` (D1-Z01 item 5):** `NewRule` rejects zone `-` with `ErrInvalidRule` for an allow rule and for a deny rule; a zone such as `--`, `a-` or `eth0` is still accepted; a zoneless rule still builds; a candidate scope `-` matches no allow rule and is still denied by a zoneless deny.
- **Decoder:** round trip of generated policies (empty, merged ports, every acknowledgment combination, target, zone, metadata extensions, IPv6 forms) that compares **matching behavior** as well as text: for each generated policy, `Authorize` decisions of the decoded and the original policy must be equal over generated candidates (including scopes `""`, a matching zone and a different zone), not only `CanonicalText()` and `Digest()`; a rule line with `zone=-` decodes as no zone; rejection of each non-canonical variant in §3 D1-P01.1, duplicate and unsorted lines, unknown kind/field/acknowledgment, host bits, mapped prefix, zone on a non-link-local prefix, deny with acknowledgments, port 0, stale or future header versions, digest mismatch; a fuzz property that any accepted input re-encodes to itself; failure returns an unusable policy.
- **Dial side (Chunk 12):** scope-mismatch and missing-grant cases cause no contact (S14 C-V03); contacted peer includes the scope; no scope substitution; an unscoped IPv6 link-local candidate is never contacted and is recorded as a diagnostic, including when a zoneless allow makes `Authorize` return `allowed` (D1-Z02, D-2(a)).
- Real scoped-IPv6 topology is unverified; if absent, report the access gap and do not silently skip (plan §11).

## 7. Open items and next boundary

- **OC-1** (deny-rule asymmetry in §2): confirmed by the owner. D-1 to D-4 are recorded in the header; no open owner question remains in this draft.
- **Delivery 2 obligation (D-4(b)):** retained history or exported reports must bind the matching-semantics version (§3 D1-Z01 item 2).
- Level 1, for the implementer: decoder names, an input-size sanity bound, unscoped link-local reporting, whether a candidate scope `-` is also rejected as `ErrInvalidCandidate`, an optional CLI warning for a zoneless link-local allow, an optional additive `policy_context` semantics field in Chunks 16 and 17.
- Next: independent review (`specification-readiness-authority`), owner approval and commit; then current affected preflight; then plan Chunk 11A, then Chunk 12. None starts automatically. [Updated 2 December 2026: the independent review and the owner approval are done (approval record at the top of this file). Still outstanding, each separate: commit of the approval record, current affected preflight, plan Chunk 11A, then Chunk 12.]
