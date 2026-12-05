# ADR-001 Amendment 04, Part A (DRAFT rev 20): D1 presented peer-chain evidence

**Status:** DRAFT. Not approved as content, not committed, not authority. This file is untracked. It is Part A of the split approved in the conversation (decision D-t). Part A covers the presented-chain record and its capture from the peer's certificates. The refusal and stop boundary is deferred to Part B (`docs/architecture/04b-adr-001-amendment-d1-refusal-stop-boundary-DEFERRED-draft.md`, untracked, not part of this amendment). Revision 20 applies the independent review of revision 19 (`DRAFT_SPEC_READY`, with non-blocking items NB-1 to NB-5). Earlier revisions recorded the owner's acceptance of Part A's three points and restored the question wording of D-t, D-u and D-v. Owner approval of the split does not approve this text. Approval needs an independent review of these exact bytes, an owner approval record quoting the owner's exact words with their questions and bound to the reviewed hashes, then a commit. Only after that may an affected preflight for Chunk 14A run.

**Base:** HEAD `c1c668eb3192b4e4d236e0a0338bbea226a9d707`, tree `96c6b133171ed529141f93723bef653d1f13a714`. The tree is clean apart from this untracked draft and its deferred companion.

**Governing identities at the base:** plan `607dd344…` (post-record), S10 task contract `docs/tasks/01-delivery-1-manual-inspection-contract.md` `ecc933cc…`, S9 ADR `docs/architecture/01-adr-001-delivery-1-manual-inspection.md` `66f58626…`, S12 overview `2aabd6f3…`, S13 `0dabf9a0…`, S14 `024e7608…`, S15 `f47087c8…` (see section 9), `docs/network-policy.md` `e9b186da…`, PRD v0.2 `cb1e3fae…`. Hash method: SHA-256 of blob content, `git show HEAD:<path> | sha256sum`. These are not git object IDs. The Go toolchain is go1.27.4, matching `go.mod` line 3.

**Reason for the amendment:** D1 path validation must use the peer's actually presented intermediates. The committed probe (Chunk 13) keeps only the leaf. Without this amendment, Chunk 15 would produce false path failures for chains that include intermediates.

## 1. Source obligations

- S10 §6.3, line 120: "Use selected roots and actually available peer intermediates only." Also: "a chain-build failure alone does not prove a missing intermediate, wrong server configuration or specific remote cause."
- S10 §6.3, line 121: "If bytes cannot be parsed/assessed, preserve known diagnostics and mark affected fields/dimensions unavailable instead of inventing a negative certificate result."
- Plan §3.2: "Peer intermediates are candidates, not roots."
- Plan §3.6: "Already-invalid intermediate paths must fail now."
- ADR-001 §7 (`docs/architecture/01-adr-001-delivery-1-manual-inspection.md`, line 130): path validity is assessed independently of identity, and path failure must not suppress known leaf or identity findings.

Part A changes product behaviour in one place: the presented-chain record. It adds no output and no stop rule. The refusal and stop boundary is Part B.

## 2. Normative contract (Part A)

**Record and status.** `probe.Certificate` (leaf DER and `ObservedAt`) is unchanged. `TLSStage` gains a presented-chain record beside `Observation` and `Reason`. Its status is `presented` (a list of zero or more intermediate DER values, in peer-presented order, leaf excluded) or `unavailable` with a reason. An unavailable chain carries no instant.

**Source.** The callback `VerifyPeerCertificate` receives the `rawCerts` argument: the peer-presented certificates in wire order, with the leaf at index 0 (`crypto/tls/handshake_client.go:1191–1192`). The callback leaf is the first entry of that list. The library parses every presented certificate before it calls the callback (`handshake_client.go:1105–1121`). Under `InsecureSkipVerify` the library performs no path verification (`handshake_client.go:1153–1154`). The intermediates are therefore presented data, not verified data. They are the entries after index 0. They are not `verifiedChains`, which is nil under `InsecureSkipVerify`.

**Wire leaf.** The wire leaf is captured only by the TLS 1.2 tap (`internal/probe/tls.go:81–147`; the leaf is read at 141–144 and parsed at 151–169). TLS 1.3 records are encrypted, so there is no wire leaf on TLS 1.3 (`tls.go:78–80`).

**Capture.** The probe copies each intermediate inside the callback, as the committed code copies the leaf (`internal/probe/tls.go:191–194`). The library owns the buffers behind the callback's arguments, and later handshake records can overwrite them. The chain is captured on the first callback call, and a later call does not replace it. Part A does not use the wire copies of the intermediates.

**Instant.** A presented chain takes the `ObservedAt` of the Certificate that `selectEvidence` chooses: the wire copy when both agree, otherwise the copy it selects (`tls.go:225–236`).

**Leaf rule (decision D-a, unchanged).** When both leaf copies are captured and differ, the leaf is withheld, as `selectEvidence` already does (`internal/probe/tls.go:225–236`). Neither copy is preferred.

**Pure function.** `selectChain` is a new pure function beside `selectEvidence` in `internal/probe/tls.go`. Its inputs are the wire leaf (nil if none), the full callback list in wire order (empty if the callback did not run; entry 0 is the callback leaf, and the intermediates are the entries after index 0), and the result of `selectEvidence`. Its output is the chain status and reason. It has no I/O.

**Reason order (Part A).** The first matching condition sets the chain outcome:
1. Both leaf copies captured and differ: leaf `unavailable` (existing reason); chain `unavailable` with the reason "the leaf copies differ, so no chain is reported".
2. The callback did not run, or the full callback list is empty: chain `unavailable` with the reason "no callback-captured certificate chain". This covers every failure before the callback within the TLS stage, including handshake failures and stalls, and it does not depend on classifying the failure. A failure before the TLS stage starts (for example, a dial failure) produces no `TLSStage`, so it has no chain record. A real handshake rejects an unparseable or library-rejected intermediate before the callback, so such a case also falls here.
3. The full callback list is non-empty, but its entry 0 is zero-length: chain `unavailable` with the reason "no leaf captured". This is defensive and unit-only. The callback leaf is entry 0 of a non-empty list. The library parses every entry before the callback (`handshake_client.go:1105–1121`), so a zero-length entry 0 is rejected first, and the rule is unreachable in a real handshake. The empty-list rejection (`handshake_client.go:648–650`, `handshake_client_tls13.go:628–631`) covers an empty list. The seam treats a zero-length entry 0 as "no leaf". It does not define an unparseable entry 0, because the library rejects one before the callback.
4. A callback-captured intermediate does not parse as X.509: chain `unavailable` with the reason "a presented intermediate does not parse as X.509". This is a unit-level case only, because the library parses every certificate before the callback and rejects such an intermediate first (rule 2).
5. Otherwise the chain is `presented`, from the callback's entries after index 0. A list of zero intermediates (a leaf-only certificate) is presented with zero intermediates.

**Stop and failure behaviour (committed, unchanged).** The stop rule is the committed one: `Stop` is true when a leaf copy was captured, even when copies differ and the leaf is withheld (`observeTLS`, `internal/probe/tls.go:206`). `Failure`, the default `Reason` and the candidate loop are as committed. Part A adds no new stop and no new failure classification.

**Failures after the callback (decision D-o, evidence only).** A failure after the callback keeps the chain the callback captured, under rule 5. This is consistent with the committed stop rule, because the callback captured a leaf.

**Interim fall-through (decision D-u).** Until Part B is approved, a handshake that fails before any certificate evidence (a wire leaf or a callback copy) keeps the committed behaviour, and the candidate loop may try another address. A handshake that fails after a wire leaf was captured stops under the committed rule. The owner accepts this interim gap, which is the gap that D-h (b) would close (section 9).

**Presented data only.** Every presented entry is data, including a presented self-signed root. None is added to a root pool, trusted, or fetched (no AIA and no root download). Path verification is not performed in Part A. Chunk 15 consumes the record and must fail parseable invalid intermediates.

**Source basis.** Callback and the library's parse order: `handshake_client.go:1105–1121`, `1191–1192`. TLS 1.2 callback timing: the Certificate read at `handshake_client.go:641–644`, the next read at `654`, verification at `684`. TLS 1.3 verification: `handshake_client_tls13.go:636`. Committed stop rule: `internal/probe/tls.go:206`. Leaf selection: `tls.go:225–236`. Leaf copy pattern: `tls.go:191–194`. `InsecureSkipVerify` skips path verification: `handshake_client.go:1153–1154`.

## 3. Invariants preserved

- `InsecureSkipVerify` stays confined to `probeTLSConfig`. The structural AST test `TestTLSConfigurationStaysInsideTheStage` (`internal/probe/tls_test.go`, from line 530) guards this.
- Behavioural checks, unchanged: no client certificate requested or sent (`TestClientCertificateRequestPresentsNoCredentials`, line 249); no ALPN offer and no application byte (`TestTLSHandshakeCapturesEvidenceAndSendsNoApplicationData`, line 99).
- The committed leaf rule and its assertion (`tls_capture_test.go:208–211`) are unchanged.
- Chunk 14 consumes only the leaf. The chain is not an input to `AssessTime`.
- Standard library only. No `go.mod` or `go.sum` change.

## 4. Explicit exclusions

- No new stop rule, no refusal classification, and no change to `Stop`, `Failure` or the default `Reason`. These are committed, or belong to Part B.
- No wire-copy chain. The wire copies of intermediates are not presented. On TLS 1.2, a complete Certificate message whose leaf parses, followed by an alert or a stall before the callback, keeps the wire leaf (`Stop` true) and leaves the chain unavailable under rule 2. Unavailable here means that no callback copy exists. It does not mean zero intermediates. The owner accepted this as a known gap on the recommendation in the conversation (section 9).
- No change to `internal/probe/dial.go` behaviour or its comments. The committed comments stay accurate, because the stop rule is unchanged.
- No path verification, identity matching, trust import, policy, DNS, CLI, JSON, database, or `internal/assessment` change.
- No count cap (decision D-b). The effective bound is the library's limit on a Certificate message, 262144 bytes (`crypto/tls/common.go:72`, enforced at `conn.go:1103–1114`).

## 5. Proposed file scope (for authorization only)

- Modify: `internal/probe/tls.go` (the presented-chain record on `TLSStage`, the pure `selectChain`, the capture in the callback with copies, and the reason order in section 2).
- Add tests in: `internal/probe/tls_test.go` and `internal/probe/tls_capture_test.go`. No existing assertion may change.
- Test-only: `internal/testfixture/tls.go`, adding:
  - (a) intermediate-CA issuance with ECDSA keys;
  - (b) an accessor returning the CA certificate DER and the intermediate DER, because the CA fields are unexported;
  - (c) a leaf served with its presented chain, through `tls.Server`;
  - (d) for the RSA and oversized-message cases in section 8 only: an RSA intermediate with a key above 8192 bits, and a Certificate message over 262144 bytes. The fixture uses only ECDSA keys, and `tls13.go` is out of scope. If (d) cannot be built, the case is recorded as not constructible under D-m at Chunk 14A, with the reason and the seam that covers its class.
- Not in scope: `internal/probe/dial.go`, `dial_test.go`, `internal/testfixture/tls13.go`.

## 6. Revalidation impact

- Chunk 13 blobs (committed `d1475c5`) expected to change: `internal/probe/tls.go` (`700f6ab2…`), `internal/testfixture/tls.go` (`77b6391b…`), and any test file that gains tests (`internal/probe/tls_test.go`, `aabf35c2…`; `internal/probe/tls_capture_test.go`, `594c780f…`). The exact set is confirmed at the preflight.
- Expected unchanged: `dial.go` (`2cace677…`), `dial_test.go` (`748c2b50…`), `tls13.go` (`5f5b4f7c…`), and the Chunk 14 blobs `internal/assessment/time.go` (`a3236187…`) and `time_test.go` (`2eb0aa8c…`).
- Chunks 1–12 are unaffected.
- All existing Chunk 13 and Chunk 14 assertions must pass unchanged.

## 7. Proposed plan change (draft text, NOT applied to the plan)

Insert after Chunk 14 and before Chunk 15, with the same kind of insertion note as Chunk 11A.

### Chunk 14A: Presented peer-chain record (Part A, proposed insertion)

- **Status:** a proposed plan amendment, placed the way Chunk 11A was placed. Not approved and not authorized. No preflight. No execution mode.
- **Goal / requirements:** record the server's presented intermediates from the callback, with copies, so that Chunk 15 can assess the server-authentication path. S10 §6.3, FR-004/005, AC-004 prerequisite, V-05.
- **Entry / dependencies:** Chunk 14 exit (commit `c1c668e`). Amendment 04 Part A approved and committed. A current affected preflight in a fresh session, which confirms the callback order in section 2 against `crypto/tls` and the committed stop rule. Demonstrate the callback behaviour as the Chunk 13 feasibility rule at plan line 628 requires.
- **Proposed files:** as section 5.
- **Tasks:**
  - [ ] Add the presented-chain record, the pure `selectChain`, and the capture with copies in the callback.
  - [ ] Implement the reason order in section 2.
  - [ ] Add the fixture support in section 5.
  - [ ] Implement the tests in section 8, and record each as passing, not constructible, or contradicted.
- **Validation / intended evidence:** `UNIT(probe)` for the full package, `BUILD`, discovery and uncached JSON. All existing Chunk 13 and Chunk 14 assertions pass unchanged.
- **Post-work / repair:** GATE. Audit the invariants in section 3. Review the complete current-chunk diff per plan §8.2(2), including staged, unstaged and untracked content.
- **Safe state / excluded:** presented data only; no path verification, trust import, AIA or root fetch; no change to `Stop`, `Failure` or `Reason`; no output.
- **Risk / rollback:** the chain record is internal and unused until Chunk 15. The interim fall-through (D-u) is an accepted gap until Part B. Rollback reverts this chunk's delta only.
- **Handoff / exit:** every section 8 case is passing, or recorded as not constructible under D-m, with the reason it could not be built and the seam that covers its class. Any contradicted outcome is reported to the owner before the approval record changes. Chunk 15 may then be preflighted.

**Chunk 15 entry (proposed change):** "Chunk 14 and Chunk 14A exit" instead of "Chunk 14 exit".

**§7 dependency table (proposed):** add `14A | Presented peer-chain record (inserted by proposed amendment, as 11A was) | 14 | 0.5–1 (proposed planning estimate, not a gate)`. Change the row for Chunk 15 to depend on `14A`. The subtotal would become 13.5–25.75 (13–24.75 plus 0.5–1). The §7 sentence at plan line 348 lists "including inserted Chunk 11A at 0.5–1", and it would need a 14A clause as well.

**Coverage rows (proposed, explicit, as the plan lists inserted chunks):** add 14A to FR-004 (plan line 247, proposed as "13, 14A, 15–17"), FR-005 (line 248), AC-004 (line 258) and V-05 (§6.2, line 324).

## 8. Tests (future evidence, not executed)

- TLS 1.2, callback path: 0, 1 and 2 intermediates. Leaf excluded. Presented order kept. Byte-equal to the fixture chain.
- TLS 1.3, callback path: the same three cases.
- Copy check: after the probe returns, the intermediate bytes in the record equal the fixture chain, for TLS 1.2 and TLS 1.3 with two intermediates. This guards against overwriting of library-owned buffers.
- Mutation check, recorded at Chunk 14A: with the copy removed from the callback, the copy check must fail. If it does not, the copy check does not guard the risk, and it is replaced by a fixture that forces the library buffer to be reused. Detection strength is UNCONFIRMED until run.
- Leaf-only callback-captured certificate: presented with zero intermediates.
- Leaf copies differ: leaf and chain unavailable, with the reason in section 2. Tested at the pure `selectEvidence` and `selectChain` seam, because a real handshake cannot produce differing copies.
- Rule 2 with existing fixtures for handshakes that fail before the callback (`PartialCertificateThenAlert`, `UnsupportedVersion`, `NonTLSReply`, and a stall): chain unavailable with "no callback-captured certificate chain". No wire chain is presented. On TLS 1.2, `PartialCertificateThenAlert` sends a complete Certificate record with the leaf before the alert (`testfixture/tls.go:241–251`, `certificateRecord`), so the wire leaf is captured (observation certificate, `Stop` true) and the chain is unavailable under rule 2. `PartialCertificate` without the alert stalls after the same record, with the same outcome (`Stop` true, per `tls.go:206`). `Stall`, `UnsupportedVersion` and `NonTLSReply` send no certificate: observation unavailable, `Stop` false, and the chain is unavailable under rule 2.
- Rule 2 with a real intermediate that the library rejects before the callback: an RSA intermediate above 8192 bits (section 5(d)). Expected on TLS 1.2: the wire leaf is captured (observation certificate, `Stop` true), and the chain is unavailable with rule 2's reason. Expected on TLS 1.3: no evidence (`Stop` false), and the chain is unavailable with rule 2's reason. The rejection is at `handshake_client.go:1113–1118`, before the callback at 1191. Constructibility is UNCONFIRMED until run.
- Rule 2 with a Certificate message over 262144 bytes (the library limit, D-b; section 5(d)), on TLS 1.2 and TLS 1.3. Expected: no wire leaf and no callback leaf; observation unavailable; chain unavailable under rule 2; the transport failure kept; `Stop` false. Constructibility is UNCONFIRMED until run. Evidence is FUTURE_IMPLEMENTATION.
- Rule 3 and rule 4: unit cases on `selectChain`, because a real handshake reaches neither.
- Failure after the callback: the callback chain is presented, and the stop follows the committed rule. Constructibility on each version is UNCONFIRMED until run.
- Committed `Stop`, `Reason` and `Failure` assertions, and all Chunk 13 and Chunk 14 assertions, pass unchanged.
- Structural test `TestTLSConfigurationStaysInsideTheStage` unchanged. Behavioural checks unchanged.

## 9. Governance, owner decisions and open items

**Path:** independent review of these exact bytes (fresh agent or session, `DRAFT_SPEC_READY` needed) → owner approval record quoting the owner's exact words, with the question as presented, bound to the reviewed hashes → commit of the approved Part A and the plan insertion → current affected preflight for Chunk 14A in a fresh session → separate execution authorization with a mode → Chunk 14A execution → Chunk 15 preflight in a fresh session. Part B follows the same path, after Chunk 14A execution evidence (D-v).

**Owner decisions that Part A relies on.** Each row reproduces the question as presented in the conversation and the owner's words as recorded. The approval record must quote the owner's words exactly, with the question.

| Label | Question as presented | Owner words as recorded | Selected option | Authority | How Part A uses it |
| --- | --- | --- | --- | --- | --- |
| D-a | Leaf rule when the wire and callback leaf copies differ: (a) withhold the leaf and the chain, as committed; (b) keep the leaf and withhold only the chain | "(a)" | (a) | LEVEL_2 | Section 2, leaf rule and reason rule 1 |
| D-b | Count bound on presented intermediates: (a) 10; (b) no count cap, with the library limit as the effective bound. Reconfirmed after this corrected consequence: on both TLS versions, a Certificate message over 256 KiB gives no leaf and no chain, the observation is unavailable, and the transport failure is kept. The 1 MiB limit bounds only the tap buffer | "(b)" (earlier message), then "2. I reconfirmed" | (b) | LEVEL_2 | Section 4: no count cap; the effective bound is the library's 262144-byte limit |
| D-m | Cases that cannot be built on TLS 1.2 or TLS 1.3 are accepted as not constructible, with class-level coverage through the pure seam and the cases that can be built. Applies to both TLS versions | "My decision is to follow the recommendation" (round 7 targeted review) | Accepted as recorded | LEVEL_2 | Section 7, handoff: each non-constructible case is recorded at Chunk 14A with the reason it could not be built and the seam that covers its class |
| D-o | Ruling G1, failures after the callback: (a) refusals also apply after the callback, so captured evidence is withheld; (b) refusals apply only before the callback, and a later failure keeps the captured evidence under rule 6 (the conversation's numbering) with the stop rules | "I agree with the recommendation" | (b) | LEVEL_2 | Section 2, failures after the callback. Part A keeps the evidence-keeping outcome only, under its rule 5 |
| D-h | Fall-through after a refusal: (a) keep the committed fall-through; (b) stop after a refusal, so a later candidate cannot supply the healthy result. The recommendation presented in round 5 was: "stop after a refusal, so a later address can't supply the healthy result" | "I choose to follow the recommendation" (round 5) | (b) | LEVEL_2 | Part A does not implement option (b). Part A keeps the committed fall-through as the interim, and D-u records that gap |
| D-t | Approve the split as described above, or keep the single amendment and revise again | "I approve and accept them, I confirm it" | Split approved | LEVEL_2 | Part A is the only content this amendment proposes for approval |
| D-u | Accept the interim fall-through after refusals until the second amendment | "I approve and accept them, I confirm it" (reply to the split question); "I will also accept Part A, I am following the recommendation" (reply to the recommendation, which covers the wider scope) | Accepted | LEVEL_2 | Section 2. This is the gap that D-h option (b) would close. Part B revisits it |
| D-v | Confirm the refusal and stop boundary moves to the second amendment after Chunk 14A's execution | "I approve and accept them, I confirm it" | Deferred | LEVEL_2 | The refusal and stop decisions (D-j, D-k, D-p, D-r and the open G-1, G-2 and G-3 items) are reopened in Part B |

The owner phrase "I approve and accept them, I confirm it" is the single message that approved the split. The approval record quotes that message for D-t, D-u and D-v. It is not approval of the Part A text.

**Owner decisions on the split and Part A (recorded in the conversation, not in this text).** The recommendation's "Defer to a second amendment" bullet, in the message that asked for approval, deferred "the TLS 1.2 wire chain on a stall" to the second amendment. Its "Approve now" bullet described the approved part as "the presented-chain record, the leaf rule (D-a), and a chain taken only from a successful callback verification". Both phrases are in those bullets, not in the numbered questions. The numbered questions were: "1. Approve the split as described above, or keep the single amendment and revise again. 2. Accept the interim fall-through after refusals until the second amendment. 3. Confirm the refusal and stop boundary moves to the second amendment after Chunk 14A's execution." Part A takes the chain from the callback's list on the first callback call, as presented data, with no path verification (section 2). Item 2 says "after refusals", while Part A's D-u covers every failure before any certificate evidence, which includes refusals. The recommendation that followed asked "If you accept all three": the chain source as Part A states it, the wider D-u scope, and the wire-copy limit in section 4. The owner replied "I will also accept Part A, I am following the recommendation". The approval record quotes the questions as asked and the owner's words as given.

Author's reading, not an owner statement: the conversation's rule 6 (D-o) corresponds to Part A's rule 5, the presented chain. The selected option of each row is shown in the "Selected option" column.

**Governance history (verified by `git show <commit>:<path> | sha256sum`).**

| Commit | Plan | `network-policy.md` | S15 (`docs/architecture/03-…`) |
| --- | --- | --- | --- |
| `af44611` (owner-approved bytes) | `5b3f4b58…` | `5e457a93…` | `8737eb47…` |
| `13187db` (changed all three) | `6d88c7be…` | `37e31858…` | `f47087c8…` |
| `cad2e91` (Chunk 11A code) | `9c19a71b…` | `e9b186da…` | `f47087c8…` |
| `c1c668e` (HEAD) | `607dd344…` | `e9b186da…` | `f47087c8…` |

The owner's approval of S15 and its related documents was recorded against the `af44611` bytes. The current S15 and plan bytes differ from those. The approval record must name the S15 bytes approved and bind the post-record hashes.

**Part B (deferred, untracked).** `docs/architecture/04b-adr-001-amendment-d1-refusal-stop-boundary-DEFERRED-draft.md` (SHA-256 `c6ea4cae…`) holds the refusal and stop boundary of revision 13, with its open findings and the open items G-1, G-2 and G-3. It is not part of this amendment.

**Wire-copy limit (accepted by the owner, see the owner decisions above).** The governing text bears on the choice: S10 §6.3 line 120, "Use selected roots and actually available peer intermediates only."; and line 121, "A partial handshake may provide usable certificate evidence; retain it and the failed transport." On TLS 1.2, the intermediates are in the complete Certificate message that the tap reads, and Part A does not retain them when the handshake then fails before the callback. The split deferred the TLS 1.2 wire chain on a stall to the second amendment. The owner accepted the limit as a known gap, and the second amendment may revisit it. If that amendment presents wire-copy intermediates, the draft changes materially and needs a new review.

**Open-item ledger (rev 19).**
- U-1 (question wording): closed. The three questions were checked against the conversation in the rev 18 review.
- U-2 (verbatim owner words): open for D-a, D-b, D-h, D-m and D-o. Closure: check each row against the conversation before the approval record.
- U-3 (earlier revision hashes): not checkable from the repository. Closure: none needed for approval.
- U-4 (Chunk 15 preflight): exists only in the conversation. Closure: none for Part A.
- U-5 (overwrite timing on TLS 1.2): not established. Closure: none; the copy rule does not depend on it.
- U-6 (wire-copy limit): closed by the owner's acceptance, above.
- U-7 (constructibility): UNCONFIRMED until run. Closure: each section 8 case at Chunk 14A is passing, or recorded as not constructible under D-m.

**Evidence limits recorded.** The owner decisions and the Chunk 15 implementation preflight exist only in the conversation. The Chunk 14 exit report exists only in the conversation. The repository holds commit `c1c668e` with the Chunk 14 files. Go behaviour in section 2 comes from source reading, not from execution. The copy requirement in section 2 is adopted on the committed leaf pattern and does not depend on a demonstrated overwrite.

## 10. Evidence and reuse boundary

- This is Part A, revision 20. Its hash is recorded at review time. It has not yet been reviewed. Any change requires a new independent review.
- Revision 14 (`2d802a25…`) was reviewed with `CHANGES_REQUESTED`. Revision 15 (`7696ea33…`) was reviewed with `CHANGES_REQUESTED`, with one blocking item (the D-h row) and non-blocking items R15-1 to R15-9. Revision 16 (`f21fdf70…`) was reviewed with `CHANGES_REQUESTED`: F-1 blocking (the callback list in section 2 contradicted rules 2 and 5 for a leaf-only certificate), and non-blocking F-2 to F-6. Revision 17 (`d922f3dc…`) applied those findings and was reviewed with `DRAFT_SPEC_READY`, with non-blocking items R17-1 to R17-5 and open items U-1 and U-6. Revision 18 (`5d5e38fb…`) applied R17-1 to R17-5 and was reviewed with `CHANGES_REQUESTED`: N-1 blocking (the open-state text did not reflect the owner's acceptance), and N-2 to N-7. Revision 19 (`07a4bc93…`) was reviewed with `DRAFT_SPEC_READY`, with non-blocking items NB-1 to NB-5. Revision 20 applies them and has not been reviewed.
- Earlier revisions (rounds 1 to 10, revisions 1 to 13) are recorded in the Part B file.
- No test was run for this draft, and its design is not implemented.
- Base: `c1c668e`.
