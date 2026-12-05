# ADR-001 Amendment 04 (DRAFT rev 13): D1 presented peer-chain evidence

**Status:** DRAFT. Not approved, not committed, not authority. This file is untracked. Revision 13 applies the round 10 targeted review (`CHANGES_REQUESTED`, six BLOCKING items) and the owner's decision on BF-5 (section 9, D-r) and the consolidated decision table (D-s). Recording those decisions does not approve this amendment. Approval needs an independent review of these exact bytes, an owner approval record quoting the owner's exact words and bound to the reviewed hashes, then a commit. Only after that may an affected preflight for Chunk 14A run.

**Base:** HEAD `c1c668eb3192b4e4d236e0a0338bbea226a9d707`, tree `96c6b133171ed529141f93723bef653d1f13a714`. The tree is clean apart from this untracked draft.

**Governing identities at the base:** plan `607dd344…` (post-record), S10 task contract `ecc933cc…`, S9 ADR `66f58626…`, S12 overview `2aabd6f3…`, S13 `0dabf9a0…`, S14 `024e7608…`, S15 `f47087c8…` (see section 9 for the approval history), `docs/network-policy.md` `e9b186da…`, PRD v0.2 `cb1e3fae…`. Hash method: SHA-256 of blob content, `git show HEAD:<path> | sha256sum`. These are not git object IDs. The Go toolchain is go1.27.4, matching `go.mod` line 3.

**Reason for the amendment:** D1 path validation must use the peer's actually presented intermediates. The committed probe (Chunk 13) keeps only the leaf. Without this amendment, Chunk 15 would produce false path failures for chains that include intermediates.

## 1. Source obligations

- S10 §6.3, line 115: "Capture invalid-certificate evidence through a probe-local handshake configuration and independently validate it; …"
- S10 §6.3, line 120: "Use selected roots and actually available peer intermediates only." Also: "a chain-build failure alone does not prove a missing intermediate, wrong server configuration or specific remote cause."
- S10 §6.3, line 121: "If bytes cannot be parsed/assessed, preserve known diagnostics and mark affected fields/dimensions unavailable instead of inventing a negative certificate result."
- S10 §6.3, line 117: "Do not search other addresses to hide an invalid certificate or claim all-backend coverage."
- Plan §3.2: "Peer intermediates are candidates, not roots."
- Plan §3.4: "A chain-building error alone does not prove 'missing intermediate' or a remote misconfiguration." Also: "Never search for another certificate to hide a validation failure."
- Plan §3.6: "Already-invalid intermediate paths must fail now."
- ADR-001 §7, line 124: capture must be done "without library fail-fast hiding it". Line 126: no retry "to hide a certificate-validation failure".
- PRD v0.2 AC-016: a presented leaf "remains observable and independently assessable when protocol evidence permits". PRD v0.2 FR-004: assessment applies "where sufficient peer evidence exists". These qualifiers are within the scope of D-c under owner ruling G3 (section 9). The reading that they support the refusal class is the drafter's.

This amendment changes product behaviour in four places: the presented-chain record; the refusal chain outcome and its `Reason` text; the candidate-loop stop after a library refusal (D-h); and the candidate-loop stop after a complete Certificate message with no captured leaf (D-p). It captures evidence that the approved path assessment already requires.

## 2. Normative contract

**Record and status.** `probe.Certificate` (leaf DER and `ObservedAt`) is unchanged. The presented-chain record sits on `TLSStage`, beside `Observation` and `Reason`. Its status is `presented` (a list of zero or more intermediate DER values, in peer-presented order, leaf excluded) or `unavailable` with a reason. A presented chain takes the leaf's `ObservedAt`, the instant that `selectEvidence` chooses. An unavailable chain carries no instant.

**Source.** The intermediates come from the `rawCerts[1:]` argument of the `VerifyPeerCertificate` callback, in wire order. This is not `verifiedChains`, which is nil under `InsecureSkipVerify`. On the TLS 1.2 wire path, the intermediates are the certificates after the leaf in the first Certificate message. Lists are compared by count, order and bytes.

**Captured.** A wire copy is captured only when the tap parsed a leaf from the first Certificate message, as X.509. A wire list is captured only when the whole Certificate message parses under the library's structure rules. A callback copy is captured when the callback ran. A zero-intermediate list (a leaf-only Certificate) is captured and gives a presented chain with zero intermediates. A Certificate message with zero certificates is not a capture; it is a refusal (row 3 or row 11).

**Leaf rule (decision D-a).** When both leaf copies are captured and differ, the leaf is withheld, as `selectEvidence` already does (`internal/probe/tls.go:225–236`). Neither copy is preferred.

**Consolidated decision table (decisions D-c, D-h, D-j, D-o, D-p, D-r, D-s).** Each row is one input. Read the first row whose condition holds. The "Stop" column applies the stop rules D-h and D-p, and the committed stop rule when leaf evidence exists.

| Row | Version | When the failure occurs | Class | Leaf | Chain | Stop |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | TLS 1.2 | Before any Certificate message is framed (ServerHello and earlier), including decode errors and read errors | Pre-certificate (committed) | Committed default | None (committed) | No |
| 2 | TLS 1.2 | The Certificate header declares a body over 262144 bytes (256 KiB) | Refusal, on the header (`conn.go:1110–1114`) | None: the tap captures nothing from a refused body | Unavailable (rule 2) | Yes |
| 3 | TLS 1.2 | A complete Certificate message is framed, and it is refused at its read: decode failure, or an empty certificate list | Refusal (D-j) | Wire leaf if the tap parsed it (D-f) | Unavailable (rule 2) | Yes |
| 4 | TLS 1.2 | After a complete Certificate, before verification (reads at `handshake_client.go:654` and `675`): decode failure, or a header over 256 KiB | Refusal (D-j) | Wire leaf if parsed (D-f) | Unavailable (rule 2) | Yes |
| 5 | TLS 1.2 | After a complete Certificate, before verification: read-level error (EOF, peer alert, deadline) | Stall class | Wire leaf if parsed | Rule 3 (no leaf), rule 5 (unparseable intermediate), or rule 6 | Yes (D-p) |
| 6 | TLS 1.2 | Verification before the callback: a presented certificate fails to parse, an RSA key is over the library bound, or the leaf key type is not accepted (ML-DSA is refused on TLS 1.2 only) | Refusal (`handshake_client.go:1107–1121`, `1177–1187`) | Wire leaf if parsed | Unavailable (rule 2) | Yes |
| 7 | TLS 1.2 | Verification passes and the callback runs | Not a refusal | Callback leaf | Rules 1 to 6 on the callback and wire copies | Yes (leaf evidence) |
| 8 | TLS 1.2 | After the callback (ServerKeyExchange, later reads, or a wrong-type message that follows the Certificate) | Post-callback (G1) | Callback leaf kept | Rule 6 on the callback copies | Yes (leaf evidence) |
| 9 | TLS 1.3 | Before the Certificate read (ServerHello, EncryptedExtensions, CertificateRequest): a local decode alert | Refusal (D-r, option (i)) | None | Unavailable (rule 2) | Yes |
| 10 | TLS 1.3 | Before the Certificate read: any other error | Pre-certificate (committed) | None | None (committed) | No |
| 11 | TLS 1.3 | At the Certificate read: a decode alert, an empty certificate list (`handshake_client_tls13.go:628–631`), or a header over 256 KiB | Refusal | None | Unavailable (rule 2) | Yes |
| 12 | TLS 1.3 | At the Certificate read: an unexpected message type | Pre-certificate (committed) | None | None (committed) | No |
| 13 | TLS 1.3 | Verification before the callback (`handshake_client_tls13.go:636`): parse failure, RSA over the bound, or leaf key type not accepted | Refusal | None | Unavailable (rule 2) | Yes |
| 14 | TLS 1.3 | Verification passes and the callback runs | Not a refusal | Callback leaf | Rules 1 to 6 on the callback copies | Yes (leaf evidence) |
| 15 | TLS 1.3 | After the callback (CertificateVerify at `handshake_client_tls13.go:643`, Finished, later reads) | Post-callback (G1) | Callback leaf kept | Rule 6 on the callback copies | Yes (leaf evidence) |

**Why the two versions differ (recorded for the approval record).** On TLS 1.2 the probe can frame handshake messages from the wire, so it can tell a decode failure of the Certificate (row 3) from an earlier failure (row 1). On TLS 1.3 the handshake is encrypted, so the probe cannot frame messages. Under decision D-r (option (i)), a local decode alert before the Certificate on TLS 1.3 therefore stops (row 9), while the same kind of alert before the Certificate on TLS 1.2 keeps the committed behaviour (row 1). This asymmetry is a consequence of the observable available on each version, and the approval record must state it.

**Observables the probe uses (Level 1, confirmed at Chunk 14A).** The tap records a Certificate-seen flag when a Certificate handshake header is framed, whether the message is complete or declares a body over 256 KiB. The flag is separate from `done`, which ChangeCipherSpec and the buffer limit also set (`tls.go:118–123`), and `done` is not used as a trigger. The callback-ran flag is the capture set by the callback. On TLS 1.3 the probe does not parse messages. It uses the callback flag and the handshake error. A local decode alert is identified from the error's alert (`crypto/tls/alert.go`, `alertDecodeError`). The Chunk 14A preflight confirms each signal.

**Timing (decision D-k).** The body-length check runs while the Certificate header is read. The empty-list check runs immediately after the Certificate message is read, before the next message is read. On TLS 1.2, verification runs only after the read at `handshake_client.go:654` (and the optional read at `675`). On TLS 1.3 there is no read between the Certificate and verification (`handshake_client_tls13.go:608–636`). A certificate-processing refusal on TLS 1.2 therefore requires a flight that completes to verification.

**Stop after a complete Certificate message (decision D-p).** On TLS 1.2 the loop stops whenever a complete Certificate message was read, with or without a captured leaf. On TLS 1.3 there is no separate D-p trigger. A complete TLS 1.3 Certificate is followed by verification with no intervening read, so the stop comes from the refusal rows (11, 13) or from the callback rows (14, 15).

**Refusal class (decisions D-c, D-h, D-j, limited by D-o).** A library certificate refusal is a library error that refuses a peer handshake message at or before verification, before the probe's callback runs. Rows 2, 3, 4, 6, 9, 11 and 13 are refusals. Decision D-j: a decode failure of a Certificate message, or of a message after a complete Certificate and before the callback, is a refusal, whatever the next message is. The probe cannot separate a decode failure of the Certificate from a malformed later message from the error alone on TLS 1.2, so both are refusals there.

Ruling G1 (decision D-o): every failure after the callback, decode or not, keeps the evidence the callback captured and is presented under rule 6, with the stop rules of D-h and D-p. This covers a malformed CertificateVerify, a bad ServerKeyExchange, a second Certificate message that verification does not reach, and any other failure after the callback. Reason-order rules 1 and 4 apply first.

**Second Certificate message on TLS 1.2 (round 10).** A second Certificate message is handled by its read position. If it fails to decode, or its header declares a body over 256 KiB, it is refused at the read at `handshake_client.go:654` before the callback (row 4). If it is well formed, verification runs on the first certificate and the callback runs (row 7). The second message is then processed after the callback and is post-callback (row 8).

**Stall class.** A read-level error (EOF, peer alert, deadline) at a pre-callback read after a complete Certificate is stall class (row 5). Stall class is not a refusal. Wire copies are presented under rule 6 or rule 3 or 5, as the wire copies allow.

**Incomplete Certificate message (committed behaviour, round 10).** A Certificate header that declares a body of 256 KiB or less, followed by an incomplete body, is a failure while a Certificate message is incomplete. It keeps committed behaviour: the default `TLSStage.Reason`, retry, and no stop. The exception is a header that declares a body over 256 KiB, which is refused on the header (row 2) and stops the loop, even though its body is incomplete.

**Outcome of a refusal.**
- `Failure` carries the library's error text. `TLSStage.Reason` carries that text only when no leaf is captured. It replaces the committed default in `observeTLS`. `selectEvidence` is unchanged. When a leaf is kept, `TLSStage.Reason` is empty.
- The handshake failure is kept. A refusal never yields a healthy result, because healthy requires successful transport (S10 §7.2).
- A refusal stops the candidate loop (decision D-h).

**Reason order (one rule for every input).** The first matching condition sets the outcome:
1. Both leaf copies captured and differ: leaf `unavailable` (existing reason); chain `unavailable` with the reason "the leaf copies differ, so no chain is reported".
2. Library refusal: chain `unavailable` with the reason "the library refused a handshake message at the certificate stage". Leaf as in the table. This is a Level 1 wording choice.
3. No leaf captured: chain `unavailable` with the reason "no leaf captured".
4. Both intermediate lists captured and differ, leaf captured: chain `unavailable` with the reason "the presented intermediates on the wire and the ones seen by the callback differ". The leaf is kept. This is a drafter's defensive choice, not an owner-approved rule.
5. Any presented intermediate does not parse as X.509 on a stall (on a completing TLS 1.2 flight, or on TLS 1.3, the same input is a refusal under rule 2): chain `unavailable` with the reason "a presented intermediate does not parse as X.509". The leaf is kept if captured.
6. Otherwise the chain is `presented`, from the single captured source or the agreeing copies, and a zero-intermediate list is presented with zero intermediates.

**Accepted deviation (decision D-c, scope confirmed by Q1 and extended by G3).** The refusal class in the table is accepted as a deviation from two approved sources: ADR-001 §7 (line 124) and S10 §6.3 (line 115). Refused certificates produce no captured leaf on TLS 1.3. On TLS 1.2 they may produce no leaf, or a wire leaf only (D-f). A refused or unparseable certificate message is reported as an unavailable chain, never as a healthy result. Unparseable intermediates are reconciled with plan §3.6 (line 189) by S10 §6.3 line 121. PRD AC-016 and FR-004 are added to the scope by ruling G3 (decision D-q).

**Bound (decision D-b: no count cap).** There is no count cap on presented intermediates. The effective limit is the library's 256 KiB body limit, which is a refusal under row 2, row 4 and row 11.

**Stop after a refusal (decision D-h).** The committed candidate loop stops only when leaf evidence exists (`observeTLS` sets `Stop` at `tls.go:206`). Decision D-p extends that to a complete Certificate message on TLS 1.2 with no captured leaf. `tryCandidates` in `internal/probe/dial.go` breaks on `Stop` (around lines 377–378), and `dialCandidate` returns `res.Stop` at `dial.go:445`. Under D-h a library refusal also stops the loop. This follows the owner's stricter reading of plan §3.4, ADR-001 §7 line 126 and S10 §6.3 line 117, and narrows the retry rule. Each refused candidate's diagnostic stays in the ordered candidate attempts. This changes committed Chunk 13 behaviour. The Chunk 14A preflight confirms that no assertion encodes the leaf-only stop for a refusal. The review's reading of HEAD found none.

**Source basis (for the approval record; not per-row).**
- Body-length check on the header: `crypto/tls/conn.go:1094–1114`, with the limit at `common.go:72`.
- Empty list and certificate processing: `handshake_client.go:648–652`, `1107–1121`, `1177–1187`. TLS 1.3: `handshake_client_tls13.go:608–636`.
- TLS 1.2 certificate structure rules: `handshake_messages.go:1425–1459`. RSA bound and the `tlsmaxrsasize` GODEBUG setting: `handshake_client.go:1085–1101`.
- Decode failures: `conn.go:1180–1181`, a function shared by every handshake message type.
- TLS 1.2 read order: the Certificate read at `handshake_client.go:644`, the next read at `654` and the optional read at `675`, verification at `684`, and the callback at `1191`. The probe makes a fresh handshake, so `handshakes == 0` and the renegotiation branch does not apply.
- TLS 1.3 read order: EncryptedExtensions, the optional CertificateRequest, the Certificate read at `608`, verification at `636`, and CertificateVerify at `643`.
- Path verification is skipped under `InsecureSkipVerify` (`handshake_client.go:1153–1154`).
- x509 parses a public key only for a known algorithm (`crypto/x509/parser.go`, around line 1092). An unknown key algorithm, including X25519, therefore parses without a key.

**Presented data only.** Every presented entry is data, including a presented self-signed root. None is added to a root pool, trusted, or fetched (no AIA and no root download). Path verification is not performed in this amendment. Parseable invalid intermediates reach Chunk 15, which must fail them. Unparseable intermediates are unavailable under rule 5, not path failures.

## 3. Invariants preserved

- `InsecureSkipVerify` stays confined to `probeTLSConfig`. The structural AST test `TestTLSConfigurationStaysInsideTheStage` (`internal/probe/tls_test.go`, from line 530) guards this.
- Behavioural checks, separate from the structural test and unchanged:
  - no client certificate requested or sent: `TestClientCertificateRequestPresentsNoCredentials` (line 249), assertions at lines 267 and 292;
  - no ALPN offer and no application byte: `TestTLSHandshakeCapturesEvidenceAndSendsNoApplicationData` (line 99), assertions at lines 150–157.
- The committed leaf rule for disagreement is unchanged (D-a). The assertion at `tls_capture_test.go:208–211` is unchanged.
- Chunk 14 consumes only the leaf. The chain is not an input to `AssessTime`.
- Standard library only. No `go.mod` or `go.sum` change.

## 4. Explicit exclusions

- No path verification, identity matching, trust import, policy, dial logic, DNS, CLI, JSON, database, or `internal/assessment` change.
- No change to `internal/probe/dial.go` behaviour. The one comment exception is an open approval item (section 5).
- No count cap and no intermediate-count limit (D-b).

## 5. Proposed file scope (for authorization only)

- Modify: `internal/probe/tls.go` (the chain record, `selectChain`, the refusal classification, the Certificate-seen flag and its header check, the `Reason` substitution, the `Stop` changes in `observeTLS` under D-h and D-p, and the `observeTLS` doc comment at `tls.go:180–181`, which becomes false under D-h and D-p), `internal/probe/tls_test.go`, `internal/probe/tls_capture_test.go`.
- Modify (test-only): `internal/testfixture/tls.go`, adding:
  - (a) intermediate-CA issuance, with ECDSA keys, and with ML-DSA keys through the library's certificate creation if the library supports them (UNCONFIRMED until run). Cases the fixture cannot issue are recorded as not constructible;
  - (b) an accessor returning the CA certificate DER and the intermediate DER, because the CA fields are unexported;
  - (c) a leaf served with its presented chain;
  - (d) a partial-certificate helper that carries a multi-certificate Certificate message for TLS 1.2;
  - (e) a leaf with an AIA URL field, plus a raw observer listener at that URL. The observer records accepted connections and bytes;
  - (f) construction of refusal cases. Cases `tls.Server` can serve use it. A raw TLS 1.2 flight writer is used for the remaining TLS 1.2 cases. A body over 256 KiB needs a multi-record writer, because a single record carries at most 18432 bytes of ciphertext. Whether `tls.Server` can send such a body is UNCONFIRMED until run.
- Open approval item (drafter's recommendation, not decided): a comment-only update to `internal/probe/dial.go` lines 152–154, which say the stop is set only after certificate evidence and become false under D-h and D-p. Recommended: authorize that one comment change, with no behaviour change.
- Not in scope: `internal/testfixture/tls13.go`. TLS 1.3 partial tests stay leaf-only. A TLS 1.3 chain-stall case is a new Chunk 14A test, if the cutter layout permits it (UNCONFIRMED).
- Assertions: none may change, except any Stop-related assertion identified at the preflight under D-h or D-p. The review's reading of HEAD found none.

## 6. Revalidation impact

- Chunk 13 blobs (committed `d1475c5`) that will change, by content hash:
  - `internal/probe/tls.go` (`700f6ab2…`)
  - `internal/probe/tls_test.go` (`aabf35c2…`)
  - `internal/probe/tls_capture_test.go` (`594c780f…`)
  - `internal/testfixture/tls.go` (`77b6391b…`)
- Expected unchanged: `dial.go` (`2cace677…`), `dial_test.go` (`748c2b50…`), `tls13.go` (`5f5b4f7c…`). If the approved comment change is made, `dial.go` changes. The Chunk 14 blobs `internal/assessment/time.go` (`a3236187…`) and `time_test.go` (`2eb0aa8c…`) are at HEAD and are not part of the Chunk 13 blobs.
- Chunks 1–12 are unaffected.
- Chunk 13 and Chunk 14 assertions must pass unchanged, except any Stop-related assertion authorized under D-h or D-p.

## 7. Proposed plan change (draft text, NOT applied to the plan)

Insert after Chunk 14 and before Chunk 15, with the same kind of insertion note as Chunk 11A.

### Chunk 14A: Presented peer-chain evidence (proposed insertion)

- **Status:** a proposed plan amendment, placed the way Chunk 11A was placed. Not approved and not authorized. No preflight. No execution mode.
- **Goal / requirements:** capture the server's presented intermediates with the leaf, so that Chunk 15 can assess the server-authentication path. S10 §6.3. FR-004/005, AC-004 prerequisite, V-05.
- **Entry / dependencies:** Chunk 14 exit (commit `c1c668e`). Amendment 04 approved and committed. A current affected preflight in a fresh session. The preflight confirms the observables in section 2 (the Certificate-seen flag, the callback flag and the decode-alert identity), the Stop-related assertions (D-h and D-p), and the read-order citations. Demonstrate the handshake limits and checks, as the Chunk 13 feasibility rule at plan line 628 requires.
- **Proposed files:** as section 5. The boundary is multi-file by design: the chain record, both capture paths, the refusal classification, the Certificate-seen flag, the `Reason` substitution, the `Stop` changes and the fixture changes must land together.
- **Tasks:**
  - [ ] Capture the chain per section 2, in the reason order given there.
  - [ ] Implement the decision table in section 2, and test each row that the fixtures can construct.
  - [ ] Add the fixture support per section 5.
  - [ ] Record each expected outcome in section 8 as confirmed, not constructible, or contradicted.
- **Validation / intended evidence:** `UNIT(probe)` for the full package, `BUILD`, discovery and uncached JSON. Chunk 13 and Chunk 14 assertions pass unchanged, except authorized Stop-related assertions.
- **Post-work / repair:** GATE. Audit the invariants in section 3. Review the complete current-chunk diff per plan §8.2(2), including staged, unstaged and untracked content.
- **Risk / rollback:** partial chain evidence reaching assessment; library refusals on both TLS versions, accepted under D-c; the TLS 1.3 decode-alert identification (row 9); the fixture coupling in `tls13.go`. Rollback reverts this chunk's delta only.
- **Handoff / exit:** every row and every section 8 expected outcome is confirmed by execution, or recorded as not constructible under D-m. Any contradicted outcome is reported to the owner before the approval record changes. Chunk 15 may then be preflighted.

**Chunk 15 entry (proposed change):** "Chunk 14 and Chunk 14A exit" instead of "Chunk 14 exit".

**§7 dependency table (proposed):** add `14A | Presented peer-chain evidence | 14 | 0.75–1.5 (proposed planning estimate, not a gate)`. Change the row for Chunk 15 to depend on `14A`. The subtotal would become 13.75–26.25 (13–24.75 plus 0.75–1.5). The §7 sentence at plan line 348 lists "including inserted Chunk 11A at 0.5–1", and it would need a 14A clause as well.

**Coverage rows (proposed, explicit, as the plan lists inserted chunks):** add 14A to FR-004 (plan line 247), FR-005 (line 248), AC-004 (line 258), AC-016 (line 269), PD-004 (line 241, for the no-fetch canary), and V-05 (§6.2, line 324).

## 8. Expected outcomes and tests (future evidence, not executed)

These are expected outcomes, not normative rules. Each one refers to a row of the section 2 table. Chunk 14A confirms each one by execution, or records it as not constructible under D-m. A contradicted outcome is reported to the owner before the approval record changes.

- E1: body over 256 KiB on the TLS 1.2 or TLS 1.3 Certificate header. Row 2 (TLS 1.2) or row 11 (TLS 1.3). No chain. Stop. No wire leaf on TLS 1.2, because the tap captures nothing from a refused body.
- E2a: Certificate message that fails to decode, complete on the wire. Row 3 (TLS 1.2) or row 11 (TLS 1.3). TLS 1.2 wire leaf kept if the tap parsed it. No chain. Stop.
- E2b: TLS 1.2 decode failure at the read at `handshake_client.go:654` or `675`. Row 4. Wire leaf if parsed. No chain. Stop.
- E2c: failure after the callback. Rows 8 and 15. The callback leaf and chain are presented under rule 6. Stop, because leaf evidence exists.
- E3: empty certificate list. Row 3 (TLS 1.2) or row 11 (TLS 1.3). No leaf, no chain. Stop.
- E4: unparseable leaf. Row 6 (TLS 1.2, completing flight), row 5 (TLS 1.2, stall: rule 3, no leaf, stop under D-p), or row 13 (TLS 1.3). No chain.
- E5: unparseable intermediate. Row 6 (TLS 1.2, completing flight: wire leaf kept, chain unavailable), row 5 (TLS 1.2, stall: rule 5, leaf kept), or row 13 (TLS 1.3: no leaf).
- E6: RSA key over the library bound on any presented certificate. Row 6 (TLS 1.2) or row 13 (TLS 1.3). The test states the GODEBUG setting.
- E7: leaf key type the library's switch does not accept, other than ML-DSA (for example X25519). Row 6 (TLS 1.2) or row 13 (TLS 1.3).
- E8: ML-DSA leaf. TLS 1.2: row 6, refusal, wire leaf kept if it parses. TLS 1.3: row 14, not refused, the callback leaf and chain presented.
- E9: intermediate whose key algorithm x509 maps to a key type the leaf switch rejects (ML-DSA). Rows 7 and 14: not refused, presented if each intermediate parses. Construction UNCONFIRMED.
- E10: intermediate with an unsupported elliptic curve that x509 cannot parse. Row 6 (TLS 1.2) or row 13 (TLS 1.3): a refusal, as E5.
- E11: intermediate with an algorithm that x509 does not map, such as X25519. x509 parses it without a key. Rows 7 and 14: not refused, presented. Construction needs hand-built DER (UNCONFIRMED).
- E12: stall after the Certificate message. TLS 1.2: row 5, wire leaf and wire chain presented, stop under D-p. TLS 1.3: a failure after the callback, row 15, the callback leaf and chain presented, stop because leaf evidence exists.
- E13: errors before any Certificate message. Rows 1, 10 and 12. Committed behaviour: default `TLSStage.Reason`, retry, no stop. A local decode alert before the Certificate on TLS 1.3 is row 9 and stops, under D-r.

**Timing tests:** a header over 256 KiB and an empty list refuse and stop even when the server then stalls (rows 2, 3 and 11). A TLS 1.2 certificate-processing refusal is a refusal only when the flight completes to verification (rows 4 and 6). A TLS 1.2 stall after a complete Certificate with no captured leaf (E4, row 5) stops under D-p, with no refusal classification.

**Rule tests:** rules 1 and 4 are unit cases on the pure `selectChain` and `selectEvidence` seams, because a real handshake cannot produce them. Rules 2, 3, 5 and 6 are end-to-end where constructible.

**Other tests:**
- Presented self-signed root: recorded as data, with count and order unchanged.
- No-fetch canary: the probe's listener records `Accepted == 1`, and the raw observer at the AIA URL records `Accepted == 0` and `RawBytes == 0`.
- Tap unit: a message over 1 MiB stops the tap. The existing `TestCertificateTapStopsAtItsBufferLimit` (`tls_capture_test.go:133`) stays unchanged. A Certificate header over 256 KiB sets the Certificate-seen flag without a complete message.
- Structural test `TestTLSConfigurationStaysInsideTheStage` unchanged. Behavioural checks unchanged and listed separately.
- Stop-related assertions: the set is empty on the review's reading of HEAD. The Chunk 14A preflight confirms it. Decisions D-h and D-p can change the stop outcome for a stall with no captured leaf, so the preflight also checks committed tests for that case.
- Chunk 13 and Chunk 14 assertions pass unchanged, except authorized Stop-related assertions.

## 9. Governance, owner decisions and open items

**Path:** independent review of these exact bytes (fresh agent or session, `DRAFT_SPEC_READY` needed) → owner approval record quoting the owner's exact words, bound to the reviewed hashes → commit of the approved amendment and the plan insertion → current affected preflight for Chunk 14A in a fresh session → separate execution authorization with a mode → Chunk 14A execution → Chunk 15 preflight in a fresh session.

**Owner decisions recorded in the conversation.** These are not approval. The approval record must quote the owner's words exactly, with the question and options as presented in the conversation. Labels are used only in this draft.

| Label | Question as presented | Owner words as recorded | Authority | Consequence |
| --- | --- | --- | --- | --- |
| D-a | Leaf rule when the wire and callback leaf copies differ: (a) withhold the leaf and the chain, as committed; (b) keep the leaf and withhold only the chain | "(a)" | LEVEL_2 | Keeps `selectEvidence` and its assertion |
| D-b | Count bound on presented intermediates: (a) 10; (b) no count cap, with the library limit as the effective bound | "(b)" (earlier message), then "2. I reconfirmed" (after the corrected consequence) | LEVEL_2 | No intermediate-count restriction |
| D-c | Accept the refusal class in section 2, on both TLS versions, scope confirmed against ADR-001 §7 and S10 §6.3 line 115 | "I choose to follow the recommendation" (round 5); "I decide to follow the recommendation" (Q1) | LEVEL_2 | A refused certificate gives an unavailable chain, never a healthy result. Transport failure kept. Scope extended to PRD AC-016 and FR-004 by D-q |
| D-d | Presentation order and status, as drafted in section 2 | "I follow the recommendation, proceed with it" | LEVEL_1 | None beyond section 2 |
| D-e | Insertion point: after Chunk 14, before Chunk 15, placed the way Chunk 11A was placed | "I follow the recommendation, proceed with it" | Level 1 placement; not an approval of the insertion | Chunk 15 gains a dependency on 14A |
| D-f | TLS 1.2 refusal with a parseable wire leaf: keep the wire leaf observed, with the chain unavailable | "I decide to follow the recommendation" | LEVEL_2 | Preserves the wire leaf. TLS 1.3 still loses the leaf |
| D-g | Approach to the refusal scope: (1) enumerated rows; (2) a class rule, with the known cases as tests | "I choose to follow the recommendation" | LEVEL_2 | The normative text is the table in section 2. Section 8 holds the expected outcomes |
| D-h | Fall-through after a refusal: (a) keep the committed fall-through; (b) stop after a refusal | "I choose to follow the recommendation" (round 5) | LEVEL_2 | The loop stops after a refusal. Changes committed Chunk 13 behaviour |
| D-i | TLS 1.3 cases that cannot be built end-to-end: (a) accept them as not constructible, covered by the pure seam and the TLS 1.2 raw tests; (b) authorize a test-only TLS 1.3 record encryptor | "I decide to follow the recommendation" (Q2) | LEVEL_2 | Option (a). Each affected case is recorded as not constructible |
| D-j | A decode failure of a Certificate message, or of a message after a complete Certificate and before the callback, is a refusal, whatever the next message is | "My decision is to follow the recommendation" (round 7 targeted review) | LEVEL_2 | Stops the loop in some cases the server might have made stall. Errs toward not searching other addresses. Limited to before the callback by D-o (G1) |
| D-k | TLS 1.2 timing: the body-length check runs during the header read, and the empty-list check immediately after the Certificate message is read. Both refuse and stop even if the server stalls. Certificate-processing refusals need a completing flight | "My decision is to follow the recommendation" (round 7 targeted review) | LEVEL_2 | Replaces the earlier Q3 wording, which was incomplete. The stall consequence is decided by D-p |
| D-l | Restructuring: the normative text is the class rule. The per-case table moves to section 8 as expected outcomes, confirmed by execution at Chunk 14A | "My decision is to follow the recommendation" (round 7 targeted review) | LEVEL_2 | Contradicted outcomes go back to the owner before the approval record changes |
| D-m | Cases that cannot be built on TLS 1.2 or TLS 1.3 are accepted as not constructible, with class-level coverage through the pure seam and the cases that can be built. Extends D-i to TLS 1.2 | "My decision is to follow the recommendation" (round 7 targeted review) | LEVEL_2 | Each unbuilt case is recorded as an accepted gap at Chunk 14A |
| D-n | D-c wording, corrected: on TLS 1.3 no leaf in any refusal. On TLS 1.2, a parseable wire leaf is kept where the tap captured it. The chain is unavailable and the result is never healthy | "My decision is to follow the recommendation" (round 7 targeted review) | LEVEL_2 | Replaces the round 7 wording of D-c's consequence |
| D-o | Ruling G1: failures after the callback. (a) Refusals also apply after the callback, so captured evidence is withheld; (b) refusals apply only before the callback, and a later failure keeps the captured evidence under rule 6 with the stop rules | "I agree with the recommendation" (option (b) chosen) | LEVEL_2 | Every failure after the callback, decode or not, keeps captured callback evidence under rule 6 |
| D-p | Ruling G2: stop when no leaf is captured. (a) Keep the committed rule; (b) stop whenever a complete Certificate message was read, with or without a captured leaf | "I agree with the recommendation" (option (b) chosen) | LEVEL_2 | Changes committed stop semantics for a stall with no captured leaf. The preflight checks the committed tests for that case |
| D-q | Ruling G3: PRD reading of AC-016 and FR-004. (a) The owner confirms the drafter's reading in the approval record, and D-c's scope is unchanged; (b) PRD AC-016 and FR-004 are added to D-c's scope | "I agree with the recommendation" (option (b) chosen) | LEVEL_2 | The approval record names every source the deviation touches |
| D-r | BF-5: a local decode alert before the Certificate on TLS 1.3, which the probe cannot tell apart from a decode failure of the Certificate. (i) Any such alert stops the loop; (ii) any such alert retries; (iii) an observable that separates them, not found by reading the library | "I follow the recommendation. That's my decision" (recommendation (i)) | LEVEL_2 | Option (i). Row 9 stops. On TLS 1.2 the same alert before the Certificate keeps the committed retry (row 1). The asymmetry is recorded in section 2 |
| D-s | Consolidated decision table in section 2 replaces the read-position prose. One final review follows. If that review does not return `DRAFT_SPEC_READY`, a split approval is the fallback, to be decided separately | "I follow the recommendation. That's my decision" (recommendation for the table and the review) | LEVEL_2 | The table is the normative text. The split fallback is not adopted |

**Drafting choices for review, not owner decisions.** Rule 4 (chain-only disagreement withholds the chain and keeps the leaf) is a drafter's defensive choice, not owner-approved. The reason strings, the `Reason` substitution, the Certificate-seen flag and the TLS 1.3 decode-alert identification are Level 1 choices for the independent review to confirm.

**Open approval item (not yet decided).** The comment-only change to `internal/probe/dial.go` lines 152–154 (section 5). The drafter recommends authorizing it.

**Governance history (verified by `git show <commit>:<path> | sha256sum`).**

| Commit | Plan | `network-policy.md` | S15 (`docs/architecture/03-…`) |
| --- | --- | --- | --- |
| `af44611` (owner-approved bytes) | `5b3f4b58…` | `5e457a93…` | `8737eb47…` |
| `13187db` (changed all three) | `6d88c7be…` | `37e31858…` | `f47087c8…` |
| `cad2e91` (Chunk 11A code) | `9c19a71b…` | `e9b186da…` | `f47087c8…` |
| `c1c668e` (HEAD) | `607dd344…` | `e9b186da…` | `f47087c8…` |

The owner's approval of S15 and its related documents was recorded against the `af44611` bytes. The current S15 and plan bytes differ from those. The approval record must name the S15 bytes approved and bind the post-record hashes.

**Evidence limits recorded.** The owner decisions and the Chunk 15 implementation preflight exist only in the conversation. The Chunk 14 exit report exists only in the conversation. The repository holds commit `c1c668e` with the Chunk 14 files. Go behaviour in section 2 comes from source reading, not from execution.

## 10. Evidence and reuse boundary

- Round 1 reviewed the draft at `c658a194…`. Verdict `CHANGES_REQUESTED`.
- Round 2 reviewed rev 2 at `31677170…`. Verdict `CHANGES_REQUESTED`.
- Revision 3 was not reviewed on its own. Its content is carried into revision 4.
- Round 3 reviewed rev 4 at `13378a2d…`. Verdict `CHANGES_REQUESTED`.
- Round 4 reviewed rev 5 at `b74a7a4f…` as a post-decision review. Verdict `CHANGES_REQUESTED`.
- Round 5 reviewed rev 6 at `c36aaa40…` as a final check. Verdict `CHANGES_REQUESTED`.
- Round 6 reviewed rev 7 at `d68a43c8…`. Verdict `CHANGES_REQUESTED`.
- Round 7 reviewed rev 8 at `7e3a3bc4…` as a targeted review. Verdict `CHANGES_REQUESTED`, with five BLOCKING items. The owner chose the recommendations, recorded as D-j to D-n.
- Round 8 reviewed rev 9 at `6d6a203e…`. Verdict `CHANGES_REQUESTED`, with three BLOCKING items.
- Round 9 reviewed rev 11 at `8c31c2cb…` as a targeted review of the G1 to G3 rulings. Verdict `CHANGES_REQUESTED`.
- Round 10 reviewed rev 12 at `46616a5b…` as a targeted review. Verdict `CHANGES_REQUESTED`, with six BLOCKING items: BF-1 (header over 256 KiB), BF-2 (second Certificate on TLS 1.2), BF-3 (stall with an unparseable leaf), BF-4 (zero-intermediate list), BF-5 (TLS 1.3 decode alerts before the Certificate) and BF-6 (the D-p TLS 1.3 trigger). The owner decided BF-5 as option (i) (D-r) and adopted the consolidated table (D-s).
- This revision is rev 13. Its hash is recorded at review time. It has not yet been reviewed. Any change requires a new independent review.
- No test was run for this draft, and its design is not implemented.
- Base: `c1c668e`.

## 11. Round 10 findings and how rev 13 addresses them

| ID | Rev 13 treatment |
| --- | --- |
| BF-1 | Row 2 and row 11 refuse on the header, and the committed incomplete-message rule has the exception stated in section 2. |
| BF-2 | Section 2 gives the TLS 1.2 second-Certificate path rule by read position (row 4 and row 7). |
| BF-3 | Stall class in section 2 says wire copies are assessed by rules 3, 5 and 6 (row 5). |
| BF-4 | A zero-intermediate list is captured and presented with zero intermediates (section 2, rule 6). |
| BF-5 | Decision D-r, option (i), with rows 9 and 10 and the asymmetry stated. |
| BF-6 | On TLS 1.3 there is no separate D-p trigger (section 2). The TLS 1.2 trigger is the Certificate-seen flag. |
| NB-1 to NB-7 | E4 and E2 are split by row. E12 labels are per version. E2a cites row 3 and D-h. The rule 2 reason is neutral. The Certificate-seen flag is separate from `done`. E9 and E11 use the x509 mapping. Signals are stated per row (section 2 and section 8). |

## 12. Round 9 findings and how rev 12 addresses them

| ID | Treatment |
| --- | --- |
| R9-B1 | Section 8 E2 split into E2a, E2b and E2c (section 8 of rev 13 carries the same split by row). |
| R9-B2 | Section 1 names all four places of product behaviour change. |
| R9-B3 | Committed behaviour for an incomplete Certificate is stated (section 2). |
| N1 to N17 | Corrected in rev 12 and carried into rev 13. |
