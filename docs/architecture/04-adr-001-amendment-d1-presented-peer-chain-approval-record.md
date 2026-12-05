# Owner approval record: ADR-001 Amendment 04, Part A (presented peer-chain evidence)

**Status:** Drafted, untracked, not committed. This record quotes the owner's words from the session transcript. It takes effect only when the amendment is committed under project governance, which the owner has not yet requested.

**Scope:** Part A only (`docs/architecture/04-adr-001-amendment-d1-presented-peer-chain.md`). Part B (`04b-…-DEFERRED-draft.md`, refusal and stop boundary) is not approved by this record and is deferred until after Chunk 14A execution evidence.

## 1. Bound artifacts

| Item | Value |
| --- | --- |
| Amendment text (Part A) | revision 20, SHA-256 `4581314e967b7a43d55d39275f327ea2dfe217f3d7b9c04fbfd2468be1ce5192`, 186 lines, untracked |
| Independent review of those bytes | `DRAFT_SPEC_READY` (round 20, targeted remediation review). Earlier rounds: rev 17 and rev 19 `DRAFT_SPEC_READY`; rev 14, 15, 16 and 18 `CHANGES_REQUESTED` |
| Base | HEAD `c1c668eb3192b4e4d236e0a0338bbea226a9d707`, tree `96c6b133171ed529141f93723bef653d1f13a714` |
| Plan | `607dd344…` (HEAD, SHA-256 of blob content) |
| S10 task contract | `ecc933cc…` |
| S9 ADR-001 | `66f58626…` |
| S12 overview | `2aabd6f3…` |
| S13 | `0dabf9a0…` |
| S14 | `024e7608…` |
| S15 (HEAD) | `f47087c8…` (see section 5, item 1) |
| `docs/network-policy.md` | `e9b186da…` |
| PRD v0.2 | `cb1e3fae…` |

Hash method: `git show HEAD:<path> | sha256sum`. These are not git object IDs.

## 2. Owner decision on the split

The message that asked for approval (conversation transcript line 1566) contained this list:

> 1. Approve the split as described above, or keep the single amendment and revise again.
> 2. Accept the interim fall-through after refusals until the second amendment.
> 3. Confirm the refusal and stop boundary moves to the second amendment after Chunk 14A's execution.

Its "Approve now" bullet read: "Approve now (observable today): the presented-chain record, the leaf rule (D-a), and a chain taken only from a successful callback verification." Its "Defer to a second amendment" bullet deferred "the refusal classes, the stop rules (D-h, D-j, D-p, D-r, D-k) and the TLS 1.2 wire chain on a stall".

Owner reply (transcript line 1574), quoted exactly:

> I approve and accept them, I confirm it

This reply covers the split and is recorded for D-t (split), D-u (item 2) and D-v (item 3).

## 3. Owner acceptance of Part A on the recommendation

The recommendation (transcript line 2049) set out three points for Part A. The question was:

> If you accept all three, I'll run one targeted review of the final bytes and then draft the approval record with your words quoted.

The three points were: (1) the chain source as Part A states it, presented data taken from the callback's list on the first callback call, with no path verification; (2) the wider D-u scope, covering every failure before any certificate evidence, which includes refusals; (3) the wire-copy limit in section 4 of the amendment, a known gap on TLS 1.2 when a handshake fails between the Certificate message and the callback.

Owner reply (transcript line 2051), quoted exactly:

> I will also accept Part A, I am following the recommendation

## 4. Earlier owner decisions that Part A relies on

Each row gives the question as presented in the conversation, then the owner's words as recorded. Question text is quoted from the assistant message that asked it.

| Label | Question as presented | Owner words as recorded | Selected | Notes |
| --- | --- | --- | --- | --- |
| D-a | "D-a, leaf on disagreement (blocking): (a) Withhold the leaf and the chain, as committed. No code change. (b) Keep the leaf and withhold only the chain. This changes committed code and a test, and needs separate authorization." (transcript about line 778) | "- D-a (a)" with "- D-b (b)" and "- D-c I go with the recommendation" (transcript line 780) | (a) | Section 2, leaf rule. The owner's reply is a list; the D-a line is quoted exactly. |
| D-b | "D-b, bound on intermediates (blocking): (a) Cap at 10. Above 10, the path can't be assessed, so the endpoint is never healthy. (b) No count cap. The effective limit is Go's 256 KiB Certificate-message limit." (transcript about line 778) | "- D-b (b)" (transcript line 780); "1. (a)" and "2. I reconfirmed" (transcript line 851) | (b) | Section 4, no count cap. The reconfirmation is in the reply at line 851, which answers a list at about line 849 that has not been extracted for this record (see section 6). |
| D-h | "Fall-through after a refusal (awareness, from the earlier review)... My recommendation: stop after a refusal, so a later address can't supply the healthy result." (transcript line 1017, item 3) | "I choose to follow the recommendation" (transcript line 1019) | Recommendation (stop after refusal), per the owner's reply | Part A does not implement it. D-u records the interim gap. |
| D-m | "TLS 1.2 rows that can't be built (R8-05). My recommendation: accept that those rows aren't constructible, and keep the class-level tests through the pure seam and the other rows in the same class." (transcript line 1172, item 3) | "My decision is to follow the recommendation" (transcript line 1174) | Accepted as recommended | The owner's reply answers the four-item list at line 1172. Items 1, 2 and 4 of that list concern refusal and stop rules deferred to Part B. Part A relies on item 3 only. |
| D-o | "G1, failures after the callback (blocking): ... My recommendation is (b): refusals apply only before the callback. A later failure then keeps whatever the callback already captured, under the committed stop rule." (Round 8 message, transcript lines 1270–1314) | "G1 to G3. I agree with the recommendation" (transcript line 1315) | (b) | Section 2, failures after the callback. G2 and G3 are Part B matters. |

The author's reading, not an owner statement: the rule 6 numbering in the Round 8 message corresponds to Part A's rule 5, the presented chain.

## 5. Open items for the owner before commit

1. **S15.** The owner's approval of S15 was recorded against the `af44611` bytes (SHA-256 `8737eb47…`). HEAD's S15 is `f47087c8…`, which changed in `13187db`. This record binds `f47087c8…` as the post-record hash. Question put to the owner: "Does the owner approve the S15 bytes at HEAD?" Owner reply, numbered 1: "I approved it". Recorded as approval of the S15 bytes at HEAD (`f47087c8…`). The owner's approval of the earlier `af44611` bytes is unchanged.
2. **Plan insertion.** The Chunk 14A text in section 7 of the amendment is proposed and not applied to the plan. Question put to the owner: whether the owner's acceptance of Part A includes applying that insertion to the plan at commit, or whether it is a separate step. Owner reply, numbered 2: "Just generate the commit message". The record treats the insertion as not applied in this commit. The owner has not asked for a plan change.

## 6. Known residues in the approved text (rev 20)

These do not change any requirement. The record governs them, and they are not corrected in rev 20 so that the reviewed bytes stay the same.

- Section 2, rule 3 cites `handshake_client.go:648–650` for the empty-list check. The TLS 1.2 condition is at line 649 and the return at line 651.
- Section 8 cites `testfixture/tls.go:241–251` for `certificateRecord`. The helper is at lines 282–288.
- Section 9, D-m: the "Question as presented" cell is the author's composite. The presented question is item 3 quoted in section 4 above. "Applies to both TLS versions" is the author's gloss.
- Section 9, D-u: the owner's reply quoted in section 2 above answers the three-item list at transcript line 1566. The question cell cites it as "the split question".
- Section 9, D-b: the "2. I reconfirmed" reply (transcript line 851) is recorded as given. The list it answers, at about line 849, has not been extracted. Before commit, check it against the transcript.
- Section 9 quotations of the Round 8 and split messages are fragments of longer messages. The full message lines are the authority, and they are quoted in this record.

## 7. Owner signature

Owner acceptance quoted in sections 2 and 3 above. No signature is recorded beyond the transcript. Commit only on the owner's explicit request.
