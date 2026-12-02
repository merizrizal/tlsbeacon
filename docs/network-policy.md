# Network destination policy

**Status:** Implementation seam for destination authorization in `internal/policy`. It records classification table version 1, the verification status of each table entry, and the limitations of the seam. It does not authorize any connection by itself.

**Governing sources:** [ADR-001 §6](architecture/01-adr-001-delivery-1-manual-inspection.md) (destination policy and authority boundary) and the [Delivery 1 task contract §6.2](tasks/01-delivery-1-manual-inspection-contract.md) (trust and destination policy). Where this document and those sources differ, the sources govern.

**Pending amendment (draft, 2 December 2026):** §§2, 4, 5, 6, 6.1, 11 and 12 describe the link-local scope matching, the rejection of the rule zone text `-` and the policy-text decoder defined in the draft [ADR-001 amendment 03](architecture/03-adr-001-amendment-d1-scope-and-policy-decoder.md) (decisions D1-Z01, D1-Z02 and D1-P01). That amendment passed an independent round-2 re-review and the owner approved it on 2 December 2026 (approval record in the amendment); it is not implemented yet. Until the plan step that implements it is committed, the code still implements the earlier behavior, in which a rule without a zone matches with or without a scope, `NewRule` accepts the zone text `-`, and no decoder exists. The implementing step removes this note.

## 1. Scope

The package authorizes numeric destinations only. Its entry point is `Authorize(p Policy, addr netip.Addr, zone string, port uint16) (Decision, error)`.

The package performs no network access, name resolution, dialing, clock read, environment read, goroutine creation or file I/O. It accepts no hostname, and it never resolves one. Enforcement at each actual dial, including retries and re-resolution, is a later step and is not implemented here.

## 2. Address classes and acknowledgments

| Class | Acknowledgment | Meaning |
| --- | --- | --- |
| public | none | No special class matched. An address needs only a matching grant. |
| private | `private` | RFC 1918 IPv4 and IPv6 unique-local addresses. |
| loopback | `loopback` | Loopback addresses, for lab and local fixtures. |
| link-local | `link-local` | Link-local unicast addresses. A scoped IPv6 candidate must also match the rule's interface scope: an allow rule must name that zone (§4). |
| special-use | `special-use` | Other special-use unicast ranges in the table. Such a range is not public merely because it is not RFC 1918. |
| metadata | `metadata` | An additive overlay for cloud metadata addresses and operator extensions. It is not a synonym for link-local space. |

An address that belongs to several protected classes requires every applicable acknowledgment on the authorizing rule. A broad allow rule without an acknowledgment does not authorize a protected address.

## 3. Candidate authorization

`Authorize` applies these steps in order:

1. A policy that `NewPolicy` did not build, including the zero value, returns `ErrInvalidPolicy`. It does not return a decision.
2. The candidate is validated. It is rejected with `ErrInvalidCandidate` when the address is not valid, when the address carries an embedded zone, when the port is 0, when a zone is not valid zone text, when a zone is given for an address that is not IPv6 link-local unicast, or when the address is unspecified, multicast or the IPv4 broadcast address. An IPv4-mapped IPv6 address is unmapped first, so classification and matching use its IPv4 form.
3. The class set is computed. It is the union of every table entry that contains the address and is not excluded by that entry, plus `metadata` for each built-in or operator metadata prefix that contains the address. An empty union is `public`. Required acknowledgments are the class set without `public`.
4. Every matching deny rule is checked first, in any rule order. A match returns `ReasonDenied`.
5. Allow rules are checked in canonical order. A rule authorizes the candidate when its acknowledgments include every required acknowledgment. The first authorizing rule returns `ReasonAllowed`. If an allow rule matches but none authorizes, the result is `ReasonMissingAcknowledgment`.
6. Otherwise the result is `ReasonNoGrant`. A valid empty policy is deny-all and returns no error.

## 4. Rules

`NewRule(kind, prefix, ports, acks, target, zone)` validates one rule. Each violation returns `ErrInvalidRule` and no rule.

- The prefix must be valid, masked, and not IPv4-mapped.
- At least one port range is required. Each range must satisfy `1 <= Lo <= Hi <= 65535`.
- Acknowledgments must be a subset of the five protected classes. `public` is not an acknowledgment.
- A deny rule must have no acknowledgments.
- A target is optional. The zero value means no target. A given target must be a valid, non-mapped address inside the prefix, and it must not be an unspecified, multicast or broadcast address.
- A zone is optional. The empty string means no zone. A given zone requires an IPv6 prefix inside `fe80::/10` whose length is at least 10, and the zone must be valid zone text (§5). The zone text `-` is rejected, because the canonical text uses `-` for an absent zone (§6).

A rule with a target matches only that exact address. A rule with a zone matches only the same non-empty scope, compared byte for byte. The two rule kinds treat a missing zone differently:

- An **allow** rule without a zone matches only a candidate without a scope. A scoped IPv6 link-local candidate is therefore authorized only by an allow rule that names its zone. Non-link-local candidates have no scope, so their matching is unchanged.
- A **deny** rule without a zone matches every scope, so a deny can never be bypassed by supplying a scope. A deny rule with a zone matches only that scope.

The canonical text and digest do not encode this matching rule. It is fixed by the code version, as defined in the amendment named above.

## 5. Zone text

A valid zone is 1 to 15 bytes, drawn from ASCII letters, digits, `.`, `-` and `_`. This matches the Linux interface-name limit (IFNAMSIZ − 1). Numeric interface indexes are digits, so they are accepted. The single text `-` is not accepted as a rule zone (§4). A candidate scope `-` can match no allow rule, because no rule can carry that zone, and a zoneless deny still matches it.

A rule zone is compared byte for byte with the candidate scope, so the operator must write it exactly as the registered target spells its scope. A rule zone `2` does not match the scope `eth0`, and the candidate then fails closed.

## 6. Policy construction and canonical identity

`NewPolicy(rules, metadataExtensions)` copies its inputs and canonicalizes them:

- Rules are sorted by their canonical line, and identical rules collapse into one.
- Port ranges within a rule are sorted, and overlapping or adjacent ranges are merged.
- Metadata extensions must be valid, masked and not IPv4-mapped. They are sorted, and duplicates collapse.
- Empty inputs produce a valid deny-all policy. The zero value of `Policy` is invalid.

Each rule has the canonical line `rule kind=… prefix=… ports=… acks=… target=… zone=…`, where `-` stands for an absent acknowledgment set, target or zone. Because `NewRule` rejects the zone text `-` (§4), a rule that has a zone never prints `zone=-`, so the encoding of the zone is unambiguous. The canonical encoding begins with a header that names the format version and the classification table version. It then lists the rules and then the metadata extensions:

```text
policy format=1 classification=1
rule kind=allow prefix=10.0.0.0/8 ports=443-443 acks=private target=- zone=-
metadata-extension prefix=8.8.4.4/32
```

`Digest()` returns the SHA-256 of that encoding. A policy that `NewPolicy` did not build has the zero digest. `Equivalent(a, b)` is true only when both policies are valid and their encodings are equal. Two empty policies are equivalent. A zero policy is not equivalent to anything.

### 6.1 Decoding stored canonical text

The registry stores each policy as its digest and canonical text. A strict decoder in this package rebuilds a `Policy` from that text:

- The text is accepted only in the exact canonical form of §6: the header `policy format=1 classification=1`, `\n` line ends with a final newline, no carriage return, byte-order mark, blank line or surrounding space, the fixed field order, rule lines in canonical order without duplicates, and metadata-extension lines last.
- Rules and extensions are rebuilt through `NewRule` and `NewPolicy`, so every rule validation of §4 applies. In a rule line, `acks=-`, `target=-` and `zone=-` decode as an empty acknowledgment set, no target and no zone. A policy stored before the zone text `-` was rejected, with a rule zone `-`, is byte-identical to one with no zone and therefore decodes as a zoneless rule; the operator should replace such a policy.
- The decoder succeeds only when the rebuilt canonical text equals the input byte for byte and the rebuilt digest equals the stored digest. Otherwise it returns the zero `Policy` and a distinguishable error, and `Authorize` rejects the zero policy with `ErrInvalidPolicy`. Callers treat the error as a policy configuration failure, never as an empty or allow-all policy.
- A header with another format version or classification-table version is rejected. The error names the stored and supported versions and tells the operator to replace the policy. A future classification-table version therefore invalidates stored policies until they are re-imported.
- The decoder is pure: no network, name resolution, clock, environment, file or goroutine use.

## 7. Built-in metadata overlay

The following addresses always carry the `metadata` class. No policy can remove them.

- `169.254.169.254/32`
- `169.254.170.2/32`
- `100.100.100.200/32`
- `fd00:ec2::254/128`

Each adds `metadata` in addition to its underlying class from the table. An operator extension adds `metadata` the same way. Installation-specific metadata aliases belong in operator policy. The overlay is not an exhaustive cloud catalog.

## 8. Classification table

The table is ordered as shown. Addresses that match no entry and no overlay are `public`. The table is versioned as `ClassificationTableVersion`. The parity test in `rules_test.go` checks that the rows below equal the exported table.

<!-- BEGIN CLASSIFICATION TABLE -->
Classification table version: 1

| Prefix | Classes | Name | Reference | Except | Verification |
| --- | --- | --- | --- | --- | --- |
| 0.0.0.0/8 | special-use | this-network | RFC 791; RFC 1122 | - | UNVERIFIED |
| 10.0.0.0/8 | private | rfc1918-10 | RFC 1918 | - | UNVERIFIED |
| 100.64.0.0/10 | special-use | shared-address-space | RFC 6598 | - | UNVERIFIED |
| 127.0.0.0/8 | loopback | loopback-v4 | RFC 1122 | - | UNVERIFIED |
| 169.254.0.0/16 | link-local | link-local-v4 | RFC 3927 | - | UNVERIFIED |
| 172.16.0.0/12 | private | rfc1918-172-16 | RFC 1918 | - | UNVERIFIED |
| 192.0.0.0/24 | special-use | ietf-protocol-assignments-v4 | RFC 6890 | - | UNVERIFIED |
| 192.0.2.0/24 | special-use | documentation-test-net-1 | RFC 5737 | - | UNVERIFIED |
| 192.88.99.0/24 | special-use | 6to4-relay-anycast-deprecated | RFC 7526 | - | UNVERIFIED |
| 192.168.0.0/16 | private | rfc1918-192-168 | RFC 1918 | - | UNVERIFIED |
| 198.18.0.0/15 | special-use | benchmarking-v4 | RFC 2544 | - | UNVERIFIED |
| 198.51.100.0/24 | special-use | documentation-test-net-2 | RFC 5737 | - | UNVERIFIED |
| 203.0.113.0/24 | special-use | documentation-test-net-3 | RFC 5737 | - | UNVERIFIED |
| 240.0.0.0/4 | special-use | reserved-v4 | RFC 1112 | - | UNVERIFIED |
| ::1/128 | loopback | loopback-v6 | RFC 4291 | - | UNVERIFIED |
| ::/96 | special-use | ipv4-compatible-deprecated | RFC 4291 | ::/128, ::1/128 | UNVERIFIED |
| 64:ff9b::/96 | special-use | nat64-well-known | RFC 6052 | - | UNVERIFIED |
| 64:ff9b:1::/48 | special-use | nat64-local-use | RFC 8215 | - | UNVERIFIED |
| 100::/64 | special-use | discard-only | RFC 6666 | - | UNVERIFIED |
| 2001::/23 | special-use | ietf-protocol-assignments-v6 | RFC 2928 | - | UNVERIFIED |
| 2001:db8::/32 | special-use | documentation-v6 | RFC 3849 | - | UNVERIFIED |
| 2002::/16 | special-use | 6to4 | RFC 3056 | - | UNVERIFIED |
| fc00::/7 | private | unique-local | RFC 4193 | - | UNVERIFIED |
| fe80::/10 | link-local | link-local-v6 | RFC 4291 | - | UNVERIFIED |
| fec0::/10 | special-use | site-local-deprecated | RFC 3879 | - | UNVERIFIED |
<!-- END CLASSIFICATION TABLE -->

Outside the table, these addresses are invalid direct destinations and are rejected with `ErrInvalidCandidate`: `0.0.0.0` and `::` (unspecified), `224.0.0.0/4` and `ff00::/8` (multicast), and `255.255.255.255` (broadcast). The IPv4-mapped range `::ffff:0:0/96` has no class of its own. Its addresses are unmapped and classified by their IPv4 form.

## 9. Mapped forms and invalid destinations

- An IPv4-mapped IPv6 candidate, `::ffff:a.b.c.d`, is unmapped before validation, classification and matching. An IPv6 rule therefore never matches it.
- Rules whose prefix is IPv4-mapped are rejected by `NewRule`, and so are extensions of that form.
- Invalid destinations are rejected even when a broad grant exists.

## 10. Verification status and completeness

- **Table entries:** every entry is `UNVERIFIED`. At verification time, no local copy of the IANA special-purpose registries or of the cited RFC texts was found. The search covered `/usr/share`, `/opt` and `/home/meriz/go`. Network access was not authorized. The seed values were not checked against the RFC texts.
- **Completeness against the IANA registries:** `UNVERIFIED`. This check was not performed.
- **Candidate omissions:** the following ranges were recalled from memory and are not verified. They are not in table version 1, and they currently classify as `public`. They are not added here. Adding or reclassifying an entry is an owner decision.
  - `3fff::/20`, documentation (RFC 9637)
  - `5f00::/16`, SRv6 segment identifiers (RFC 9602)
  - `::ffff:0:0:0/96`, IPv4-translated addresses (RFC 2765)
  - `192.31.196.0/24`, AS112-v4 (RFC 7535)
  - `192.52.193.0/24`, AMT (RFC 7450)
  - `192.175.48.0/24`, direct-delegation AS112 (RFC 7535)

## 11. Limitations

- Authorization covers only the socket-visible numeric destination. Unseen NAT, routing or downstream relay destinations are not authorized or detected. Operator policy must cover installation-specific metadata aliases.
- Resolver infrastructure is not a grant. The seam takes numeric addresses only. It accepts no hostname, and it performs no DNS.
- The package supports no proxy and reads no environment variables.
- The policy is a seam only. Numeric enforcement at each actual dial, including retries and re-resolution, is not implemented here. This package dials nothing.
- Binding a dial to the authorized scope is the dialer's obligation. This package authorizes only the (address, scope, port) it is given, and it never supplies or changes a scope.
- A zoneless allow rule makes `Authorize` return `allowed` for an unscoped IPv6 link-local candidate, and a zoned deny does not match it. The dialer must never contact such a candidate and must record a diagnostic instead. Such a candidate can come only from resolver answers, because endpoint registration rejects an unscoped link-local literal.
- The digest identifies the policy text, not the matching code version. A report saved outside the application can carry the same digest across different matching semantics. Delivery 2 retained history must bind the matching-semantics version (draft amendment 03, §3 D1-Z01 item 2).
- Unlisted addresses are public. The completeness of the classification table therefore limits the protection, and it must be reviewed whenever the table version changes.

## 12. Implementation choices

- A class set is a bit set. `ClassPublic` marks the absence of a special class.
- `RuleIndex` is the position of the deciding rule in canonical order. It is -1 when no rule decided the result.
- Errors are distinguishable with `errors.Is`: `ErrInvalidPolicy`, `ErrInvalidCandidate`, `ErrInvalidRule` and `ErrInvalidExtension`.
- A zero target means no narrowing. An empty zone means no narrowing on a deny rule. On an allow rule it matches only a candidate without a scope (§4). `NewRule` rejects the zone text `-`, so an empty zone and the printed `zone=-` mean the same thing (§6).
- An address with an embedded zone is rejected. The scope is passed separately.
- The `::/96` entry lists `::/128` and `::1/128` as exclusions. `::1/128` remains loopback.

## References

- [RFC 791](https://www.rfc-editor.org/rfc/rfc791), [RFC 1112](https://www.rfc-editor.org/rfc/rfc1112), [RFC 1122](https://www.rfc-editor.org/rfc/rfc1122), [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918)
- [RFC 2544](https://www.rfc-editor.org/rfc/rfc2544), [RFC 2928](https://www.rfc-editor.org/rfc/rfc2928), [RFC 3056](https://www.rfc-editor.org/rfc/rfc3056), [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849), [RFC 3879](https://www.rfc-editor.org/rfc/rfc3879), [RFC 3927](https://www.rfc-editor.org/rfc/rfc3927)
- [RFC 4193](https://www.rfc-editor.org/rfc/rfc4193), [RFC 4291](https://www.rfc-editor.org/rfc/rfc4291), [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737), [RFC 6052](https://www.rfc-editor.org/rfc/rfc6052), [RFC 6598](https://www.rfc-editor.org/rfc/rfc6598), [RFC 6666](https://www.rfc-editor.org/rfc/rfc6666), [RFC 6890](https://www.rfc-editor.org/rfc/rfc6890), [RFC 7526](https://www.rfc-editor.org/rfc/rfc7526), [RFC 8215](https://www.rfc-editor.org/rfc/rfc8215)
