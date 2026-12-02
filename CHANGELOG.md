# Changelog

Changes to the Auditable A2A Python SDK. A package version 0.X.Y implements the extension
`auditable-a2a/0.X`; Y counts the package's own fixes and dependency updates.

## 0.1.2 - 2026-12-02

- The endpoint client and the endpoint handler write their JSON bodies as UTF-8. The client escaped non-ASCII as
  `\uXXXX`, six bytes where UTF-8 takes three, so a record disclosing Japanese went out larger than it is; the
  handler already wrote UTF-8 but failed to write a body holding a lone surrogate, which has no UTF-8 form. Both now
  write UTF-8 and a lone surrogate as its JSON escape where it stands. No record, digest or signature changes: they
  are taken of the canonical form, not the wire.

## 0.1.1 - 2026-10-20

- `A2aAuditHost.open_session` refuses a countersigning key whose id is not `{hostKeys}#{kid}` (§7.1, §10.2).
  A delegate resolves a receipt's `host_key_id` at `hostKeys`; a key named any other way is never found there,
  and every countersignature it made reads as `host-signature-invalid`. Found when an audit host named its key
  by the bare `kid` its own registry used.
- `AuditedTask.record` records a transition, a question or an answer: a record that is not an access (§8.1). Its
  attempt has `mutates` and `egress` both `false`, its outcome is `success` however its body ends, and a resumption
  completes an accepted one with `success` instead of sending an execution report (§5.5), which is for accesses.
  Recorded through `action`, such a record read after a restart as an access that may have been performed.
  The own ledger gains a `record` entry: a ledger holding one cannot be resumed by 0.1.0, so do not move back to
  0.1.0 while Tasks it ran are still in flight.

## 0.1.0 - 2026-10-16

Initial release, implementing `auditable-a2a/0.1` over `auditable-mcp/0.4` through `auditable-mcp-sdk` 0.4,
with an optional binding to the official A2A Python SDK (`a2a-sdk` 1.2, the `a2a` extra). The TypeScript SDK's
0.1.0 implements the same release. See the README for what it covers.
