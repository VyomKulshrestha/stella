# Stella publisher key

Every Stella study ledger and evidence export is signed with this Ed25519 key. Before relying on an
export, check that its `key_id` matches the one below. A signature shows who published a document,
not that the runs were performed as described.

- key id: `eaf84d0fae22d8e5`
- public key (hex): `107193a9ebe258bc3648a0e30e8f8a1aa05edee0e52e36272dd09418118368eb`

```bash
stella verify-export <export-dir> --expect-key-id eaf84d0fae22d8e5
stella verify runs/<run-id>/ledger.jsonl --pub <file holding the hex above>
```

If this key is ever rotated, the new key will be listed here with the date, and older exports stay
verifiable under the key id they name.
