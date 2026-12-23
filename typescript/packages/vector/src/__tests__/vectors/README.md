# Vector golden vectors

Transactions rewritten by the Rust `VectorSigner` (`vector-signer` 0.2.0-rc.2, as pinned in `rust/Cargo.toml`), for the TypeScript suite to reproduce.

`rust.json` fields, bytes as lowercase hex:

- `feePayer`, `thirdSigner`: the public keys of the ed25519 keypairs of 32 bytes of `0x03` and of `0x06`. Vector requires both to be on the curve.
- `nonce`, `slot`: the `VectorState` the nonce source returned, 32 bytes of `0x09` and slot `1000`.
- `mlDsa44` / `falcon512`:
    - `secretKey`, `publicKey`: the key of seed 32 bytes of `0x2a`, the same key as in the [PQC vectors](../../../../pqc/src/__tests__/vectors).
    - `vector`, `system`: the Vector account and its system PDA.
    - `submitted`: the wire transaction handed to the signer. It makes three System transfers of 1,000 lamports to the fee payer: from the Vector account, from its system PDA, and from the third signer. The recent blockhash is 32 bytes of `0x07`.
    - `rewritten`: the wire transaction the signer returned, with the default expiry.
    - `validUntil`: the expiry slot in its `Advance`.
    - `digest`: the digest its `Verify` names and its signature is over, before the `"vector:"` prefix.

The file is frozen. Signatures are randomized, so regenerating it changes `rewritten`. Never regenerate it to make a suite pass: a mismatch means an implementation drifted. It was last regenerated when Vector 0.2 changed the transaction format.

Rust and TypeScript order the accounts of a compiled message differently, so the suite compares decoded instructions, not message bytes. The digest does not depend on that order.
