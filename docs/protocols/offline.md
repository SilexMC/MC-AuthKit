# Offline Authentication Specification

Reference specification for `src/offline.rs`.

## Algorithm

Offline player UUIDs follow Mojang's deterministic name-based UUIDv3 construction:

1. Concatenate the ASCII prefix `"OfflinePlayer:"` with the UTF-8 bytes of `username`.
2. Compute the 128-bit MD5 digest of the concatenated bytes.
3. Set UUID version bits (byte 6 high nibble) to `0x30` (version 3) and RFC 4122 variant bits (byte 8 top two bits) to `0x80`.

## Reference Vector

- Input: `"Steve"`
- Expected UUID: `5627dd98-e6be-3c21-b8a8-e92344183641`

## Validation & Dependencies

- `offline::authenticate` rejects empty or whitespace-only usernames with `AuthError::InvalidInput`.
- `offline` depends only on `md-5`, `uuid`, and `serde`, requiring zero HTTP or async runtime crates.
