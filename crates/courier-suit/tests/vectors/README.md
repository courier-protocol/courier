# Test vectors of the SUIT profile

Test material. Every private key in this directory is public. Do not put
these keys into a device.

| File | Content |
|------|---------|
| `profile.txt` | Envelopes of the profile (`docs/zephyr.md`, Section 7.3) |
| `draft-38.txt` | Examples 0 and 1 of draft-ietf-suit-manifest-38, Appendix B, with their public key |

Format of `profile.txt`: one entry per line, fields separated by a space,
values in hexadecimal. A line with `#` is a comment.

- `author-private-key`, `author-public-key`: P-256 scalar and uncompressed
  point.
- `vendor-id`, `class-id`: the product of the device.
- `content-key`: AES-128 key of the encrypted payload. The counter block is
  in the manifest.
- `envelope <name> <result> <bytes>`: the result is `ok` or the error code
  of `courier_suit::Error`.

The image has 5000 bytes. Byte `i` has the value `i mod 251`.

Write `profile.txt` again after a change of the profile:

```
COURIER_WRITE_VECTORS=1 cargo test -p courier-suit --test vectors
```
