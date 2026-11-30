# bcrypt

bcrypt for hashing and verifying passwords, in full TypeScript.

## How to use

```bash
npm install --save @liuhlightning/bcrypt
# or
yarn add @liuhlightning/bcrypt
```

```typescript
import { hash, needsRehash, verify } from "@liuhlightning/bcrypt";

const passwordHash = hash("your password");
// store the password hash

const isThatYou = verify("input password", passwordHash);
```

### Rehash after a successful login

`verify` only returns a boolean. Use `needsRehash` to upgrade the cost once
the password has been checked:

```typescript
import {
  hash,
  needsRehash,
  verify,
  DEFAULT_REHASH_COST,
} from "@liuhlightning/bcrypt";

const ok = verify(inputPassword, storedHash);
if (!ok) {
  return reject();
}

if (needsRehash(storedHash)) {
  const upgraded = hash(inputPassword, DEFAULT_REHASH_COST);
  await db.users.update({ id: user.id }, { passwordHash: upgraded });
}
```

`needsRehash` returns `true` for malformed/unsupported hashes and for hashes
whose cost is below `targetCost` (default `12`). `$2a$`, `$2b$` and `$2y$` are
treated as equivalent.

## API

### `hash(content, cost = 10, salt?)`

Returns a `$2a$` hash.

- `content` — UTF-8 password, at most **72 bytes**, rejected if it contains a
  NUL (`\x00`) or an unpaired UTF-16 surrogate.
- `cost` — integer between 4 and 31. Default is 10. The cost is exponential:
  every `+1` roughly doubles the time. Consider `12` for new applications
  (about 200 ms per hash with this pure TypeScript implementation).
- `salt` — optional 22-character salt in the bcrypt base64 alphabet. It must
  encode exactly 16 bytes. When omitted, a cryptographically random salt is
  generated. Passing `""` is an error, not a request for a random salt.

### `verify(content, existHash, options?)`

Returns `true` when the password matches. It never throws for malformed input
(passwords, hashes, or dirty imported data): it returns `false` instead.
Accepts `$2a$`, `$2b$` and `$2y$` hashes.

- `options.maxCost` — reject hashes with a cost above this value before
  running bcrypt. Defaults to `DEFAULT_MAX_VERIFY_COST` (`14`). Raise it if
  you legitimately store hashes with a higher cost; a cost of 31 would block
  the event loop for hours.

### `needsRehash(existHash, targetCost = 12)`

Returns whether a stored hash should be replaced after a successful login.
Invalid hashes return `true`.

## Security notes and compatibility

- **72-byte limit.** bcrypt only reads the first 72 bytes of a password.
  This library makes that limit explicit: `hash` throws a `RangeError` and
  `verify` returns `false` for longer passwords. If you need to support long
  passphrases, pre-hash them (for example with SHA-256 and base64) and
  version the resulting format yourself; do not mix it with `$2a$` hashes.
  Hashes previously created from passwords longer than 72 bytes will no
  longer verify and those users must reset their password.
- **NUL bytes.** `"abc"` and `"abc\x00"` used to produce the same hash. NUL
  is now rejected (`hash` throws, `verify` returns `false`). Hashes of
  normal passwords are unchanged.
- **Unicode.** Passwords are encoded as UTF-8 without Unicode normalization:
  `"é"` (U+00E9) and `"e" + U+0301` are different passwords. Normalize on
  input if your application wants canonical equivalence. Unpaired surrogates
  are rejected because UTF-8 encoding would turn them all into U+FFFD.
- **Algorithm markers.** Verification accepts `$2a$`, `$2b$` and `$2y$`.
  New hashes are written as `$2a$`; the three markers are equivalent for
  passwords of at most 72 bytes.
- **Constant-time comparison.** The digest is compared with
  `crypto.timingSafeEqual`.
- **Synchronous API.** `hash` and `verify` block the event loop (about 50 ms
  at cost 10). In a latency-sensitive server, run them in a worker thread or
  a separate process.
