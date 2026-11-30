import { doesNotThrow, notEqual, ok, strictEqual, throws } from "node:assert";
import test, { describe } from "node:test";
import {
  DEFAULT_MAX_VERIFY_COST,
  GENSALT_DEFAULT_LOG2_ROUNDS,
  MAX_PASSWORD_BYTES,
  base642Base64BCrypt,
  base64BCrypt2Base64,
  crypt,
  ekskey,
  encipher,
  generateSalt,
  hash,
  key,
  needsRehash,
  stream2Word,
  verify,
} from "../src";
import { P_ORIG, S_ORIG } from "../src/constant";

// 4f ce 3f f4 71 ae ca c2 b3 cf f1 28 29 20 db 9d
// T84/9HGuysKzz/EoKSDbnQ==
const TEST_SALT = "T84/9HGuysKzz/EoKSDbnQ";
// 70 61 73 73 77 6f 72 64 31 32 33
const TEST_PASSWORD = "password123";

// bcrypt salt for TEST_SALT (22 chars, bcrypt alphabet)
const BCRYPT_SALT = "R6297FEswqIxx9CmIQBZlO";
const TEST_HASH =
  "$2a$10$R6297FEswqIxx9CmIQBZlOs6Xvuhbg2FpHBbzdwyOkrfTZRvSJ36m";
const ABC_HASH = "$2a$10$R6297FEswqIxx9CmIQBZlOysU0RBGjue/0k5GQX/927F6InF5b/mC";

describe("bcrypt unit test", () => {
  test("base64", () => {
    const b = base642Base64BCrypt(TEST_SALT);
    strictEqual(b, "R6297FEswqIxx9CmIQBZlO");
    const bb = base64BCrypt2Base64(b);
    strictEqual(bb, TEST_SALT);
  });
  test("generate salt", () => {
    const s1 = generateSalt();
    const s2 = generateSalt();
    notEqual(s1, s2, "Salt should be different");
  });
  test("stream to word", () => {
    const p = Uint8Array.from(Buffer.from(TEST_PASSWORD, "utf-8"));
    const r1 = stream2Word(p, 0);
    strictEqual(r1, 0x70617373, "First word should be 0x70617373");
    const r2 = stream2Word(p, 4);
    strictEqual(r2, 0x776f7264, "Second word should be 0x776f7264");
    const r3 = stream2Word(p, 8);
    strictEqual(r3, 0x31323370, "Third word should be 0x31323370");
    const r4 = stream2Word(p, 12);
    strictEqual(r4, 0x61737377, "Fourth word should be 0x61737377");
    const r5 = stream2Word(p, 16);
    strictEqual(r5, 0x6f726431, "Fifth word should be 0x6f726431");
  });
  test("encipher", () => {
    const p = Int32Array.from(P_ORIG);
    const s = Int32Array.from(S_ORIG);
    let lr = [0, 0];
    lr = encipher(lr, 0, p, s);
    strictEqual(lr[0], 1886232524, "First word should be 1886232524");
    strictEqual(lr[1], 395498042, "Second word should be 395498042");
    lr = encipher(lr, 0, p, s);
    strictEqual(lr[0], -36316569, "First word should be -36316569");
    strictEqual(lr[1], -1177159120, "Second word should be -2052912941");
  });
  test("ekskey", () => {
    const p = Uint8Array.from(Buffer.from(TEST_PASSWORD, "utf-8"));
    const s = Uint8Array.from(Buffer.from(TEST_SALT, "base64"));
    const P = Int32Array.from(P_ORIG);
    const S = Int32Array.from(S_ORIG);
    ekskey(p, s, P, S);
    strictEqual(Buffer.from(P).toString("base64"), "Th3Fn2HFdK4GaZ78PBJ57fcp");
    strictEqual(
      Buffer.from(S).toString("base64"),
      "7s+TgpUCi0ZHZIg8CV3yv5lwcgMOVA6jpgJY0/Bk8kUW4OAvVk6lbddbUJMMhCkWEgUQAYdJpgBl8ryIEPzrqO/ukiFttnrroUBrAlVP6mEhhS3ntGvZY3YPbKIkanPxOgvBKYuja9dmEAHzkq2GhSBd6IA3oODFMPx90gGJ3gN403YD0kQAcnakYlOIKT2OEgtYtQI25TwzoqYz5I7Usb5mX5yxwZx9aB+uMCMpNPie+DD1ymDVA+d0Nmqz/3q9+FlexGP0ml5mEbG6PguwJ92uYOjb6thmlElo9Meq5ZVd34NTQ+OR8dTKvnb8Ryfv2uPheVniI01zIdFqQSK0SE5pl/Mtv2ExAF2uXYf7snyvMsFke7DG9d5n7yfdJy9GzWsi4k2HwVOR7fhAhuYEmxNjZYODHE0LQtOp2LjYJaIgFtgHe/gJdoouqDDKeIapjBXU5wMczhCdNk4I3k4iLJ9F826oGlq7RwsQIetpuUuPEO2/4fE62Hv6IiwyQITcpPiKICtsm8iLlDdRyfBtBFQCZc++NzcRreDptcLkBgo2TE3oCw9V77w/napeR3d1LZr8AEM1ylsWDqhOgcRJt8sJANsySndNUsJfliTrEPoMML79JO01olVQLXsPW5AFIbL7ks3Nd0gD2GjBICcgQLt3XyWYewlbc0k6q5VubmNJaRI7T/wcZegVaorZl5MN/9tGXI1ZXiu7srT8mp13yZ7fCmfxthWrwtAcSFD2NOhSjtdJFDlewP2HT/h67V5XMml4Fkex9U9mlbVh3HkVjkMlRahB8FhzVtuojYlCR2rPVRrlN2woAQEnTIqUN0LY5F8/SU7bmNgPAEEZgl53mvweVAl89DwrHDm4LWDAvf4Vqnxu8lNSkWegyATVoHQmWpvrwmjMpWeXmHWWulxkzsgntiIqiK4/J4vXwIwHSusOpWC69hl24WeBFz24uPWd7D6nRyKA5ujlyqIAAkiEdyuL8F4lpCxQ7QKTSt+88FWicOIaR0agTKKM2gj8QLWjnS37UMUjmflvOsMuYeZSiRYpyNoydwX8DHuhx+p0VHfKk48LVTCxiKtbi3Gf9biqgjNPxAAgvhLp5xmFMv0yyX0fn9ULcVuplYjWNBbwSDfHENURWkVJ0jPOUKUhP6zgjGgZgLHDP1sGWSR8Np1Pn2n7HS+2474X/g6eKfEbXGMSugbG0Kk/nKZ/gC8oRSFzlzR5+XIhSnjpPao0Te7TgVz821GLYeIfsufj4hTgp7drKZC12uZidGTVhpwIIXFUSP3l0YLXDXS1JKMgZNDwJPTOLbCUBQ9ParprvieOS1itFK+c7Yd2F0GZXXX7Ziw3RZmMEipmGuHDFkYh9ZwJWw==",
    );
  });
  test("key", () => {
    const p = Uint8Array.from(Buffer.from(TEST_PASSWORD, "utf-8"));
    const P = Int32Array.from(P_ORIG);
    const S = Int32Array.from(S_ORIG);
    key(p, P, S);
    strictEqual(Buffer.from(P).toString("base64"), "dPbrzLh5SLkSv+6QF6TmhCzK");
    strictEqual(
      Buffer.from(S).toString("base64"),
      "NVoqXuZYeQ0zl5A7O75JrYZgFcyJ0n7bsgMUpQn/2I3/1j+pMK0w9iHGg7tvdbvOj2qnw2aHbZ+iKKkkck7T52gBnUQ+3kDx6MpOCVS2zYKNbq019XQ6riWQuCtbrNMhC2LCGiGxNzh/Th8hjWdW41Mjoqep45ZAYYaEnwOQsJqEIhLQ4Kjq6HhH4AzfpPFSPfhm6gsqESFmphWXJXG8qT3mbf6F+WrKA+HT+Z5N3OfnJsD/yg5v6zDotzAqcE0AbhvurkISo99+E1sjp6/Ec4ZJ3DeiNhAhE4L5GyykCHctjoDWVjsSPsovhfAyhWfez8CiLhg2z5JcH4IzPt2DXc03vBx6gzFX4GuETiMBGUyp3f4wIX48hCDhnE0vu3DB/HLUtlBgucPufRJ3nwvH0Q99eW3wOtotNgcvNxzonTKFbi5KLbFHpLehctLSwkYCpFts2YPZE+K3DVzYGmYcJ4rQIJ8YICV8Dfg3h2rS223HnX/bZSSIEijEhM+PfOKTo58+qwfISWBrF7KvWTGRy3Rq3/hK8Redw+G+qKr2cAefskTXHgRb9oLNUzKm/yubwVGjGdHn58z41DCOo6tCN4nmRFemOuwustrhPfiWV0ZqH+b3L1ATZVpOfktefG/5hVo81jo/9qZfe5Y4RGNvQPegJmkJ4Vnvj0ZPhW5XE3B95Unm38YxtvQ8o2pcHl391u6zLObMRpdQ/+U0RmA885dZ+faotIG0u4BK6CUrSlSxbh2Ok/6ylcZIONHOv7Bibaacjr40RfKraI3r3GVWBthvEZs+PKfG4MWEt3VPQFHr3L7wyz44gaeFlpJRiGxhJTqepM2dUtVCe4lOV35FPd/JmAcYVW5+fcBnluuAfHhsXYGS0r6629kEC4sbPlLbJRuDbaFS/nO4Sk1Wy4q4X+0ujmHgUEUrXDrI1W2bIL0TKW2051LC2jE5w+DtfdoAde6pGSYmmkDO1gQxjaB8UdahwjAYQ8oALn90R7GTw6uAy+qomrVR31qdOjQxgc3L+t0zCUtKRre0RVJYDbolkZwA6PXLyrQfhHnx6+XNa9iA5bI4C56wxgQu4o3Y3VLoBRTydunXzz2O/pSRfcYYC4f5P0BZDcimvGpb8j/XNAoAEGOIXOe/NWsunzOeKIAye03KuKoqsYaOkdQXQUVRt4LP+HcgnNByY0w0Gd+QKr1Rbl3+tybyuAVynQRmuzfXhkq/d3XokDjUrolRbqrsRG4ov34sEOkSc0hACdfzdVv++dr8xH3UPX+O+AByXM8jjX17Z7cjAoqW16yCLNQib7ah9LhoCVqo8r2ePm57awCodqIw+EzL7oTFyZYGYUKX4tSffqZcN7IyQo8MEl/Mjw==",
    );
  });
  test("crypt", () => {
    const p = Uint8Array.from(Buffer.from(TEST_PASSWORD, "utf-8"));
    const s = Uint8Array.from(Buffer.from(TEST_SALT, "base64"));
    const r = crypt(p, s, GENSALT_DEFAULT_LOG2_ROUNDS);
    strictEqual(
      Buffer.from(r).toString("base64"),
      "qQ+Q1AS67gbJxw8O1KfKKlo/0dGAf2hv",
    );
  });
  test("hash", () => {
    const h = hash(
      TEST_PASSWORD,
      GENSALT_DEFAULT_LOG2_ROUNDS,
      base642Base64BCrypt(TEST_SALT),
    );
    strictEqual(h, TEST_HASH);
  });
  test("verify", () => {
    const v = verify(TEST_PASSWORD, TEST_HASH);
    ok(v);
  });
});

describe("bcrypt intergration test", () => {
  test("hash and verify", () => {
    const h = hash(TEST_PASSWORD);
    const v = verify(TEST_PASSWORD, h);
    ok(v);
  });
});

describe("verify: dirty stored data must return false, never throw", () => {
  const dirtyHashes = [
    null,
    undefined,
    123,
    {},
    [],
    true,
    "",
    TEST_HASH.slice(0, 59),
    TEST_HASH + "x",
    // valid shape, invalid salt character
    "$2a$10$" + "!".repeat(22) + TEST_HASH.slice(29),
    // valid shape, invalid digest character
    TEST_HASH.slice(0, 29) + "!" + TEST_HASH.slice(30),
    // unsupported algorithm
    "$2x$" + TEST_HASH.slice(4),
    "$2$" + TEST_HASH.slice(4),
    // out-of-range / non-numeric cost
    "$2a$03$" + TEST_HASH.slice(7),
    "$2a$32$" + TEST_HASH.slice(7),
    "$2a$1x$" + TEST_HASH.slice(7),
    // junk
    "not a hash",
    "$2a$10$",
  ];

  for (const dirty of dirtyHashes) {
    test(`verify rejects ${JSON.stringify(dirty)}`, () => {
      doesNotThrow(() => verify("password123", dirty as string));
      strictEqual(verify("password123", dirty as string), false);
    });
  }

  test("non-string passwords return false", () => {
    for (const dirty of [null, undefined, 123, {}, []]) {
      doesNotThrow(() => verify(dirty as unknown as string, TEST_HASH));
      strictEqual(verify(dirty as unknown as string, TEST_HASH), false);
    }
  });
});

describe("password edge cases", () => {
  const salt = BCRYPT_SALT;
  const abcHash = ABC_HASH;

  test("NUL in password is rejected instead of colliding with its prefix", () => {
    throws(() => hash("abc\0", 4, salt), /NUL/);
    strictEqual(verify("abc\0", abcHash), false);
    // historical hash of "abc" still verifies with "abc"
    ok(verify("abc", abcHash));
  });

  test("lone surrogates are rejected", () => {
    throws(() => hash("\ud800", 4, salt), /well-formed Unicode/);
    throws(() => hash("\udc00", 4, salt), /well-formed Unicode/);
    throws(() => hash("a\ud800b", 4, salt), /well-formed Unicode/);
    strictEqual(verify("\ud800", abcHash), false);
  });

  test("valid surrogate pairs are accepted", () => {
    const h = hash("😀", 4, salt);
    ok(verify("😀", h));
  });

  test("passwords are limited to 72 UTF-8 bytes", () => {
    strictEqual(MAX_PASSWORD_BYTES, 72);

    const h72 = hash("A".repeat(72), 4, salt);
    ok(verify("A".repeat(72), h72));

    throws(() => hash("A".repeat(73), 4, salt), RangeError);
    throws(() => hash("A".repeat(72) + "EVIL", 4, salt), RangeError);
    throws(() => hash("é".repeat(37), 4, salt), RangeError); // 74 bytes
    ok(hash("é".repeat(36), 4, salt)); // 72 bytes

    // bcrypt only sees the first 72 bytes, so legacy hashes must not be
    // silently matched against longer input.
    strictEqual(verify("A".repeat(73), h72), false);
    strictEqual(verify("A".repeat(72) + "EVIL", h72), false);
  });

  test("Unicode is not normalized (documented behaviour)", () => {
    const precomposed = hash("\u00e9", 4, salt);
    const decomposed = hash("e\u0301", 4, salt);
    notEqual(precomposed, decomposed);
  });

  test("non-string passwords throw in hash", () => {
    for (const dirty of [null, undefined, 123, {}, []]) {
      throws(() => hash(dirty as unknown as string), TypeError);
    }
  });
});

describe("hash: salt and cost validation", () => {
  test("empty salt is not treated as 'generate one'", () => {
    throws(() => hash("x", 4, ""), TypeError);
  });

  test("invalid salts are rejected", () => {
    throws(() => hash("x", 4, "short"), TypeError);
    throws(() => hash("x", 4, BCRYPT_SALT + "A"), TypeError);
    throws(() => hash("x", 4, BCRYPT_SALT.slice(1) + "!"), TypeError);
    throws(() => hash("x", 4, "T84/9HGuysKzz/EoKSDbnQ+A"), TypeError);
    throws(() => hash("x", 4, null as unknown as string), TypeError);
  });

  test("valid salt is embedded verbatim", () => {
    const h = hash("x", 4, BCRYPT_SALT);
    strictEqual(h.slice(0, 7 + 22), `$2a$04$${BCRYPT_SALT}`);
    ok(verify("x", h));
  });

  test("invalid costs are rejected", () => {
    for (const cost of [3, 32, 4.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      throws(() => hash("x", cost as number, BCRYPT_SALT), RangeError);
    }
  });
});

describe("hash format compatibility", () => {
  test("$2b$ and $2y$ hashes verify", () => {
    ok(verify(TEST_PASSWORD, "$2a$" + TEST_HASH.slice(4)));
    ok(verify(TEST_PASSWORD, "$2b$" + TEST_HASH.slice(4)));
    ok(verify(TEST_PASSWORD, "$2y$" + TEST_HASH.slice(4)));
  });

  test("output remains $2a$", () => {
    ok(hash("x", 4, BCRYPT_SALT).startsWith("$2a$04$"));
  });
});

describe("verify: cost cap", () => {
  test("default cap is 14", () => {
    strictEqual(DEFAULT_MAX_VERIFY_COST, 14);
  });

  test("hashes above the cap are rejected without running bcrypt", () => {
    // Same salt/digest as TEST_HASH, only the cost marker differs.
    const expensive = "$2a$15$" + TEST_HASH.slice(7);
    strictEqual(verify(TEST_PASSWORD, expensive), false);

    const absurd = "$2a$31$" + TEST_HASH.slice(7);
    strictEqual(verify(TEST_PASSWORD, absurd), false);
  });

  test("maxCost can be raised by the caller", () => {
    // cost marker 10 is below the default cap, so this also documents that
    // the option is validated.
    throws(() => verify(TEST_PASSWORD, TEST_HASH, { maxCost: 3 }), RangeError);
    throws(() => verify(TEST_PASSWORD, TEST_HASH, { maxCost: 32 }), RangeError);
    ok(verify(TEST_PASSWORD, TEST_HASH, { maxCost: 10 }));
  });
});

describe("needsRehash", () => {
  test("low cost hashes need a rehash", () => {
    strictEqual(needsRehash(TEST_HASH), true); // cost 10, target 12
    strictEqual(needsRehash(TEST_HASH, 10), false);
    strictEqual(needsRehash("$2a$09$" + TEST_HASH.slice(7), 10), true);
  });

  test("high cost and alternative algorithms do not", () => {
    strictEqual(needsRehash("$2a$12$" + TEST_HASH.slice(7)), false);
    strictEqual(needsRehash("$2b$12$" + TEST_HASH.slice(7)), false);
    strictEqual(needsRehash("$2y$12$" + TEST_HASH.slice(7)), false);
  });

  test("malformed hashes need a rehash", () => {
    for (const dirty of [null, undefined, "", "junk", "$2a$10$"]) {
      strictEqual(needsRehash(dirty as string), true);
    }
  });

  test("invalid target cost throws", () => {
    throws(() => needsRehash(TEST_HASH, 3), RangeError);
    throws(() => needsRehash(TEST_HASH, 32), RangeError);
    throws(() => needsRehash(TEST_HASH, 12.5), RangeError);
  });
});
