import { assert, assertEquals } from "./dev_deps.ts";
import { bytes, decodeBase64Url } from "./deps.ts";

import { TAG_LENGTH } from "./const.ts";
import { decrypt, encrypt } from "./ece.ts";
import { Header } from "./header.ts";
import { WithPaddingRecordIterable } from "./mod.ts";

Deno.test("encrypt/RFC8188/Example1", async () => {
  const input = new TextEncoder().encode("I am the walrus");
  const header = Header.fromBase64Url("I1BsxtFttlv3u_Oo94xnmwAAEAAA");
  const secret = decodeBase64Url("yqdlZ-tYemfogSmv7Ws5PQ");

  const result = await encrypt(input, secret, { header });

  assert(
    bytes.equals(
      new Uint8Array(result),
      decodeBase64Url(
        "I1BsxtFttlv3u_Oo94xnmwAAEAAA-NAVub2qFgBEuQKRapoZu-IxkIva3MEB1PD-ly8Thjg",
      ),
    ),
  );
});

Deno.test("encrypt/RFC8188/Example2", async () => {
  const input = new TextEncoder().encode("I am the walrus");
  const header = Header.fromBase64Url("uNCkWiNYzKTnBN9ji3-qWAAAABkCYTE");
  const secret = decodeBase64Url("BO3ZVPxUlnLORbVGMpbT1Q");
  const recordIterable = new WithPaddingRecordIterable(input, header.rs, 1);

  const result = await encrypt(recordIterable, secret, { header });

  assert(
    bytes.equals(
      new Uint8Array(result),
      decodeBase64Url(
        "uNCkWiNYzKTnBN9ji3-qWAAAABkCYTHOG8chz_gnvgOqdGYovxyjuqRyJFjEDyoF1Fvkj6hQPdPHI51OEUKEpgz3SsLWIqS_uA",
      ),
    ),
  );
});

Deno.test("encrypt/EmptyData", async () => {
  const secret = decodeBase64Url("yqdlZ-tYemfogSmv7Ws5PQ").buffer;
  const header = new Header({ rs: 25 });

  const result = await encrypt(new ArrayBuffer(0), secret, { header });

  // A single record containing only the padding delimiter.
  assertEquals(result.byteLength, header.byteLength + 1 + TAG_LENGTH);
  assertEquals((await decrypt(result, secret)).byteLength, 0);
});

Deno.test("encrypt/RecordBoundaries", async () => {
  const secret = decodeBase64Url("yqdlZ-tYemfogSmv7Ws5PQ").buffer;
  const header = new Header({ rs: 25 });

  // A record of 25 bytes holds up to 8 bytes of data.
  for (
    const [size, records] of [[7, 1], [8, 1], [9, 2], [16, 2], [17, 3], [40, 5]]
  ) {
    const input = new Uint8Array(size).fill(0x61);
    const iterable = new WithPaddingRecordIterable(input.buffer, header.rs);

    const result = await encrypt(iterable, secret, { header });

    assertEquals(iterable.length, records);
    assertEquals(
      result.byteLength,
      header.byteLength + size + records * (1 + TAG_LENGTH),
    );
    assertEquals(new Uint8Array(await decrypt(result, secret)), input);
  }
});

Deno.test("encrypt/RecordBoundaries/ExtraPadding", async () => {
  const secret = decodeBase64Url("yqdlZ-tYemfogSmv7Ws5PQ").buffer;
  const header = new Header({ rs: 25 });

  // With 4 bytes of extra padding, a record of 25 bytes holds 4 bytes of data,
  // except the last one that holds up to 8 bytes.
  for (const [size, records] of [[8, 1], [9, 2], [12, 2], [13, 3]]) {
    const input = new Uint8Array(size).fill(0x61);
    const iterable = new WithPaddingRecordIterable(input.buffer, header.rs, 4);

    const result = await encrypt(iterable, secret, { header });

    assertEquals(iterable.length, records);
    assertEquals(new Uint8Array(await decrypt(result, secret)), input);
  }
});

Deno.test("decrypt/RFC8188/Example1", async () => {
  const input = decodeBase64Url(
    "I1BsxtFttlv3u_Oo94xnmwAAEAAA-NAVub2qFgBEuQKRapoZu-IxkIva3MEB1PD-ly8Thjg",
  );
  const secret = decodeBase64Url("yqdlZ-tYemfogSmv7Ws5PQ");

  const result = await decrypt(input.buffer, secret);

  assert(
    bytes.equals(
      new Uint8Array(result),
      decodeBase64Url(
        "SSBhbSB0aGUgd2FscnVz",
      ),
    ),
  );
});

Deno.test("decrypt/RFC8188/Example2", async () => {
  const input = decodeBase64Url(
    "uNCkWiNYzKTnBN9ji3-qWAAAABkCYTHOG8chz_gnvgOqdGYovxyjuqRyJFjEDyoF1Fvkj6hQPdPHI51OEUKEpgz3SsLWIqS_uA",
  );
  const secret = decodeBase64Url("BO3ZVPxUlnLORbVGMpbT1Q");

  const result = await decrypt(input.buffer, secret);

  assert(
    bytes.equals(
      new Uint8Array(result),
      decodeBase64Url(
        "SSBhbSB0aGUgd2FscnVz",
      ),
    ),
  );
});
