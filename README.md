# ko-tbl-decrypt

A small, dependency-free Python decryptor for the encrypted `.tbl` data files
shipped with some Knight Online clients (the NTTGame / `KnightOnlineEn` build).

The `.tbl` files hold the game's static tables — items, skills, monsters, NPCs
and so on. They are encrypted, so you can't just open them. This reverses the
encryption and hands you back the raw table bytes.

## What the encryption is

Two layers, applied in this order when the client loads a table:

1. **Modified DES.** A 16-round Feistel cipher, but with the Initial/Final
   Permutations stripped out and *no swap on the final round* — which is what
   makes decryption just encryption with the subkeys in reverse order. The 16
   subkeys aren't derived from a plain key either; they fall out of a 4-round
   KDF that folds the string `8sgpV&22dsdLg3k` into four hardcoded 56-bit
   "strengthening" states. The payload is processed as 8-byte ECB blocks.
2. **LCG stream cipher.** The DES output is then run through a tiny 16-bit LCG
   keystream — seed `0x418`, multiplier `0x8041`, increment `0x1804`.

File layout:

```
[0x00 .. 0x10)   16-byte magic
[0x10 .. 0x14)   decrypted size, big-endian u32
[0x14 ..     )   encrypted payload, length is a multiple of 8
```

Every constant — the E/P/PC-2 tables, the shift schedule, all eight S-boxes and
the four KDF states — is in the source. I pulled them out of the client's memory
image and checked the DES half against a textbook implementation; the LCG pass
was verified byte-for-byte against the original routine under emulation.

## Usage

Python 3, nothing else to install.

```
python tbl_crypto.py path/to/Skill_Magic_1.tbl
```

That prints the header, the decrypted size and a heuristic dump of the first
record. To get the bytes from your own code:

```python
from tbl_crypto import decrypt_tbl

data = decrypt_tbl("C:/NTTGame/KnightOnlineEn/Data/Item.tbl")
# data == the raw decrypted table
```

You can also grep the decrypted table for a known id:

```
python tbl_crypto.py Skill_Magic_1.tbl 490001
```

## Notes

- This only deals with the crypto and the file framing. The decrypted blob is a
  column-typed table (`[header][colCount][colType...][rows]`). I never fully
  pinned down the type→reader mapping, so the record parsing in `__main__` is a
  heuristic (small int + printable bytes → string, otherwise int). Decoding a
  specific table's schema is up to you.
- If the magic doesn't match, this isn't your format — different clients use
  different keys and constants.

## License

MIT — see [LICENSE](LICENSE).
