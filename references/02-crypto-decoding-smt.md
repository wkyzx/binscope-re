# Data Decoding, Cryptography & SMT Constraint Solving

> **Scope**: Reference specification for identifying encodings, symmetric/asymmetric cryptographic primitives, hash constants, runtime key/IV extraction hook points, and Z3 Python SMT bitvector modeling for validation predicates and custom transforms.

## Table of Contents

1. [Signature & Detection Matrix](#1-signature--detection-matrix)
2. [Classical Encodings & Custom Data Transforms](#2-classical-encodings--custom-data-transforms)
3. [Stream & Block Cipher Constants and Structural Signatures](#3-stream--block-cipher-constants-and-structural-signatures)
4. [Cryptographic & Non-Cryptographic Hash Constants](#4-cryptographic--non-cryptographic-hash-constants)
5. [Asymmetric Crypto, ASN.1 DER & Runtime Key/IV Extraction](#5-asymmetric-crypto-asn1-der--runtime-keyiv-extraction)
6. [Z3 Python SMT Constraint-Modeling Workflow & Pitfalls](#6-z3-python-smt-constraint-modeling-workflow--pitfalls)

---

## 1. Signature & Detection Matrix

Start every crypto or encoding investigation by running automated constant scanning (`scripts/crypto_scan.py`) before reading decompiled loops manually.

| Static / Dynamic Evidence | Algorithm Family | Immediate Verification Check |
|---|---|---|
| `63 7C 77 7B F2 6B 6F C5` or `52 09 6A D5 30 36 A5 38` in `.rdata` | AES (Software S-Box / Inv S-Box) | Check whether table is standard 256-byte AES or modified permutation |
| `aesenc`, `aesenclast`, `aesdec`, `aeskeygenassist`, `aesimc` in `.text` | AES-NI Hardware Instructions | Inspect `xmm` key-schedule setup and round count (`10`=128, `12`=192, `14`=256) |
| `0x9E3779B9` (or `0x61C88647` / `-0x61C88647`) + `<< 4`, `>> 5` | TEA / XTEA / XXTEA | Confirm round count (`32` standard) and whether delta was altered |
| `"expand 32-byte k"` (`0x61707865`, `0x3320646E`, `0x79622D32`, `0x6B206574`) | ChaCha20 / Salsa20 | Inspect quarter-round rotations (`<<< 16, 12, 8, 7` = ChaCha20) |
| Two 256-byte loops: `S[i]=i`, `j=(j+S[i]+k[i%n])&0xFF; swap` | RC4 (KSA + PRGA) | No magic constant; verify byte swap + `S[(S[i]+S[j])&0xFF]` XOR |
| `0x243F6A88`, `0x85A308D3`, `0x13198A2E`, `0x03707344` | Blowfish P-Array (hex digits of pi) | Verify 18-entry P-array + four 256-entry S-boxes |
| `0x67452301`, `0xEFCDAB89`, `0x98BADCFE`, `0x10325476` | MD5 / SHA-1 (add `0xC3D2E1F0`) | Check round constants (`0xD76AA478` = MD5; `0x5A827999` = SHA-1) |
| `0x6A09E667`, `0xBB67AE85`, `0x428A2F98`, `0x71374491` | SHA-256 | Confirm 64-entry `K` table and initial `H0..H7` state |
| `0xEDB88320` or `0x04C11DB7` or `0x82F63B78` | CRC32 (IEEE / Castagnoli) | Verify initial accumulator (`0xFFFFFFFF`) and final XOR |
| `0x811C9DC5` + `0x01000193` (or `5381` + `* 33`) | FNV-1a (32-bit) / DJB2 | Commonly paired with export-table API hashing or string tables |
| 64-byte ASCII alphabet string + `>> 2`, `<< 4`, `& 0x3F`, `=` padding | Base64 (Standard or Custom) | Compare alphabet byte-for-byte against `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/` |
| `30 82 .. .. 02 82` (ASN.1 SEQUENCE + INTEGER) | RSA / ECC DER Key Blob | Inspect with `openssl asn1parse -inform DER` |

---

## 2. Classical Encodings & Custom Data Transforms

Embedded strings, configuration tables, and validation tokens frequently use lightweight reversible transforms rather than full ciphers.

### 2.1 XOR Transform Families

| Variant | Assembly / Pseudocode Signature | Automated Recovery Method |
|---|---|---|
| Single-byte XOR | `buf[i] ^= K` inside tight loop (`xor byte ptr [rcx+rax], dl`) | Exhaustive 256-key sweep scored by printable ASCII / English bigram frequency or known magic (`MZ`, `PK`, `{`) |
| Multi-byte repeating XOR | `buf[i] ^= key[i % keylen]` (`div`/`rem` or wrapped index counter) | Index of Coincidence / Kasiski key-length estimation + per-column frequency analysis |
| Rolling / CBC-style XOR | `buf[i] ^= buf[i-1]` or `key = (key + step) & 0xFF` | Identify seed byte (`IV`) and recurrence relation in decompiler; invert directly in Python |
| Null-preserving XOR | `if (b != 0 && b != k) b ^= k` | Standard XOR scanner misses intact `0x00`/`k` bytes; replicate exact branch condition |

### 2.2 Base64, Base32, Base85 & Bit-Packing

- **Standard Base64 Alphabet**: `A-Za-z0-9+/` with `=` (`0x3D`) padding; URL-safe variant replaces `+/` with `-_`.
- **Custom-Alphabet Base64**: Identical bit-shift skeleton (`(b0 >> 2)`, `((b0 & 3) << 4) | (b1 >> 4)`, `((b1 & 0xF) << 2) | (b2 >> 6)`, `(b2 & 0x3F)`), but indexes a permuted 64-byte string in `.rdata`. Decode by building a translation table (`str.maketrans(custom, standard)`) before `base64.b64decode`.
- **Base32 (RFC 4648)**: 32-char table (`A-Z2-7`), 5-bit groups (`& 0x1F`), 8-char quantum.
- **Base85 / Ascii85 / Z85**: Multiplies/divides by powers of `85` (`85^4 = 52200625`, `85^3 = 614125`, `85^2 = 7225`) encoding 4 bytes into 5 printable characters.
- **Custom Substitution & Bit-Packing**: Look for 256-byte lookup tables (`movzx eax, byte ptr [rbx+rax]`) or bit-stream shifts accumulating bits into a 32/64-bit reservoir with mask `(1 << width) - 1`.

```python
import base64

STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

def decode_custom_b64(encoded: str, custom_alphabet: str, pad: str = "=") -> bytes:
    """Decodes a custom-alphabet Base64 string using exact symbol remapping."""
    assert len(custom_alphabet) == 64 and len(set(custom_alphabet)) == 64
    table = str.maketrans(custom_alphabet + pad, STD_B64 + "=")
    return base64.b64decode(encoded.translate(table))
```

---

## 3. Stream & Block Cipher Constants and Structural Signatures

### 3.1 Verified Cipher Magic Constants & Parameters

| Cipher | Block / Key Size | Identifying Hex Constants (Canonical Byte Order) | Structural Loop Markers |
|---|---|---|---|
| **AES** | 128-bit block; 128/192/256-bit key | Forward S-box: `63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76`<br>Inverse S-box: `52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB`<br>Rcon: `01 02 04 08 10 20 40 80 1B 36` | T-table implementations store four 1KB tables (`Te0..Te3`, `Td0..Td3`) starting with `C6 63 63 A5`; AES-NI uses `aesenc`/`aesenclast`/`aesdec`/`aesdeclast`/`aeskeygenassist`/`aesimc` |
| **RC4** | Stream; variable key (1–256 B) | None (purely structural) | 256-byte state `S[0..255]`: KSA (`S[i]=i`, then `j=(j+S[i]+key[i%len])&0xFF; swap`) + PRGA (`i=(i+1)&0xFF; j=(j+S[i])&0xFF; swap; out ^= S[(S[i]+S[j])&0xFF]`) |
| **TEA** | 64-bit block; 128-bit key | Delta `0x9E3779B9` (or subtracted `0x61C88647`); final sum `0xC6EF3720` (`32 * delta` mod $2^{32}$) | 32-round Feistel: `v0 += ((v1 << 4) + k0) ^ (v1 + sum) ^ ((v1 >> 5) + k1)` |
| **XTEA** | 64-bit block; 128-bit key | Delta `0x9E3779B9` (`0x61C88647`) | 32-round Feistel: `v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3])`, `sum += delta`, key index `(sum >> 11) & 3` |
| **XXTEA** | Variable (`n*32`-bit); 128-bit key | Delta `0x9E3779B9` | `rounds = 6 + 52 // n`; `MX` macro combines `(z>>5 ^ y<<2) + (y>>3 ^ z<<4)` |
| **ChaCha20** | 512-bit state; 256-bit key + 96-bit nonce | Sigma `"expand 32-byte k"` -> LE `0x61707865, 0x3320646E, 0x79622D32, 0x6B206574`<br>Tau `"expand 16-byte k"` -> LE `0x61707865, 0x3120646E, 0x79622D32, 0x6B206574` | 4x4 `uint32` matrix, 20 rounds (10 double-rounds), ARX quarter-round rotations `<<< 16, 12, 8, 7` |
| **Salsa20** | 512-bit state; 256/128-bit key | Same sigma/tau strings placed on diagonal (`state[0,5,10,15]`) | Quarter-round rotations `<<< 7, 9, 13, 18` |
| **DES / 3DES** | 64-bit block; 56/168-bit key | Initial Permutation `IP`: `58, 50, 42, 34, 26, 18, 10, 2...`<br>S-box 1 row 0: `14, 4, 13, 1, 2, 15, 11, 8` | 16 Feistel rounds with 48-bit subkeys, `E` expansion table, 8 S-boxes (6-bit -> 4-bit) |
| **Blowfish** | 64-bit block; 32–448-bit key | P-array prefix: `0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344` | 16 Feistel rounds; key schedule runs 521 encryptions to mutate P-array and 4 S-boxes |
| **Twofish** | 128-bit block; 128/192/256-bit key | MDS matrix polynomial `0x169`, RS matrix `0x14D`, `q0`/`q1` 4-bit t-boxes | 16 Feistel rounds with 1-bit rotates and Pseudo-Hadamard Transform (`a+b`, `a+2b`) |
| **Camellia** | 128-bit block; 128/192/256-bit key | Sigma constants `0xA09E667F3BCC908B`, `0xB67AE8584CAA73B2` | 18 (128-bit) or 24 (192/256-bit) rounds with `FL`/`FL^-1` layers every 6 rounds |

### 3.2 Modified-Constant Verification Rule

Proprietary implementations frequently keep a textbook cipher skeleton while mutating one parameter:
- **Altered TEA/XTEA**: Non-standard delta (e.g., `0x9E3779B1` or `0x12345678`) or 64 rounds instead of 32.
- **Altered RC4**: Custom `S[i] = 255 - i` initialization, modified PRGA step (`^` with extra constant), or RC4-dropN (discarding first 256/768/3072 keystream bytes).
- **Altered ChaCha20**: Custom 16-byte constant string in `state[0..3]` or 8/12 rounds (`ChaCha8`/`ChaCha12`).
- **Rule**: Always diff the decompiled round function against the RFC/standard specification before invoking a stock library (`PyCryptodome`/`cryptography`).

### 3.3 Disassembly & Reference Verification Snippets (AES-NI, XTEA, RC4)

When verifying whether an unidentified routine matches a standard cipher or a modified variant, compare the disassembly loop shape directly against canonical implementations:

```nasm
; AES-NI 128-bit encryption loop signature (10 rounds: initial whitening + 9x aesenc + 1x aesenclast)
movdqu  xmm0, xmmword ptr [rcx]     ; load 128-bit plaintext block
pxor    xmm0, xmmword ptr [rdx]     ; round 0 key whitening
aesenc  xmm0, xmmword ptr [rdx+10h] ; round 1
aesenc  xmm0, xmmword ptr [rdx+20h] ; round 2
; ... rounds 3..9 ...
aesenclast xmm0, xmmword ptr [rdx+0A0h] ; final round (omits MixColumns)
movdqu  xmmword ptr [r8], xmm0      ; store 128-bit ciphertext block
```

```python
import struct

def xtea_decrypt_block(block: bytes, key: bytes, rounds: int = 32,
                       delta: int = 0x9E3779B9, endian: str = "<") -> bytes:
    """Reference XTEA 64-bit block decryption for verifying standard or altered delta/rounds."""
    v0, v1 = struct.unpack(f"{endian}2I", block)
    k = struct.unpack(f"{endian}4I", key)
    acc = (delta * rounds) & 0xFFFFFFFF
    for _ in range(rounds):
        v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (acc + k[(acc >> 11) & 3]))) & 0xFFFFFFFF
        acc = (acc - delta) & 0xFFFFFFFF
        v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (acc + k[acc & 3]))) & 0xFFFFFFFF
    return struct.pack(f"{endian}2I", v0, v1)

def rc4_crypt(data: bytes, key: bytes, drop_n: int = 0) -> bytes:
    """Reference RC4 KSA + PRGA with optional initial keystream discard (RC4-dropN)."""
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    for _ in range(drop_n):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)
```

### 3.4 Block Cipher Mode Identification Checklist

| Observed Runtime / Buffer Behavior | Cipher Mode | Key Structural Indicator |
|---|---|---|
| Identical 16-byte plaintext blocks yield identical ciphertext blocks | `ECB` | No IV passed; single-block loop without feedback XOR |
| Ciphertext prepended with 16-byte random IV; `P_i = D(C_i) ^ C_{i-1}` | `CBC` | `xor` of decrypted block with previous ciphertext block + PKCS#7 padding (`0x01`..`0x10`) |
| Decryption routine calls *encryption* primitive (`aesenc`) on incrementing counter | `CTR` / `OFB` / `CFB` | Counter increment (`inc` / `bswap` + `add 1`) followed by XOR with plaintext/ciphertext |
| 12-byte nonce + 16-byte authentication tag verified before returning plaintext | `GCM` / `ChaCha20-Poly1305` | `pclmulqdq` (`GHASH`) or Poly1305 `130`-bit prime $2^{130}-5$ clamp mask `0x0FFFFFFC` |

---

## 4. Cryptographic & Non-Cryptographic Hash Constants

| Algorithm | Output Width | Initialization Vector / Offset Basis | Round / Generator Constants |
|---|---|---|---|
| **MD5** | 128-bit | `A=0x67452301`, `B=0xEFCDAB89`, `C=0x98BADCFE`, `D=0x10325476` | `T[0..3]`: `0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE` |
| **SHA-1** | 160-bit | MD5 `A..D` + `E=0xC3D2E1F0` | `K0=0x5A827999`, `K1=0x6ED9EBA1`, `K2=0x8F1BBCDC`, `K3=0xCA62C1D6` |
| **SHA-256** | 256-bit | `H0..H7`: `0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19` | `K[0..3]`: `0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5` (64 entries) |
| **SHA-512** | 512-bit | `H0=0x6A09E667F3BCC908`, `H1=0xBB67AE8584CAA73B` | `K[0]=0x428A2F98D728AE22`, `K[1]=0x7137449123EF65CD` (80 entries) |
| **CRC32 (IEEE 802.3)** | 32-bit | Init `0xFFFFFFFF`, Final XOR `0xFFFFFFFF` | Reflected poly `0xEDB88320` (Normal `0x04C11DB7`) |
| **CRC32C (Castagnoli)** | 32-bit | Init `0xFFFFFFFF`, Final XOR `0xFFFFFFFF` | Reflected poly `0x82F63B78` (x86 SSE4.2 `crc32` instruction) |
| **CRC32K (Koopman)** | 32-bit | Variant-dependent | Reflected poly `0xEB31D82E` |
| **FNV-1 / FNV-1a (32)** | 32-bit | Offset basis `0x811C9DC5` | Prime `0x01000193` (FNV-1a: XOR then multiply; FNV-1: multiply then XOR) |
| **FNV-1 / FNV-1a (64)** | 64-bit | Offset basis `0xCBF29CE484222325` | Prime `0x00000100000001B3` |
| **MurmurHash3 (32)** | 32-bit | Seed (often `0` or custom) | `c1=0xCC9E2D51`, `c2=0x1B873593`; fmix `0x85EBCA6B`, `0xC2B2AE35` |
| **DJB2** | 32/64-bit | `h = 5381` (`0x1505`) | `h = ((h << 5) + h) + c` (or `^ c` variant) |
| **SDBM** | 32/64-bit | `h = 0` | `h = c + (h << 6) + (h << 16) - h` (`h * 65599 + c`) |
| **ROR13** | 32-bit | `h = 0` | `h = ror32(h, 13) + c` (common in PE export-name resolution) |

---

## 5. Asymmetric Crypto, ASN.1 DER & Runtime Key/IV Extraction

### 5.1 Asymmetric Primitives & DER Structure Inspection

- **RSA**: Look for modular exponentiation (`pow(m, e, n)`), public exponent `e = 65537` (`0x00010001`), Montgomery multiplication loops, or PEM/DER blocks (`-----BEGIN PUBLIC KEY-----`, DER `0x30 0x82` SubjectPublicKeyInfo).
- **ECC / Ed25519 / Curve25519**:
  - `secp256r1` (`P-256`) OID: `06 08 2A 86 48 CE 3D 03 01 07` (`1.2.840.10045.3.1.7`)
  - `secp256k1` OID: `06 05 2B 81 04 00 0A` (`1.3.132.0.10`)
  - `Ed25519` base constant `d = 0x52036CEE2B6FFE73...` or prime $2^{255}-19$ (`0x7FFFFFFFFFFFFFED`).

```bash
# Parse extracted DER public/private key or X.509 certificate blob
openssl asn1parse -inform DER -in extracted_key.der -i
openssl pkey -pubin -inform DER -in extracted_key.der -text -noout

# Automated static cryptographic constant & entropy scan
python scripts/crypto_scan.py target.exe --json --xor-scan --entropy-keys
```

### 5.2 Runtime Key, IV & Plaintext Hook Targets

When keys are derived dynamically (PBKDF2, HKDF, ECDH, Argon2) or stored encrypted on disk, instrumenting the cryptographic library boundary captures live key material, IVs, and pre-encryption plaintext deterministically.

| Library / API Layer | Hook Target Symbol | Key / IV / Plaintext Arguments (x64 Calling Convention) |
|---|---|---|
| **Windows CNG (`bcrypt.dll`)** | `BCryptGenerateSymmetricKey` | `r9` = `pbSecret`, `[rsp+0x28]` = `cbSecret` (raw symmetric key bytes) |
| **Windows CNG (`bcrypt.dll`)** | `BCryptEncrypt` / `BCryptDecrypt` | `rdx` = `pbInput`, `r8d` = `cbInput`, `[rsp+0x28]` = `pbIV`, `[rsp+0x30]` = `cbIV`, `[rsp+0x38]` = `pbOutput` |
| **Windows CNG (`bcrypt.dll`)** | `BCryptImportKeyPair` | `r9` = `pszBlobType` (`BCRYPT_RSAPUBLIC_BLOB`), `[rsp+0x28]` = `pbInput` |
| **Windows CNG (`bcrypt.dll`)** | `BCryptDeriveKeyPBKDF2` | `rdx` = `pbPassword`, `r9` = `pbSalt`, `[rsp+0x30]` = `cIterations`, `[rsp+0x38]` = `pbDerivedKey` |
| **Legacy CryptoAPI (`advapi32.dll`)** | `CryptImportKey` | `rdx` = `pbData` (`BLOBHEADER` + key bytes), `r8d` = `dwDataLen` |
| **Legacy CryptoAPI (`advapi32.dll`)** | `CryptEncrypt` / `CryptDecrypt` | `[rsp+0x28]` (`pbData` in-place buffer), `[rsp+0x30]` (`pdwDataLen`) |
| **Legacy CryptoAPI (`advapi32.dll`)** | `CryptDeriveKey` | `edx` = `Algid` (`0x660E`=AES128, `0x6610`=AES256, `0x6801`=RC4), `r8` = `hBaseData` (hash handle) |
| **OpenSSL / BoringSSL** | `EVP_CipherInit_ex` | `r8`/`rdx` (`ctx`, `cipher`), `key` (arg 4: `r9` Win64 / `rcx` SysV), `iv` (arg 5: `[rsp+0x28]` Win64 / `r8` SysV) |
| **OpenSSL / BoringSSL** | `EVP_EncryptUpdate` / `EVP_DecryptUpdate` | Input/output buffers and byte lengths (`out`, `outl`, `in`, `inl`) |
| **OpenSSL / BoringSSL** | `AES_set_encrypt_key` / `RSA_public_decrypt` | Raw AES `userKey` + `bits`; RSA signature buffer and modulus |
| **mbedTLS** | `mbedtls_aes_setkey_enc` / `mbedtls_gcm_crypt_and_tag` | Raw key buffer, bit length, IV, AAD, and plaintext/ciphertext pointers |

```javascript
// Frida instrumentation snippet: capture Windows CNG symmetric key material
const fn = Module.findExportByName("bcrypt.dll", "BCryptGenerateSymmetricKey");
if (fn) {
  Interceptor.attach(fn, {
    onEnter(args) {
      // Win64 ABI: args[0]=hAlg, args[1]=phKey, args[2]=pbKeyObject,
      //            args[3]=cbKeyObject, args[4]=pbSecret, args[5]=cbSecret
      const secretLen = args[5].toInt32();
      if (secretLen > 0 && secretLen <= 256) {
        console.log("[CNG Key] len=" + secretLen);
        console.log(hexdump(args[4], { length: secretLen, ansi: false }));
      }
    }
  });
}
```

---

## 6. Z3 Python SMT Constraint-Modeling Workflow & Pitfalls

When static decompilation reveals a deterministic input-validation predicate (checksums, linear/nonlinear bitvector systems, serial format validators, or invertible key schedules), model the exact machine semantics in **Z3** rather than solving manually.

### 6.1 Core Z3 BitVector Primitives

| Machine Operation (C / Assembly) | Correct Z3 Primitive | Common Mistake to Avoid |
|---|---|---|
| `uint32_t x` | `BitVec("x", 32)` | Using Z3 `Int` (unbounded integers ignore 32-bit wraparound) |
| Logical right shift `x >> n` (unsigned) | `LShR(x, n)` | Using `x >> n` (Z3 `>>` on `BitVec` is **arithmetic** signed shift!) |
| Arithmetic right shift `(int32_t)x >> n` | `x >> n` | Using `LShR` when assembly used `sar` |
| Unsigned division / modulo (`div`) | `UDiv(a, b)` / `URem(a, b)` | Using `a / b` or `a % b` (signed `sdiv`/`srem` in Z3!) |
| Unsigned comparison (`jb`, `jae`) | `ULT(a, b)` / `UGE(a, b)` | Using `<`, `>=` (signed `slt`/`sge` in Z3!) |
| Bit rotation (`rol`/`ror`) | `RotateLeft(x, n)` / `RotateRight(x, n)` | Hand-rolling shifts with signed `>>` |
| Register slicing (`al`, `ax`, `eax`) | `Extract(high, low, bv)` | Masking without narrowing width |
| Zero / Sign extension (`movzx`, `movsx`) | `ZeroExt(k, bv)` / `SignExt(k, bv)` | Mixing mismatched `BitVec` widths (throws `Z3Exception`) |
| Lookup table / S-box (`S[idx]`) | `Array("S", BitVecSort(8), BitVecSort(8))` + `Select`/`Store` | Indexing a Python `list` with a symbolic `BitVecRef` |

### 6.2 Complete Z3 BitVector Modeling Template

```python
from z3 import (
    Array, BitVec, BitVecSort, BitVecVal, LShR, Or, RotateLeft,
    Select, Solver, Store, UGE, ULE, ZeroExt, sat,
)

def build_sbox_array(table: list[int]):
    """Encodes a 256-byte lookup table as a Z3 SMT Array(BV8 -> BV8)."""
    arr = Array("SBOX", BitVecSort(8), BitVecSort(8))
    for i, val in enumerate(table):
        arr = Store(arr, BitVecVal(i, 8), BitVecVal(val, 8))
    return arr

def solve_validation_predicate(max_solutions: int = 3) -> list[str]:
    """Models a 12-byte ASCII input check with bitvector arithmetic and S-box lookup."""
    s = Solver()
    chars = [BitVec(f"c_{i}", 8) for i in range(12)]

    # Constrain to printable uppercase/digit ASCII: [0-9A-Z]
    for c in chars:
        s.add(Or(
            (UGE(c, 0x30) & ULE(c, 0x39)),
            (UGE(c, 0x41) & ULE(c, 0x5A)),
        ))

    # Example 32-bit FNV-1a-style accumulator with exact wraparound width
    acc = BitVecVal(0x811C9DC5, 32)
    for c in chars:
        acc = (acc ^ ZeroExt(24, c)) * BitVecVal(0x01000193, 32)
        acc = RotateLeft(acc, 5) ^ LShR(acc, 3)

    # Target constraint extracted from decompiled comparison
    s.add(acc == BitVecVal(0x1A2B3C4D, 32))
    # Structural relation between byte lanes
    s.add((chars[0] ^ chars[11]) == BitVecVal(0x15, 8))

    solutions: list[str] = []
    while len(solutions) < max_solutions and s.check() == sat:
        m = s.model()
        vals = [m[c].as_long() for c in chars]
        solutions.append(bytes(vals).decode("ascii"))
        # Blocking clause to enumerate distinct valid models
        s.add(Or([c != BitVecVal(v, 8) for c, v in zip(chars, vals)]))
    return solutions
```

### 6.3 Tool CLI Invocation & AI Decision Tree

```bash
# Run bundled constant scanner & Z3 harness
python scripts/crypto_scan.py target.bin --json --xor-scan --entropy-keys
python scripts/z3_solver_template.py --model validation_model.py --max-solutions 5
```

```text
[Encoded buffer or validation routine encountered]
 ├── Step 1: Run scripts/crypto_scan.py + inspect imports (bcrypt, crypt32, libcrypto)
 │     ├─ Standard cipher/hash constant matched -> Diff round function vs RFC before decoding
 │     └─ Library API imported -> Hook key/IV/plaintext boundary with Frida or debugger
 ├── Step 2: No standard constant found -> Classify transform family
 │     ├─ High entropy + tight byte loop -> Test single/multi-byte/rolling XOR or RC4 KSA/PRGA
 │     ├─ Printable alphabet + bit shifts -> Check custom Base64/Base32/Base85 table
 │     └─ Deterministic input validation -> Extract exact assembly/pseudocode into Z3 BitVec
 └── Step 3: Mandatory Verification
       └─ Execute recovered key/plaintext/model against the binary (or Unicorn emulation)
          and verify identical output bytes or branch outcome — never solve in head.
```

### 6.4 Common Z3 & Crypto Analysis Pitfalls

1. **Signed vs unsigned operators in Z3**: Python's `>>`, `/`, `%`, `<`, `>` map to **signed** bitvector operations in Z3. Whenever disassembly uses `shr`, `div`, `jb`, or `ja`, you must write `LShR`, `UDiv`, `URem`, `ULT`, and `UGT`.
2. **Python `int` overflow mismatch**: Mixing native Python integers with bit shifts (`val << 5`) drops 32-bit/64-bit truncation. Keep every intermediate value wrapped as `BitVecVal(n, width)` or explicitly mask `& 0xFFFFFFFF`.
3. **Modeling cryptographic hashes directly in Z3**: SAT/SMT solvers cannot invert full-round SHA-256 or AES-128. Check whether the binary verifies a *truncated* check, a weak custom hash, a static lookup table, or an invertible round function before building a Z3 model.
4. **Ignoring endianness when packing bytes**: x86/x64 reads multi-byte integers little-endian (`Concat(b3, b2, b1, b0)` for `uint32_t`). Reversing byte order inside `Concat` produces `unsat` or bogus solutions.
5. **Skipping cross-verification**: Always feed every Z3-recovered input or decoded ciphertext back into the real executable (or an isolated Unicorn harness) to confirm the exact runtime path matches the symbolic model.
