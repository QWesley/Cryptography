# Cryptography Project

A menu-driven Python program for learning how classic and modern ciphers work, and how each one can be attacked. Every algorithm is written out step by step with comments, so the code doubles as a study reference.

| Group | Algorithms |
|---|---|
| Classical ciphers | Affine, Vigenere, ADFGX |
| Stream ciphers | LFSR (attack only), One-Time Pad (random or LFSR pad) |
| Block ciphers | Simplified DES (with a differential attack), DES, AES (128/192/256-bit keys) |
| Public key | RSA (key generation, padded and textbook encryption, factoring attack) |
| Topics (not in the menu) | RC4, Diffie-Hellman |

---

## 1. How to run

This project is run in **PyCharm** with **Python 3.12**.

1. Open the project folder (the one that contains `main.py`) in PyCharm.
2. Set the interpreter to Python 3.12 (Settings > Project > Python Interpreter).
3. Open `main.py`, right-click it and choose **Run 'main'**.
4. Type your answers in the **Run** window at the bottom, pressing Enter after each one.

No extra packages are needed. File names you type, such as `Test_Files/test_1_plaintext.txt`, are relative to the project folder.

**How the menus work**

- Type the number of an option and press Enter. Every algorithm has its own submenu.
- `0` in a submenu goes back to the main menu. `0` in the main menu quits.
- Text in `(Enter for ...)` means you can press Enter to accept the default.
- Anything that is not a whole number in a menu is rejected with "Please enter a whole number."

**Main menu**

```
1. Affine Cipher
2. Vigenere Cipher
3. Linear Feedback Shift Register (ATTACK ONLY)
4. One-Time Pads (LFSR Sequence)
5. ADFGX Cipher
6. DES            (Simplified DES and full DES)
7. AES
8. RSA
9. Helpers        (not added yet, see section 8)
0. Exit
```

**Note**
This project was tested and validated with two plaintext text file, test_1_plaintext.txt and test_2_plaintext.txt, so there could be issues when running the project on more complex data, or longer messages. 

---

## 2. Project layout

```
main.py                               the menu
Classical_Cryptosystems/
    affine_cipher.py  vignere_cipher.py  adfgx_cipher.py
    linear_feedback_shift_register.py    one_time_pads.py
DES/        des.py (Simplified DES + DES)    aes.py
RSA/        rsa.py
Topic/      rc4.py    diffie_hellman.py      <- not in the menu, see section 7
MyLibrary/  cryptomath.py                    number theory, primality tests, factoring, file helpers
Test_Files/ 19 sample inputs                 <- used throughout this README
```

---

## 3. Test files at a glance

All test messages are the same two texts, so you can compare ciphers side by side:

- **Test 1 (short):** `MEET ME AT NOON`. Classical ciphers drop spaces and use `MEETMEATNOON` (12 letters).
- **Test 2 (long):** 379 letters starting `WELCOMETOTHEWORLDOFCRYPTOGRAPHY...`

| File in `Test_Files/` | Used by | Key / settings | Expected plaintext |
|---|---|---|---|
| `test_1_plaintext.txt` | encrypt options for every cipher | | `MEET ME AT NOON` |
| `test_2_plaintext.txt` | long-message encryption | | `WELCOMETOTHEWORLD...` |
| `test_1_plaintext_bits.txt` | Simplified DES | | the 120 bits of `MEET ME AT NOON` |
| `affine_test_1_ciphertext_a5_b8.txt` | Affine | alpha=5, beta=8 | test 1 |
| `affine_test_2_ciphertext_a5_b8.txt` | Affine | alpha=5, beta=8 | test 2 |
| `vingnere_test_1_lemon.txt` (sic) | Vigenere | key `LEMON` | test 1 |
| `vingnere_test_2_lemon.txt` (sic) | Vigenere | key `LEMON` | test 2 |
| `lfsr_test_1_ciphertext_c_10010_z_10110_degree5.txt` | LFSR attack | c=`10010`, z=`10110` | test 1 |
| `lfsr_test_2_ciphertext_c_10010_z_10110_degree5.txt` | LFSR attack | c=`10010`, z=`10110` | test 2 |
| `one_time_pad_test_1_ciphertext_lfsr.txt` | One-Time Pad | LFSR `10111000` / `10110101` | test 1 |
| `one_time_pad_test_2_ciphertext_lfsr.txt` | One-Time Pad | LFSR `10111000` / `10110101` | test 2 |
| `adfgx_test_1_ciphertext_keyword_german.txt` | ADFGX | square `KEYWORD`, transposition `GERMAN` | test 1 |
| `adfgx_test_2_ciphertext_keyword_german.txt` | ADFGX | square `KEYWORD`, transposition `GERMAN` | test 2 |
| `des_simplifed_ciphertext_key_000000001_bit_file.txt` (sic) | Simplified DES | key `000000001`, 4 rounds | test 1 |
| `aes_test_1_ciphertext_key_000102...0F.txt` | AES | key `000102030405060708090A0B0C0D0E0F` | test 1 |
| `aes_test_2_ciphertext_key_000102...0F.txt` | AES | same key | test 2 |
| `rsa_public_key.txt` / `rsa_private_key.txt` | RSA | 256-bit key, `e = 10001` (hex) | |
| `rsa_test_1_no_padding_ciphertext.txt` | RSA | no padding | test 1 |

> The ADFGX file names only say "german". The square keyword is `KEYWORD` and the transposition keyword is `GERMAN`.

**Two things that apply to every cipher**

1. Classical ciphers (Affine, Vigenere, ADFGX, LFSR attacks) work on letters only. Spaces, digits and punctuation are removed and everything is upper-cased, so `MEET ME AT NOON` becomes `MEETMEATNOON`.
2. Block and public-key ciphers (DES, AES, RSA) and the one-time pad work on bytes. Choose **text** mode (`t`) to feed in a normal text file, or **hex** mode (`h`) if the file already holds hex digits.

The sections below show what you type on the left and what you should see. Colour codes in the terminal are left out.

---

## 4. Classical ciphers

### 4.1 Affine cipher (menu 1)

Each letter `x` (A=0 ... Z=25) becomes `(alpha * x + beta) mod 26`. The key `alpha` must have no common factor with 26 (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25).

**Encrypt** (`1` then `1`)

```
Enter alpha value: 5
Enter beta value: 8
Enter file name: Test_Files/test_1_plaintext.txt
```
```
Original Message: MEETMEATNOON
Encrypted Message: QCCZQCIZVAAV
```

An invalid key such as `alpha = 4` prints `alpha must be coprime to 26.` and returns to the submenu.

**Decrypt** (`1` then `2`), using `alpha=5, beta=8` and `Test_Files/affine_test_1_ciphertext_a5_b8.txt`

```
Encrypted Message: QCCZQCIZVAAV
Decrypted Message:
MEETMEATNOON
```


**Attack** (`1` then `3`). You are asked for a file, then an optional secret key, then an attack type:

| Type | Name | What Eve has | Needs secret key? |
|---|---|---|---|
| 0 | Ciphertext only | just the ciphertext | no |
| 1 | Known plaintext | a few plaintext/ciphertext letter pairs | no |
| 2 | Chosen plaintext | access to the encryption machine | yes |
| 3 | Chosen ciphertext | access to the decryption machine | yes |

*Type 0, ciphertext only.* Press Enter at both secret-key prompts. All 312 keys are tried and scored by how English-like the result looks (lower score = better).

```
File:  Test_Files/affine_test_2_ciphertext_a5_b8.txt      (the long message)
Secret key alpha / beta: (press Enter, Enter)
Attack type: 0
```
```
Top 5 candidates:
a= 5, b= 8, score=0.079: WELCOMETOTHEWORLDOFCRYPTOGRAPHYTHISTEXTFILEISBEINGUSEDTOTEST
a= 9, b= 2, score=1.282: KABWUQARURTAKUNBLUPWNOJRUENSJTORTICRAZRPIBAICHAIFEGCALRURACR
...
```

Try the same with `affine_test_1_...` (12 letters). The right key `a=5, b=8` shows up as the **second** candidate (score 1.825), behind `a=15, b=0` (1.393). That is expected: 12 letters is too little for frequency analysis. It shows why attackers want long ciphertexts.

*Type 1, known plaintext.* Give pairs of letters you know (plaintext first, then ciphertext). Enter `0` as the plaintext letter to finish.

```
File: Test_Files/affine_test_1_ciphertext_a5_b8.txt     Secret key: (Enter, Enter)     Attack type: 1
Enter Plaintext Character: M     Enter Ciphertext Character: Q
Enter Plaintext Character: E     Enter Ciphertext Character: C
Enter Plaintext Character: 0
```
```
Candidate key: a = 5, b = 8
Using a = 5, b = 8, a^-1 = 21
MEETMEATNOON
```

*Types 2 and 3, chosen text.* Enter the secret key `5` and `8` at the prompts, then pick the attack type. At `Type '0' to use A and B, or enter two letters`, press Enter to use the letters A and B. Eve feeds those letters to the machine, reads the output, and solves for the key. Expected: `Candidate key: a = 5, b = 8` then `MEETMEATNOON`. Without a secret key you get `ERROR: set the secret key (a, b) before a chosen text attack.`


### 4.2 Vigenere cipher (menu 2)

The key word is repeated over the message and each letter is shifted by the matching key letter. Key `LEMON` over `MEETMEATNOON` gives `XIQHZPEFBBZR`.

**Encrypt** (`2` then `1`)

```
Enter key (letters only): LEMON
Enter file name: Test_Files/test_1_plaintext.txt
```
```
Key: LEMON
Original Message: MEETMEATNOON
Encrypted Message: XIQHZPEFBBZR
```

**Decrypt** (`2` then `2`) with `LEMON` and `Test_Files/vingnere_test_1_lemon.txt`

```
Encrypted Message: XIQHZPEFBBZR
Decrypted Message:
MEETMEATNOON
```

Use `vingnere_test_2_lemon.txt` to decrypt the long message (`WELCOMETOTHEWORLD...`). A key with no letters (for example `123`) is rejected: `The key must contain at least one letter.`

**Attack** (`2` then `3`)

*Type 0, ciphertext only* on the long file. Press Enter at the secret-key prompt, choose `0`, then press Enter to accept the suggested key length.

```
Top 5 key lengths by index of coincidence (English is about 0.065):
  length 20: IC = 0.0669
  length  5: IC = 0.0653
  length 10: IC = 0.0632
  ...
Kasiski: most common factors of repeat distances: 5 (25x), 2 (9x), 10 (9x), ...
Suggested key length is 5. Press Enter to accept, or type a different length:
Using key = LEMON (length 5)
WELCOMETOTHEWORLDOFCRYPTOGRAPHYTHISTEXTFILEISBEINGUSEDTOTEST...
```

How it works: the index of coincidence (IC) and the Kasiski repeat-distance test both point at length 5. The ciphertext is then split into 5 columns and each column is solved as a simple shift cipher.

*Type 1, known plaintext.* Use `vingnere_test_1_lemon.txt`, no secret key, attack `1`, plaintext `MEETMEATNOON`, ciphertext `XIQHZPEFBBZR`, offset Enter. Result: `Using key = LEMON (length 5)` and `MEETMEATNOON`. If you give only 4 letters (`MEET` / `XIQH`) you get a partial key (`LEMO`) and a warning that the key never repeated, because Eve has not seen the whole key.

*Types 2 and 3, chosen text.* Enter secret key `LEMON`, choose `2` or `3`, press Enter for 40 letters. Eve encrypts (or decrypts) a run of `A`s, and because `A = 0` the output is the key (or its negative) repeated. Expected: `Using key = LEMON (length 5)` and `MEETMEATNOON`.

### 4.3 ADFGX cipher (menu 5)

A 5x5 Polybius square turns each letter into two letters from `A D F G X`, then a keyed column transposition scrambles them. `J` is treated as `I`.

**Encrypt** (`5` then `1`)

```
Enter square keyword (letters, Enter for none): KEYWORD
Enter transposition keyword (letters only): GERMAN
Enter file name: Test_Files/test_1_plaintext.txt
```
```
Polybius square:
    A  D  F  G  X
A   K  E  Y  W  O
D   R  D  A  B  C
F   F  G  H  I  L
G   M  N  P  Q  S
X   T  U  V  X  Z

Original Message: MEETMEATNOON
Encrypted Message: AAGGA AFXGX DADAA XDDDD AGXA
```

This equals `adfgx_test_1_ciphertext_keyword_german.txt`. At `Save ciphertext to a file` you can type a file name to keep it. Encrypting `test_2_plaintext.txt` with the same keys matches test file 2.

**Decrypt** (`5` then `2`): same two keywords and `Test_Files/adfgx_test_1_ciphertext_keyword_german.txt`

```
Encrypted Message: AAGGA AFXGX DADAA XDDDD AGXA
Decrypted Message:
MEETMEATNOON
```

Use the wrong keywords and you get readable-looking nonsense, not an error. For example, no square keyword with `GERMAN` gives `QBBVQBHVREER`. Both keywords matter.

---

## 5. Stream ciphers

### 5.1 Linear Feedback Shift Register: attack only (menu 3)

An LFSR makes a stream of bits from a short register. The ciphertext is the message bits XORed with that stream (shown as hex). For degree `m`, `z(i+m) = c0*z(i) + c1*z(i+1) + ... + c(m-1)*z(i+m-1) (mod 2)`. The test files use degree 5, coefficients `c = 10010`, starting state `z = 10110`.

There is no encrypt option. You pick `3` then `1` and supply:

1. the ciphertext file,
2. the secret coefficients and starting state (only for attack types 2 and 3; press Enter to skip),
3. the attack type.

> Use the file names and the values `10010` / `10110` below.

| Type | Name | Extra input | Result |
|---|---|---|---|
| 0 | Ciphertext only | largest degree to try (Enter = 8) | tries every register up to that degree (all coefficients and starting states) and ranks the results by how English-like the text is |
| 1 | Known plaintext | known plaintext, its hex ciphertext, start position | XOR gives the keystream, then Berlekamp-Massey finds the register |
| 2 | Chosen plaintext | secret coefficients + state, number of zero bits | key recovered from the keystream |
| 3 | Chosen ciphertext | secret coefficients + state, number of zero bits | key recovered from the keystream |

*Type 0* on `lfsr_test_1_ciphertext_c_10010_z_10110_degree5.txt` (Enter, Enter at the key prompts, then `0`, then Enter):

```
Top candidates:
degree= 5, c=10010, z=10110, score=1.825: MEETMEATNOON
```

On `lfsr_test_2_...` the same line reads `score=0.079: WELCOMETOTHEWORLD...` and the full message is recovered.

*Type 1* on test file 1: known plaintext `MEETMEATNOON`, matching ciphertext `FCB60D032EA3D1FA89826E13`, start position Enter.

```
Using coefficients c = 10010 (degree 5)
Using initial state z = 10110
MEETMEATNOON
```

*Types 2 and 3:* type `10010` for coefficients and `10110` for state, choose `2` or `3`, press Enter for 64 bits. You get the same three lines as above. With no secret key: `ERROR: set the secret key before a chosen text attack.`

### 5.2 One-Time Pad (menu 4)

Each message byte is XORed with a pad byte. The pad can be random bits (a true one-time pad) or an LFSR sequence (as strong as the register, no more). Output and pad are shown as hex.

**Encrypt with an LFSR pad** (`4` then `1`), reproducing test file 1

```
Enter file name: Test_Files/test_1_plaintext.txt
Pad from random bits or an LFSR? (r/l, Enter for r): l
Enter LFSR coefficients as bits: 10111000
Enter LFSR initial state as bits: 10110101
```
```
Original Message: MEETMEATNOON
Pad (hex): B5961F6F5D10D8F398B48A54
Encrypted Message (hex): F8D35A3B105599A7D6FBC51A
```

`F8D3...C51A` is exactly the content of `one_time_pad_test_1_ciphertext_lfsr.txt`. With `test_2_plaintext.txt` and the same LFSR you reproduce test file 2.

At the two `Save ... to a file` prompts, type file names (for example `my_pad.txt` and `my_cipher.txt`). **The test folder has no pad file, so you need to save one to try decryption.**

**Decrypt** (`4` then `2`)

```
Enter ciphertext file name (hex): Test_Files/one_time_pad_test_1_ciphertext_lfsr.txt
Enter pad file name (hex): my_pad.txt
```
```
Encrypted Message (hex): F8D35A3B105599A7D6FBC51A
Decrypted Message:
MEETMEATNOON
```

**Random pad:** press Enter at the pad question. The pad and ciphertext change on every run, so save both if you want to decrypt later. An invalid LFSR (different lengths, or an all-zero state) prints a red error and returns to the submenu.

---

## 6. Block ciphers and public key

### 6.1 Simplified DES (menu 6, options 1 to 3)

A small teaching version of DES: 12-bit blocks, 9-bit key, a number of rounds you choose. Text and files hold **bits** (`0`/`1` characters).

**Encrypt bits** (`6` then `1`)

```
Enter key (9 bits): 000000001
Enter number of rounds (Enter for 4): (Enter)
File holds (b)its or (t)ext? (Enter for b): b
Enter file name: Test_Files/test_1_plaintext_bits.txt
```
```
Subkeys: 00000000 00000001 00000010 00000100
Original Message: 0100110101000101...   (120 bits)
Encrypted Message: 000000101111110011000011000001010000100010000000000111101111011100100011000001010000000110000111011101101011010101000110
```

The encrypted line matches `des_simplifed_ciphertext_key_000000001_bit_file.txt`. Choosing `t` and the file `Test_Files/test_1_plaintext.txt` gives the same result, because the program turns the 15 characters into the same 120 bits.

**Decrypt** (`6` then `2`): key `000000001`, Enter for 4 rounds, file `Test_Files/des_simplifed_ciphertext_key_000000001_bit_file.txt`. Choose `b` to see bits, or `t` to also see the text:

```
Decrypted Message:
0100110101000101...
As text: MEET ME AT NOON
```

A key that is not exactly 9 bits prints `The key must be exactly 9 bits (0 and 1).`

**Differential attack, 3 rounds** (`6` then `3`). Eve uses the encryption machine, so you enter its secret key, then press Enter twice to accept the default difference (`001000`) and 30 pairs.

```
Enter the machine's secret 9 bit key: 000000001
pair  1: 100010111100 -> 100110001001, 101010111100 -> 010111001111  | K3 pieces left: S1 2, S2 4
pair  2: ...                                                         | K3 pieces left: S1 1, S2 2
pair  3: ...                                                         | K3 pieces left: S1 1, S2 1
K_3 = 00000010 after 3 pairs
Candidate key: K = 000000001
K_3 gives 8 of the 9 bits, and the last bit was found by trying both values.
Using K = 000000001
```

The chosen pairs are random, so the `pair` lines differ each run. The recovered key does not. Each pair rules out some of the possible third-round key pieces until one is left.

### 6.2 DES (menu 6, options 4 to 6)

Full 64-bit block, 16 rounds, 64-bit key written as **16 hex digits**.

**Check the test vector** (`6` then `6`): the standard worked example.

```
Message    M = 0123456789ABCDEF
Key        K = 133457799BBCDFF1
Encrypted      85E813540F0AB405
Verified   C = 85E813540F0AB405
MATCH
```

**Encrypt text** (`6` then `4`), saving the result to `des_out.txt`

```
Enter key (16 hex digits): 133457799BBCDFF1
File holds (h)ex or (t)ext? (Enter for h): t
Enter file name: Test_Files/test_1_plaintext.txt
Save ciphertext to a file (press Enter to skip): des_out.txt
```
```
Original Message (hex): 4D454554204D45204154204E4F4F4E00
Encrypted Message (hex): DE07BAE5C8AD1B77CB728AC39195BA15
```

The text is 15 bytes, so a `00` byte is added to fill the second 8-byte block.

**Decrypt** (`6` then `5`): same key, `t`, file `des_out.txt`

```
Decrypted Message (hex):
4D454554204D45204154204E4F4F4E00
As text: MEET ME AT NOON
```

A key that is not 16 hex digits prints `The key must be exactly 16 hex digits.` There is no DES test file in `Test_Files/`; the round trip above is the check.

### 6.3 AES (menu 7)

128-bit blocks. The key length sets the rounds: 32 hex digits = 128 bits = 10 rounds, 48 = 192 bits = 12 rounds, 64 = 256 bits = 14 rounds.

**Check the test vectors** (`7` then `3`): all three key sizes against the standard values (plaintext `00112233445566778899AABBCCDDEEFF`)

```
128-bit key 000102030405060708090A0B0C0D0E0F
    encrypted 69C4E0D86A7B0430D8CDB78070B4C55A
    expected  69C4E0D86A7B0430D8CDB78070B4C55A  MATCH
192-bit key ...1617      encrypted DDA97CA4864CDFE06EAF70A0EC0D7191   MATCH
256-bit key ...1E1F      encrypted 8EA2B7CA516745BFEAFC49904B496089   MATCH
```

**Encrypt** (`7` then `1`)

```
Enter key (32, 48 or 64 hex digits): 000102030405060708090A0B0C0D0E0F
File holds (h)ex or (t)ext? (Enter for h): t
Enter file name: Test_Files/test_1_plaintext.txt
```
```
Key size: 128 bits, 10 rounds
Original Message (hex): 4D454554204D45204154204E4F4F4E00
Encrypted Message (hex): 4EF477617234959878ADBE59F7075CE5
```

This is the content of `aes_test_1_ciphertext_key_000102030405060708090A0B0C0D0E0F.txt`. A 256-bit key (`000102...1E1F`) gives `1DC464C0A761B5D1DC20187DF99E586B` for the same file.

**Decrypt** (`7` then `2`): same key, file `Test_Files/aes_test_1_ciphertext_key_000102030405060708090A0B0C0D0E0F.txt`. With `h` you see the hex `4D45...4E00`; with `t` you also get `As text: MEET ME AT NOON`. The long file `aes_test_2_...` with `t` returns the full 379-letter message.

A key of the wrong length prints `The key must be 32, 48 or 64 hex digits (128, 192 or 256 bits).`

### 6.4 RSA (menu 8)

Encryption is `c = m^e mod n` and decryption is `m = c^d mod n`. Key files hold lines such as `n=...`, `e=...` (and for a private key also `d=`, `p=`, `q=`), all in hex.

| Option | What it does |
|---|---|
| 1 | Generate a key of a size you choose (16 bits or more) and optionally save it |
| 2 | Encrypt a file with a public key |
| 3 | Decrypt a file with a private key |
| 4 | Textbook example: you choose `p`, `q`, `e` and a number `m` |
| 5 | Attack: factor a small `n` to recover the private key |
| 6 | Check the built-in test example |

**Check the test example** (`8` then `6`)

```
p = 61, q = 53, e = 17: n = 3233, d = 2753, 65 -> 2790 -> 65 OK
512 bit key: padded text OK, textbook text OK, CRT and plain power agree OK
```

**Textbook example** (`8` then `4`): `p = 61`, `q = 53`, `e = 17`, `m = 65`

```
n = p * q = 3233
phi(n) = (p - 1)(q - 1) = 3120
d = e^-1 mod phi(n) = 2753
c = m^e mod n = 2790
m = c^d mod n = 65
```

An `e` that shares a factor with `phi(n)` is refused: `gcd(e, phi(n)) must be 1, but it is 12.`

**Encrypt without padding** (`8` then `2`): this reproduces the test ciphertext.

```
Enter public key file name: Test_Files/rsa_public_key.txt
Enter file name: Test_Files/test_1_plaintext.txt
Use random padding? (y/n, Enter for y): n
```
```
Key size: 256 bits, 31 message bytes per block
Encrypted Message (hex blocks): 4b8e4138d1883158acef0e2c6ae179083e121710c1bb8f431527a00e6c469c01
```

That matches `rsa_test_1_no_padding_ciphertext.txt`. Without padding the same message always gives the same ciphertext, which is why textbook RSA is weak.

**Encrypt with padding:** answer `y` (or just press Enter). Each block now holds 21 message bytes plus random padding, so the ciphertext is **different every time** (for example `0a8bc609...`) and still decrypts to the same text.

**Decrypt** (`8` then `3`)

```
Enter private key file name: Test_Files/rsa_private_key.txt
Enter ciphertext file name (hex blocks): Test_Files/rsa_test_1_no_padding_ciphertext.txt
Was random padding used? (y/n, Enter for y): n
```
```
Decrypted Message:
MEET ME AT NOON
```

The padding answer must match how the file was made. Answering `y` for the no-padding test file prints `Could not decrypt. The key, the blocks or the padding setting do not match.` A public key file (no `d=` line) prints `The key file could not be read or has no private key (d=).`

**Generate a key** (`8` then `1`): for example `64` bits, Enter to let the program choose `e`, then names for the public and private key files. The program prints `n`, `e`, `d`, `p`, `q` and saves what you ask for. Under 16 bits is refused.

**Attack: factor a small n** (`8` then `5`). The attack only works for `n` of 128 bits or less. Choose a method:

| # | Method | Works best when |
|---|---|---|
| 1 | Fermat's method | `p` and `q` are close together |
| 2 | Pollard rho | general-purpose, small factors |
| 3 | Pollard p-1 | `p - 1` has only small factors |
| 4 | Shanks' square forms | general-purpose |

Walkthrough with the textbook key:

```
Enter public key file name (press Enter to type n and e instead): (Enter)
Enter n: 3233
Enter e: 17
Enter Input (method): 1
```
```
Key size: 12 bits
Factored: n = 53 * 61
phi(n) = 3120
d = e^-1 mod phi(n) = 2753
```

All four methods give the same answer on this `n`. You are then offered a ciphertext file to decrypt with the recovered key. A realistic end-to-end run:

1. `8` then `1`: generate a **64-bit** key, save the public key as `small_pub.txt`.
2. `8` then `2`: encrypt `test_1_plaintext.txt` with `small_pub.txt`, padding `n`, save as `small_ct.txt`.
3. `8` then `5`: use `small_pub.txt`, method 2, then enter `small_ct.txt` and `n`. The program factors `n`, rebuilds `d`, and prints `MEET ME AT NOON`.

The supplied 256-bit `rsa_public_key.txt` is **too big** for this attack. Trying it prints `No luck. The method gave up, or n is prime, or n is over 128 bits (this attack is only for small keys).` That is the point: real key sizes are out of reach of these methods.

---

## 7. Topics (not in the menu)

`Topic/rc4.py` and `Topic/diffie_hellman.py` are finished and tested, but **they are not added to the main menu.** Run them from PyCharm's Python Console (Tools > Python Console), which starts in the project folder:

```
python
>>> from Topic.rc4 import RC4
>>> from Topic.diffie_hellman import DiffieHellman
```

### 7.1 RC4

A stream cipher on bytes. The key (1 to 256 characters) scrambles a 256-entry table, which then produces a keystream. Each message byte is XORed with a keystream byte, so encrypting and decrypting are the same operation. Ciphertext is shown as hex.

```
>>> RC4("x").verify()
key 'Key', message 'Plaintext'
    encrypted BBF316E8D940AF0AD3
    expected  BBF316E8D940AF0AD3  MATCH
key 'Wiki', message 'pedia'
    encrypted 1021BF0420
    expected  1021BF0420  MATCH
key 'Secret', message 'Attack at dawn'
    encrypted 45A01F645FC35B383552544B9BF5
    expected  45A01F645FC35B383552544B9BF5  MATCH
same key used twice: cipher1 XOR cipher2 == plain1 XOR plain2 (the keystream cancels, the key leaks structure)
```

Using the test message:

```
>>> from MyLibrary.cryptomath import readInPlaintext
>>> c = RC4("Secret")
>>> c.setText(readInPlaintext("Test_Files/test_1_plaintext.txt"), 0)   # 0 = plaintext
>>> c.encrypt(); c.ciphertext
'49912E511CE53E7900261064A3D4F7'
>>> d = RC4("Secret"); d.setText(c.ciphertext, 1); d.decrypt()          # 1 = ciphertext
MEET ME AT NOON
```

The last `verify` line shows why a stream-cipher key must never be reused. It is also the same idea as the LFSR cipher, just with a different keystream generator.

### 7.2 Diffie-Hellman key exchange

Alice and Bob agree on a shared number over an open channel. Public values: a prime `p` and a generator `g`. Alice sends `A = g^a mod p`, Bob sends `B = g^b mod p`, and both compute `g^(ab) mod p`.

```
>>> dh = DiffieHellman()
>>> dh.setParameters(23, 5)          # returns None when accepted
>>> dh.setAliceSecret(6), dh.setBobSecret(15)
(8, 19)                              # A = 8, B = 19
>>> dh.computeShared()
2
>>> dh.sharedKeyBytes()              # turns the number into a 128-bit key (hex)
'DBC1B4C900FFE48D575B5DA5C6380401'
>>> dh.breakExchange()               # Eve tries every exponent
2
```

Bad parameters come back as messages: `setParameters(24, 5)` gives `p must be prime.` and `setParameters(23, 4)` gives `g must be a primitive root of p ...`. For a larger exchange, `dh.generateParameters(128)` picks a safe prime, then call `setAliceSecret()` and `setBobSecret()` with no argument for random secrets.

The built-in check:

```
>>> DiffieHellman().verify()
p = 23, g = 5, a = 6, b = 15: A = 8, B = 19, shared = 2 OK
Eve's brute force finds the shared secret OK
128 bit prime, random secrets: both sides agree OK
```

Eve's brute force only works because `p` is small. With a large `p` she would face the discrete logarithm problem.

---

## 8. Helpers (menu 9)

Option 9 is on the main menu but is not added yet; choosing it just shows the menu again.
