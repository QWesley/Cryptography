"""
Definition:
RC4 is a stream cipher. It works on bytes, not on bits or on letters.

The key is a string of 1 to 256 bytes. It is used to scramble a table S that holds
every byte value 0..255 exactly once (a permutation of 0..255). The scrambled table is
then used as a machine that spits out an endless stream of pseudo random bytes, the
keystream z_0, z_1, z_2, and so on

Encryption: y_i = x_i XOR z_i      (every plaintext byte is XORed with a keystream byte)
Decryption: x_i = y_i XOR z_i      (XOR is its own undo, so this is the same operation)

It has two stages:
    1. KSA (Key Scheduling Algorithm): turns the key into the scrambled table S.
    2. PRGA (Pseudo Random Generation Algorithm): walks through S, swapping entries as
       it goes, and outputs one keystream byte per step.

Compare with the LFSR cipher in this project. Both are "keystream XOR message" ciphers.
The only difference is how the keystream is made:
    - an LFSR makes it from a shift register of bits
    - RC4 makes it from a shuffled table of bytes.

Text is handled as UTF-8 bytes. The ciphertext is kept as a hex string.

NOTE *only used as an example* :
    - the first bytes of the RC4 keystream are biased (not uniformly random), and the cipher has been broken in practice.
    Never use it to protect real data.
"""


class RC4:
    def __init__(self, key=""):
        # User defined values. The key is kept as bytes because RC4 only knows bytes.
        self.key = key.encode("utf-8")

        # Empty values for the cipher to define
        self.plaintext = ""
        self.ciphertext = ""  # hex string

    ###########################################################################
    # Helpers for setting the text (either cipher or plain)
    # Plaintext: any text. Ciphertext: hex digits only.
    ###########################################################################
    def setPlaintext(self, message):
        self.plaintext = message

    def setCiphertext(self, message):
        # Keep only hex digits so spaces and newlines in a file do not matter
        self.ciphertext = "".join(ch for ch in message.upper() if ch in "0123456789ABCDEF")
    ###########################################################################
    # End set text helpers
    ###########################################################################

    ###########################################################################
    # Setting the text (cipher/plain) for RC4
    ###########################################################################
    def setText(self, message, cipher_type):
        if cipher_type == 0:
            self.setPlaintext(message)
        else:
            self.setCiphertext(message)
    ###########################################################################
    # End of setter for text
    ###########################################################################

    ###########################################################################
    # Setter and getter for the key
    ###########################################################################
    def setKey(self, value):
        self.key = value.encode("utf-8")

    def getKey(self):
        return self.key.decode("utf-8", errors="replace")

    def hasKey(self):
        # The algorithm needs at least 1 byte, and the table only has 256 slots to
        # spread the key over, so more than 256 bytes would add nothing.
        return 1 <= len(self.key) <= 256
    ###########################################################################
    # End of setter and getter for key
    ###########################################################################

    ###########################################################################
    # Step 1: the Key Scheduling Algorithm (KSA)
    ###########################################################################
    def keySchedule(self):
        """
        Builds the table S from the key.

        Start with the table in order: S = [0, 1, 2, ..., 255].
        Then walk i from 0 to 255 and swap S[i] with S[j], where j is moved around by
        the key bytes. Swapping (and never overwriting) is the important part: it
        guarantees S is always a permutation, so no byte value is ever lost or doubled.
        """
        S = list(range(256))
        j = 0
        for i in range(256):
            # j drifts by the current table entry plus one key byte. The key is repeated
            # (i % len(key)) when it is shorter than 256 bytes. "% 256" keeps j in the
            # table, because bytes wrap around.
            j = (j + S[i] + self.key[i % len(self.key)]) % 256
            S[i], S[j] = S[j], S[i]
        return S
    ###########################################################################
    # End of the KSA
    ###########################################################################

    ###########################################################################
    # Step 2: the Pseudo Random Generation Algorithm (PRGA)
    ###########################################################################
    def keystream(self, n):
        """
        Returns the first n bytes of the keystream (as a list of ints 0..255).

        Every call starts again from the key, so the same key always gives the same
        keystream. That is what lets the receiver decrypt, and it is also the reason a
        key must never be used for two different messages (see the note in verify).
        """
        S = self.keySchedule()
        i = j = 0
        out = []
        for _ in range(n):
            # Move i one step along the table, and j by whatever sits at S[i].
            i = (i + 1) % 256
            j = (j + S[i]) % 256

            # Swap the two entries. This keeps changing the table, so the output
            # never settles into a short repeating pattern.
            S[i], S[j] = S[j], S[i]

            # The keystream byte is the table entry at position S[i] + S[j]. Looking up
            # a third position (instead of outputting S[i] or S[j] directly) hides
            # the table's contents from anyone watching the output.
            out.append(S[(S[i] + S[j]) % 256])
        return out
    ###########################################################################
    # End of the PRGA
    ###########################################################################

    ###########################################################################
    # Encryption of RC4
    ###########################################################################
    def encrypt(self):
        if not self.hasKey():
            print("ERROR: THE KEY MUST BE 1 TO 256 BYTES")
            return

        # Turn the message into bytes, make one keystream byte per message byte, XOR them
        data = self.plaintext.encode("utf-8")
        stream = self.keystream(len(data))
        self.ciphertext = bytes(d ^ k for d, k in zip(data, stream)).hex().upper()
    ###########################################################################
    # End of RC4 encryption
    ###########################################################################

    ###########################################################################
    # Decryption of RC4
    ###########################################################################
    def decrypt(self):
        if not self.hasKey():
            print("ERROR: THE KEY MUST BE 1 TO 256 BYTES")
            return
        if len(self.ciphertext) == 0 or len(self.ciphertext) % 2 != 0:
            print("ERROR: THE CIPHERTEXT MUST BE AN EVEN NUMBER OF HEX DIGITS")
            return

        # Exactly the same XOR as encryption: (x XOR z) XOR z = x
        data = bytes.fromhex(self.ciphertext)
        stream = self.keystream(len(data))
        self.plaintext = bytes(d ^ k for d, k in zip(data, stream)).decode("utf-8", errors="replace")
        print(self.plaintext)
    ###########################################################################
    # End of RC4 decryption
    ###########################################################################

    ###########################################################################
    # Check against published test vectors
    ###########################################################################
    def verify(self):
        # (key, plaintext, expected ciphertext in hex) from the RC4 reference examples
        vectors = [
            ("Key", "Plaintext", "BBF316E8D940AF0AD3"),
            ("Wiki", "pedia", "1021BF0420"),
            ("Secret", "Attack at dawn", "45A01F645FC35B383552544B9BF5"),
        ]
        all_ok = True
        for key, text, expected in vectors:
            check = RC4(key)
            check.setText(text, 0)
            check.encrypt()
            ok = check.ciphertext == expected
            all_ok = all_ok and ok
            print(f"key {key!r}, message {text!r}")
            print(f"    encrypted {check.ciphertext}")
            print(f"    expected  {expected}  {'MATCH' if ok else 'DOES NOT MATCH'}")

        # Why one key must never be used twice: XORing two ciphertexts made with the same
        # keystream cancels the keystream out, leaving (message 1 XOR message 2).
        a, b = RC4("reused"), RC4("reused")
        a.setText("ATTACK AT DAWN", 0)
        b.setText("RETREAT AT TEN", 0)
        a.encrypt()
        b.encrypt()
        leak = bytes(x ^ y for x, y in zip(bytes.fromhex(a.ciphertext), bytes.fromhex(b.ciphertext)))
        plain_xor = bytes(x ^ y for x, y in zip(a.plaintext.encode(), b.plaintext.encode()))
        ok = leak == plain_xor
        all_ok = all_ok and ok
        print("same key used twice: cipher1 XOR cipher2 == plain1 XOR plain2 "
              f"{'(the keystream cancels, the key leaks structure)' if ok else 'WRONG'}")
        return all_ok
    ###########################################################################
    # End of the check
    ###########################################################################