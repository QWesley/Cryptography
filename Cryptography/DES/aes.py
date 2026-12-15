"""
Definition:
The block has 128 bits, arranged as a 4x4 table of bytes (the state), filled column by
column. The key has 128, 192 or 256 bits, and the number of rounds Nr is 10, 12 or 14.

Encryption: AddRoundKey(round key 0)
            rounds 1 to Nr-1: SubBytes, ShiftRows, MixColumns, AddRoundKey
            last round:       SubBytes, ShiftRows, AddRoundKey

Decryption: the same steps undone in the opposite order, with the round keys
            used backwards.

All Nr + 1 round keys are made at once from the key and kept in a list.
Bytes are treated as elements of GF(2^8) with the polynomial x^8 + x^4 + x^3 + x + 1.

READING GUIDE (for the comments in this file)
    * A "byte" is a whole number from 0 to 255 (8 bits).
    * XOR (the ^ symbol) is addition of bits: it is how AES "adds" two bytes.
    * The "state" is a list of 16 bytes. Byte number i sits in table row (i % 4)
      and table column (i // 4). In other words the table is filled COLUMN by
      column:
                col0 col1 col2 col3
          row0 [  0    4    8   12 ]
          row1 [  1    5    9   13 ]
          row2 [  2    6   10   14 ]
          row3 [  3    7   11   15 ]
      So the byte at (row r, column c) is state[r + 4 * c].
    * Text is kept as a hex string: 2 hex digits = 1 byte, 32 digits = 1 block.
"""

###############################################################################
# Given values to work with
###############################################################################
TEST_PLAINTEXT = "00112233445566778899AABBCCDDEEFF"
TEST_VECTORS = [
    ("000102030405060708090A0B0C0D0E0F", "69C4E0D86A7B0430D8CDB78070B4C55A"),
    ("000102030405060708090A0B0C0D0E0F1011121314151617", "DDA97CA4864CDFE06EAF70A0EC0D7191"),
    ("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "8EA2B7CA516745BFEAFC49904B496089"),
]


###############################################################################
# GF(2^8) arithmetic and the S-box (built from its definition, not typed in)
###############################################################################
def xtime(a):
    # Multiply a byte by x (the same as doubling it) in GF(2^8).
    # Shifting left by 1 bit doubles the number.
    a = a << 1

    # If that pushed a 1 into bit 8 (the number is now 256 or more), the result
    # no longer fits in a byte, so we reduce it by XORing with 0x11B
    # (the polynomial x^8 + x^4 + x^3 + x + 1). That clears bit 8 again.
    if a & 0x100:
        a = a ^ 0x11B

        # keep only the lowest 8 bits
        a = a & 0xFF
    return a


def gmul(a, b):
    # Multiply two bytes in GF(2^8). This works like long multiplication in
    # binary: for every 1 bit in b, add (XOR) a copy of a that has been
    # doubled the right number of times.
    result = 0

    while b != 0:
        # Is the lowest bit of b a 1?
        if b & 1:
            # Add the current a into the answer
            result = result ^ a

        # Double a for the next bit of b
        a = xtime(a)
        # Move on to the next bit of b
        b = b >> 1

    return result


def rotl8(x, n):
    # Rotate the 8 bits of x left by n places. Bits that fall off the left
    # end come back around on the right.
    # Example: rotl8(10000001, 1) = 00000011

    # The bits moved left (may spill past 8 bits)
    left_part = x << n

    # The bits that fell off, moved to the right end
    wrapped_part = x >> (8 - n)

    # Combine, then keep only 8 bits
    return (left_part | wrapped_part) & 0xFF


def makeSBox():
    # S(x) = affine map of the inverse of x in GF(2^8) (0 maps to 0)

    # Step 1: find the multiplicative inverse of every byte by brute force.
    # The inverse of a is the byte b where a * b = 1.
    inverse = [0] * 256

    for a in range(1, 256):
        for b in range(1, 256):
            if gmul(a, b) == 1:
                inverse[a] = b

                # found it, stop searching for this a
                break

    # Step 2: scramble each inverse with the affine map from the AES standard:
    # XOR the byte with four rotated copies of itself, then with 0x63.
    box = []

    for x in range(256):
        i = inverse[x]
        value = i ^ rotl8(i, 1) ^ rotl8(i, 2) ^ rotl8(i, 3) ^ rotl8(i, 4) ^ 0x63
        box.append(value)

    return box

SBOX = makeSBox()

# The inverse S-box undoes the S-box: if SBOX[x] = y, then INV_SBOX[y] = x
INV_SBOX = [0] * 256

for x in range(256):
    y = SBOX[x]
    INV_SBOX[y] = x


def cleanHex(text):
    # Keep only the characters that are valid hex digits (0-9 and A-F),
    # after turning everything into upper case.
    hex_digits = "0123456789ABCDEF"
    cleaned = ""

    for ch in text.upper():
        if ch in hex_digits:
            cleaned = cleaned + ch

    return cleaned


def hexToBytes(hex_string):
    # "00FF10" -> [0, 255, 16]   (every 2 hex digits become one byte)
    byte_list = []

    for i in range(0, len(hex_string), 2):
        two_digits = hex_string[i] + hex_string[i + 1]
        byte_list.append(int(two_digits, 16))

    return byte_list


def bytesToHex(byte_list):
    # [0, 255, 16] -> "00FF10"   (every byte becomes 2 hex digits)
    # format(b, "02X") means: as hex, capital letters, padded with 0 to 2 digits.
    hex_string = ""

    for b in byte_list:
        hex_string = hex_string + format(b, "02X")

    return hex_string

class AES:
    def __init__(self, key=""):
        # User defined values (32, 48 or 64 hex digits = 128, 192 or 256 bits)
        self.key = cleanHex(key)

        # Empty values for the cipher to define
        self.rounds = 0
        self.round_keys = []
        self.plaintext = ""
        self.ciphertext = ""
        self.makeRoundKeys()

    ###########################################################################
    # Helpers for setting the text (either cipher or plain)
    # Text is kept as hex digits (32 digits = one 128 bit block)
    ###########################################################################
    def setPlaintext(self, message):
        self.plaintext = cleanHex(message)

    def setCiphertext(self, message):
        self.ciphertext = cleanHex(message)
    ###########################################################################
    # End set text helpers
    ###########################################################################

    ###########################################################################
    # Setting the text (cipher/plain) for AES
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
    # Setters and getters for the key
    ###########################################################################
    def setKey(self, value):
        self.key = cleanHex(value)
        self.makeRoundKeys()

    def getKey(self):
        return self.key

    def hasKey(self):
        # A valid key is 32, 48 or 64 hex digits long
        length = len(self.key)

        if length == 32 or length == 48 or length == 64:
            return True

        return False

    def getKeySize(self):
        # 4 bits per hex digit
        return len(self.key) * 4

    def getRoundKeys(self):
        return self.round_keys
    ###########################################################################
    # End of setters and getters for the key
    ###########################################################################

    ###########################################################################
    # Converting ordinary text to and from hex blocks
    # (zero bytes are added to fill the last block and are removed again)
    ###########################################################################
    def textToHex(self, text):
        # Turn the text into bytes (utf-8 is the usual way to store text)
        data = text.encode("utf-8")

        # A block is 16 bytes. Work out how many zero bytes are needed to fill
        # the last block. The extra "% 16" makes this 0 (not 16) when the text
        # already fills the blocks exactly.
        padding_needed = (16 - len(data) % 16) % 16
        data = data + b"\x00" * padding_needed

        # Write every byte as 2 hex digits
        hex_string = ""

        for byte in data:
            hex_string = hex_string + format(byte, "02X")

        return hex_string

    def hexToText(self, hex_string):
        # hex digits -> raw bytes
        data = bytes.fromhex(hex_string)

        # Remove the zero padding bytes from the END of the data.
        # `end` starts after the last byte and moves left past every zero.
        end = len(data)

        while end > 0 and data[end - 1] == 0:
            end = end - 1

        # Keep bytes 0 up to (not including) end
        data = data[0:end]

        # Raw bytes -> text. Bytes that are not valid text become a "?" symbol.
        return data.decode("utf-8", errors="replace")
    ###########################################################################
    # End of text conversion
    ###########################################################################

    ###########################################################################
    # Key expansion: all the round keys at once
    ###########################################################################
    def makeRoundKeys(self):
        self.round_keys = []
        self.rounds = 0

        if not self.hasKey():
            return

        key_bytes = hexToBytes(self.key)

        # AES works in 4 byte "words". nk = number of words in the key
        # (4, 6 or 8) and the number of rounds is nk + 6 (10, 12 or 14).
        nk = len(key_bytes) // 4
        self.rounds = nk + 6

        # The key itself is the first nk words. Each word is a list of 4 bytes.
        words = []

        for i in range(nk):
            word = []
            for k in range(4):
                word.append(key_bytes[4 * i + k])

            words.append(word)

        # Every new word is built from earlier words. We need 4 words for each
        # of the (rounds + 1) round keys.
        rcon = 1

        for i in range(nk, 4 * (self.rounds + 1)):
            # copy of the previous word
            temp = list(words[i - 1])

            if i % nk == 0:
                # RotWord: move the first byte to the end.  [a,b,c,d] -> [b,c,d,a]
                temp = [temp[1], temp[2], temp[3], temp[0]]

                # SubWord: swap every byte through the S-box
                for k in range(4):
                    temp[k] = SBOX[temp[k]]

                # Mix in the round constant, then update it for next time
                temp[0] = temp[0] ^ rcon
                rcon = xtime(rcon)

            elif nk > 6 and i % nk == 4:
                # Only 256 bit keys (nk = 8) do this extra SubWord step
                for k in range(4):
                    temp[k] = SBOX[temp[k]]

            # New word = (the word nk places back) XOR temp, byte by byte
            new_word = []

            for k in range(4):
                new_word.append(words[i - nk][k] ^ temp[k])

            words.append(new_word)

        # Group the words 4 at a time into round keys of 16 bytes each
        for r in range(self.rounds + 1):
            round_key = []

            # the 4 words that belong to round r
            for w in range(4 * r, 4 * r + 4):
                for b in words[w]:
                    round_key.append(b)

            self.round_keys.append(round_key)
    ###########################################################################
    # End of key expansion
    ###########################################################################

    ###########################################################################
    # The steps of a round. The state is a list of 16 bytes, column by column:
    # byte number (row + 4 * column).
    ###########################################################################
    def addRoundKey(self, state, round_key):
        # XOR each state byte with the matching round key byte.
        # (This step is its own inverse, so it is used for decryption too.)
        new_state = []

        for i in range(16):
            new_state.append(state[i] ^ round_key[i])

        return new_state

    def subBytes(self, state):
        # Replace every byte by its S-box value
        new_state = []

        for i in range(16):
            new_state.append(SBOX[state[i]])

        return new_state

    def invSubBytes(self, state):
        # Undo subBytes using the inverse S-box
        new_state = []

        for i in range(16):
            new_state.append(INV_SBOX[state[i]])

        return new_state

    def shiftRows(self, state):
        # Row r of the table is moved left by r places (wrapping around).
        # Row 0 stays, row 1 moves 1, row 2 moves 2, row 3 moves 3.
        # The new byte at (row r, column c) is the old byte from column c + r.
        # The "% 4" makes the column number wrap around from 3 back to 0.
        new_state = [0] * 16

        for c in range(4):
            for r in range(4):
                old_column = (c + r) % 4
                new_state[r + 4 * c] = state[r + 4 * old_column]

        return new_state

    def invShiftRows(self, state):
        # Undo shiftRows: row r is moved RIGHT by r places, so we take the
        # old byte from column c - r instead.
        new_state = [0] * 16

        for c in range(4):
            for r in range(4):
                old_column = (c - r) % 4  # Python makes this wrap to 0-3 even if c - r < 0
                new_state[r + 4 * c] = state[r + 4 * old_column]

        return new_state

    def mixColumn(self, col, factors):
        # Mixes the 4 bytes of one column. Every output byte is a sum (XOR) of
        # all 4 input bytes, each one multiplied (in GF(2^8)) by one of the
        # 4 numbers in `factors`. This is a matrix multiplication where each
        # row of the matrix is the factors list shifted one place to the right:
        #
        #   factors = [2, 3, 1, 1]  gives the matrix  [ 2 3 1 1 ]
        #                                             [ 1 2 3 1 ]
        #                                             [ 1 1 2 3 ]
        #                                             [ 3 1 1 2 ]
        #
        # Output row r uses factors[(k - r) % 4] for input byte k.
        result = []

        for r in range(4):
            total = 0

            for k in range(4):
                factor = factors[(k - r) % 4]
                total = total ^ gmul(col[k], factor)

            result.append(total)

        return result

    def mixColumns(self, state):
        # Apply mixColumn to each of the 4 columns, using the AES matrix
        new_state = []

        for c in range(4):
            # Pull out column c (bytes 4c, 4c+1, 4c+2, 4c+3)
            col = []

            for r in range(4):
                col.append(state[4 * c + r])

            mixed = self.mixColumn(col, [2, 3, 1, 1])

            for b in mixed:
                new_state.append(b)

        return new_state

    def invMixColumns(self, state):
        # Same as mixColumns but with the inverse matrix numbers
        new_state = []

        for c in range(4):
            col = []

            for r in range(4):
                col.append(state[4 * c + r])

            mixed = self.mixColumn(col, [14, 11, 13, 9])

            for b in mixed:
                new_state.append(b)

        return new_state

    def encryptBlock(self, hex_block):
        # hex_block is 32 hex digits. Turn it into the 16 byte state.
        state = hexToBytes(hex_block)

        # Start: add the first round key
        state = self.addRoundKey(state, self.round_keys[0])

        # Main rounds 1 to (rounds - 1): SubBytes, ShiftRows, MixColumns, AddRoundKey
        for r in range(1, self.rounds):
            state = self.subBytes(state)
            state = self.shiftRows(state)
            state = self.mixColumns(state)
            state = self.addRoundKey(state, self.round_keys[r])

        # Last round: the same but with NO MixColumns
        state = self.subBytes(state)
        state = self.shiftRows(state)
        state = self.addRoundKey(state, self.round_keys[self.rounds])

        return bytesToHex(state)

    def decryptBlock(self, hex_block):
        state = hexToBytes(hex_block)

        # Undo the last round first: the last round key, then invShiftRows, invSubBytes
        state = self.addRoundKey(state, self.round_keys[self.rounds])

        # Undo the main rounds, counting DOWN from (rounds - 1) to 1.
        # range(start, stop, step) with step -1 counts backwards and stops
        # before reaching 0.
        # Each round is undone in the opposite order of encryption.
        for r in range(self.rounds - 1, 0, -1):
            state = self.invShiftRows(state)
            state = self.invSubBytes(state)
            state = self.addRoundKey(state, self.round_keys[r])
            state = self.invMixColumns(state)

        # Undo the very first step
        state = self.invShiftRows(state)
        state = self.invSubBytes(state)
        state = self.addRoundKey(state, self.round_keys[0])

        return bytesToHex(state)

    def blocks(self, hex_string):
        # Cut a long hex string into pieces of 32 digits (one block each)
        pieces = []

        # 0, 32, 64, ...
        for start in range(0, len(hex_string), 32):
            pieces.append(hex_string[start:start + 32])

        return pieces
    ###########################################################################
    # End of the steps
    ###########################################################################

    ###########################################################################
    # Encryption of AES
    ###########################################################################
    def encrypt(self):
        if not self.hasKey():
            print("ERROR: THE KEY MUST BE 32, 48 OR 64 HEX DIGITS")
            return

        if len(self.plaintext) == 0 or len(self.plaintext) % 32 != 0:
            print("ERROR: THE PLAINTEXT MUST BE A MULTIPLE OF 32 HEX DIGITS")
            return

        # Encrypt each block on its own and stick the results together
        result = ""

        for block in self.blocks(self.plaintext):
            result = result + self.encryptBlock(block)

        self.ciphertext = result
    ###########################################################################
    # End of AES encryption
    ###########################################################################

    ###########################################################################
    # Decryption of AES
    ###########################################################################
    def decrypt(self):
        if not self.hasKey():
            print("ERROR: THE KEY MUST BE 32, 48 OR 64 HEX DIGITS")
            return

        if len(self.ciphertext) == 0 or len(self.ciphertext) % 32 != 0:
            print("ERROR: THE CIPHERTEXT MUST BE A MULTIPLE OF 32 HEX DIGITS")
            return

        # Decrypt each block on its own and stick the results together
        result = ""

        for block in self.blocks(self.ciphertext):
            result = result + self.decryptBlock(block)

        self.plaintext = result

        print(self.plaintext)
    ###########################################################################
    # End of AES decryption
    ###########################################################################

    ###########################################################################
    # Check against the given values
    ###########################################################################
    def verify(self):
        # Encrypt the test plaintext with each test key and compare to the
        # answer that the AES standard says it must be.
        all_ok = True

        for test in TEST_VECTORS:
            key = test[0]
            expected = test[1]

            check = AES(key)
            check.setText(TEST_PLAINTEXT, 0)
            check.encrypt()

            ok = (check.ciphertext == expected)

            if not ok:
                # one failure means the whole check fails
                all_ok = False

            if ok:
                status = "MATCH"
            else:
                status = "DOES NOT MATCH"

            print(f"{check.getKeySize()}-bit key {key}")
            print(f"    encrypted {check.ciphertext}")
            print(f"    expected  {expected}  {status}")

        return all_ok
    ###########################################################################
    # End of the check
    ###########################################################################