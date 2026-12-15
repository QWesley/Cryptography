"""
Part 1: SimplifiedDES - a DES-type algorithm on 12-bit blocks (Trappe & Washington, ch. 6)

Definition:
Let the block be L_0 R_0 (6 bits each) and the key K have 9 bits.
The round key K_i is the 8 bits of K starting at bit i (wrapping around).

Encryption: L_i = R_(i-1)
            R_i = L_(i-1) + f(R_(i-1), K_i)  (mod 2)
            for i = 1, ..., n, and the ciphertext is L_n R_n

Decryption: R_(i-1) = L_i
            L_(i-1) = R_i + f(L_i, K_i)  (mod 2)
            for i = n, ..., 1

where f(R, K) = S_1(first 4 bits of E(R) + K) S_2(last 4 bits of E(R) + K)
and E(x_1 x_2 x_3 x_4 x_5 x_6) = x_1 x_2 x_4 x_3 x_4 x_3 x_5 x_6

Part 2: differential cryptanalysis of the 3 round version (attackCipher)

Part 3: DES - the full 64 bit Data Encryption Standard, with all 16 subkeys made
        at once and kept in a list (decryption just uses the list backwards)

READING GUIDE (for the comments in this file)
    * A "bit string" is ordinary text made of the characters "0" and "1",
      for example "010011". It is NOT a number.
    * XOR means "add the bits mod 2": same bits give 0, different bits give 1.
    * Strings are numbered from 0, so bits[0] is the first bit. The book numbers
      positions from 1, so the permutation tables below are "1-based".
    * bits[:6] means "the first 6 characters" and bits[6:] means "everything
      from character 6 onward". bits[a:b] is "from a up to (not including) b".
    * Feistel rounds: the block is split into a left half L and right half R.
      Each round swaps the halves and mixes the function f of one half into
      the other with XOR. Decryption runs the same rounds in reverse order.
"""

import random

###############################################################################
# IP inverse provided, but not in book
###############################################################################
IP_inverse = [
    [40, 8, 48, 16, 56, 24, 64, 32],
    [39, 7, 47, 15, 55, 23, 63, 31],
    [38, 6, 46, 14, 54, 22, 62, 30],
    [37, 5, 45, 13, 53, 21, 61, 29],
    [36, 4, 44, 12, 52, 20, 60, 28],
    [35, 3, 43, 11, 51, 19, 59, 27],
    [34, 2, 42, 10, 50, 18, 58, 26],
    [33, 1, 41, 9, 49, 17, 57, 25]
]

###############################################################################
# Helper S-Boxes
###############################################################################
S_1 = [
    ["101", "010", "001", "110", "011", "100", "111", "000"],
    ["001", "100", "110", "010", "000", "111", "101", "011"]
]

S_2 = [
    ["100", "000", "110", "101", "111", "001", "011", "010"],
    ["101", "011", "000", "111", "110", "010", "001", "100"]
]

###############################################################################
# Given values to work with
###############################################################################
M = "0123456789ABCDEF"
K = "133457799BBCDFF1"

###############################################################################
# Verified output, given
###############################################################################
C_verify = "85E813540F0AB405"

###############################################################################
# The rest of the DES tables
###############################################################################
IP = [
    [58, 50, 42, 34, 26, 18, 10, 2],
    [60, 52, 44, 36, 28, 20, 12, 4],
    [62, 54, 46, 38, 30, 22, 14, 6],
    [64, 56, 48, 40, 32, 24, 16, 8],
    [57, 49, 41, 33, 25, 17, 9, 1],
    [59, 51, 43, 35, 27, 19, 11, 3],
    [61, 53, 45, 37, 29, 21, 13, 5],
    [63, 55, 47, 39, 31, 23, 15, 7]
]

E_TABLE = [
    [32, 1, 2, 3, 4, 5],
    [4, 5, 6, 7, 8, 9],
    [8, 9, 10, 11, 12, 13],
    [12, 13, 14, 15, 16, 17],
    [16, 17, 18, 19, 20, 21],
    [20, 21, 22, 23, 24, 25],
    [24, 25, 26, 27, 28, 29],
    [28, 29, 30, 31, 32, 1]
]

P_TABLE = [
    [16, 7, 20, 21, 29, 12, 28, 17],
    [1, 15, 23, 26, 5, 18, 31, 10],
    [2, 8, 24, 14, 32, 27, 3, 9],
    [19, 13, 30, 6, 22, 11, 4, 25]
]

PC1 = [
    [57, 49, 41, 33, 25, 17, 9],
    [1, 58, 50, 42, 34, 26, 18],
    [10, 2, 59, 51, 43, 35, 27],
    [19, 11, 3, 60, 52, 44, 36],
    [63, 55, 47, 39, 31, 23, 15],
    [7, 62, 54, 46, 38, 30, 22],
    [14, 6, 61, 53, 45, 37, 29],
    [21, 13, 5, 28, 20, 12, 4]
]

PC2 = [
    [14, 17, 11, 24, 1, 5],
    [3, 28, 15, 6, 21, 10],
    [23, 19, 12, 4, 26, 8],
    [16, 7, 27, 20, 13, 2],
    [41, 52, 31, 37, 47, 55],
    [30, 40, 51, 45, 33, 48],
    [44, 49, 39, 56, 34, 53],
    [46, 42, 50, 36, 29, 32]
]

# How far C and D are rotated left to make each of the 16 subkeys
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# Eight S-boxes, each 4 rows by 16 columns (row = first and last bit, column = middle four)
DES_S_BOXES = [
    [  # S1
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]
    ],
    [  # S2
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]
    ],
    [  # S3
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]
    ],
    [  # S4
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]
    ],
    [  # S5
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]
    ],
    [  # S6
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]
    ],
    [  # S7
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]
    ],
    [  # S8
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
    ]
]

###############################################################################
# Bit string helpers (a bit string is text such as "010011")
###############################################################################
def xorBits(a, b):
    # XOR two bit strings of the same length, one character at a time.
    # "1100" XOR "1010" = "0110"
    result = ""

    # if the lengths differ, stop at the shorter one
    count = min(len(a), len(b))

    for i in range(count):
        if a[i] != b[i]:
            # different bits give 1
            result = result + "1"
        else:
            # same bits give 0
            result = result + "0"

    return result


def flatten(table):
    # The tables above are lists of rows. This turns a list of rows into one
    # long list: [[1, 2], [3, 4]] -> [1, 2, 3, 4]
    flat_list = []

    for row in table:
        for value in row:
            flat_list.append(value)

    return flat_list


def permute(bits, table):
    # Rearranges the bits. Output bit number i is the input bit whose position
    # is written in the i-th spot of the table. (The table positions start at 1
    # but Python strings start at 0, so we subtract 1.)
    # The table can be shorter than the input (bits get dropped) or longer
    # (bits get repeated), like the expansion table E.
    result = ""

    for position in flatten(table):
        result = result + bits[position - 1]

    return result


def hexToBits(hex_string):
    # Every hex digit becomes 4 bits. Example: "A" -> 10 -> "1010"
    bits = ""

    for ch in hex_string:
        value = int(ch, 16)
        # "04b" = binary, padded with 0s to 4 digits
        bits = bits + format(value, "04b")

    return bits


def bitsToHex(bits):
    # Every group of 4 bits becomes one hex digit. Example: "1010" -> 10 -> "A"
    hex_string = ""
    for i in range(0, len(bits), 4):
        # the next 4 characters
        four_bits = bits[i:i + 4]
        value = int(four_bits, 2)

        # "X" = hex with capital letters
        hex_string = hex_string + format(value, "X")

    return hex_string


def rotateLeft(text, amount):
    # Moves the first `amount` characters to the end.
    # Example: rotateLeft("12345", 2) = "34512"
    front = text[:amount]
    rest = text[amount:]

    return rest + front


def cleanBits(text):
    # Keep only the characters "0" and "1"
    cleaned = ""

    for ch in text:
        if ch == "0" or ch == "1":
            cleaned = cleaned + ch

    return cleaned


def cleanHex(text):
    # Keep only valid hex digits, after turning letters into capitals
    hex_digits = "0123456789ABCDEF"
    cleaned = ""

    for ch in text.upper():
        if ch in hex_digits:
            cleaned = cleaned + ch

    return cleaned

###############################################################################
# Part 1 and 2: the simplified DES-type algorithm
###############################################################################
class SimplifiedDES:
    def __init__(self, key="", rounds=4):
        # User defined values
        self.key = cleanBits(key)
        self.rounds = rounds

        # Empty values for the cipher to define
        self.subkeys = []
        self.plaintext = ""
        self.ciphertext = ""
        self.makeSubkeys()

    ###########################################################################
    # Helpers for setting the text (either cipher or plain)
    # Text is sanitized: only the characters 0 and 1 are kept
    ###########################################################################
    def setPlaintext(self, message):
        self.plaintext = cleanBits(message)

    def setCiphertext(self, message):
        self.ciphertext = cleanBits(message)
    ###########################################################################
    # End set text helpers
    ###########################################################################

    ###########################################################################
    # Setting the text (cipher/plain) for the simplified DES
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
    # Converting ordinary text to and from bit strings
    # (the simplified DES only works on bits, so text has to be converted first)
    # Every character becomes 8 bits, and zeros are added on the end to make
    # the length a multiple of 12 (one block). The zeros are removed again.
    ###########################################################################
    def textToBits(self, text):
        # Turn the text into bytes (utf-8 is the usual way to store text, and
        # for ordinary English letters it is the same as 8-bit ASCII)
        data = text.encode("utf-8")

        # Write every byte as 8 bits. Example: "M" -> 77 -> "01001101"
        bits = ""
        for byte in data:
            # "08b" = binary, padded with 0s to 8 digits
            bits = bits + format(byte, "08b")

        # A block is 12 bits. Work out how many zeros are needed to fill the
        # last block. The extra "% 12" makes this 0 (not 12) when the bits
        # already fill the blocks exactly.
        padding_needed = (12 - len(bits) % 12) % 12
        bits = bits + "0" * padding_needed

        return bits

    def bitsToText(self, bits):
        # Reverse of textToBits. Group the bits 8 at a time into bytes.
        # Any left over bits (fewer than 8 at the end) are padding, so they are ignored.
        byte_list = []
        start = 0

        while start + 8 <= len(bits):
            eight_bits = bits[start:start + 8]
            byte_list.append(int(eight_bits, 2))  # the 2 means "read this as base 2"
            start = start + 8

        # Remove the zero padding bytes from the END of the list.
        # `end` starts after the last byte and moves left past every zero.
        end = len(byte_list)

        while end > 0 and byte_list[end - 1] == 0:
            end = end - 1

        # Raw bytes -> text. Bytes that are not valid text become a "?" symbol.
        data = bytes(byte_list[0:end])

        return data.decode("utf-8", errors="replace")

    def setPlaintextFromText(self, text):
        # Use this instead of setPlaintext when the message is ordinary text
        # (such as the contents of test_1_plaintext.txt). The text is converted
        # to bits and padded, then stored as the plaintext.
        self.plaintext = self.textToBits(text)

    def getPlaintextAsText(self):
        # The plaintext bits (for example after decrypt) turned back into text
        return self.bitsToText(self.plaintext)
    ###########################################################################
    # End of text conversion
    ###########################################################################

    ###########################################################################
    # Setters and getters for the key and the number of rounds
    ###########################################################################
    def setKey(self, value):
        self.key = cleanBits(value)
        self.makeSubkeys()

    def getKey(self):
        return self.key

    def hasKey(self):
        return len(self.key) == 9

    def setRounds(self, value):
        self.rounds = value
        self.makeSubkeys()

    def getRounds(self):
        return self.rounds

    def getSubkeys(self):
        return self.subkeys
    ###########################################################################
    # End of setters and getters
    ###########################################################################

    ###########################################################################
    # The pieces of the algorithm
    ###########################################################################
    def makeSubkeys(self):
        # K_i = the 8 bits of K starting at bit i, wrapping around. All of them are
        # made at once and kept in a list, so decryption just reads the list backwards.
        self.subkeys = []

        if not self.hasKey():
            return

        # Writing the key twice ("123456789123456789") lets us take 8 bits from
        # any start position without worrying about running off the end.
        doubled_key = self.key + self.key

        for i in range(self.rounds):
            # % 9 makes the start wrap back to 0 after bit 8
            start = i % 9
            # 8 characters beginning at `start`
            subkey = doubled_key[start:start + 8]
            self.subkeys.append(subkey)

    def expand(self, r):
        # E(x1 x2 x3 x4 x5 x6) = x1 x2 x4 x3 x4 x3 x5 x6
        # (r[0] is x1, r[1] is x2, and so on)
        return r[0] + r[1] + r[3] + r[2] + r[3] + r[2] + r[4] + r[5]

    def sbox(self, table, bits4):
        # The first bit picks the row and the last three bits pick the column
        # "0" or "1" -> 0 or 1
        row = int(bits4[0])

        # last 3 bits as a binary number (0 to 7)
        column = int(bits4[1:], 2)

        return table[row][column]

    def f(self, r, subkey):
        # Expand the 6 bit half to 8 bits, mix in the subkey, then send the first
        # 4 bits through S1 and the last 4 bits through S2 (3 bits come out of each).
        mixed = xorBits(self.expand(r), subkey)
        first_four = mixed[:4]
        last_four = mixed[4:]

        return self.sbox(S_1, first_four) + self.sbox(S_2, last_four)

    def encryptBlock(self, block):
        # Split the 12 bit block into left and right halves
        left = block[:6]
        right = block[6:]

        for subkey in self.subkeys:
            # One round:
            #   new L = old R
            #   new R = old L XOR f(old R, key)
            new_right = xorBits(left, self.f(right, subkey))
            left = right
            right = new_right

        return left + right

    def decryptBlock(self, block):
        left = block[:6]
        right = block[6:]

        # Same rounds, but using the subkeys from the last one to the first.
        # range(start, stop, -1) counts down: for 3 subkeys it gives 2, 1, 0.
        for i in range(len(self.subkeys) - 1, -1, -1):
            subkey = self.subkeys[i]
            # Undo one round:
            #   old R = L
            #   old L = R XOR f(L, key)
            new_left = xorBits(right, self.f(left, subkey))
            right = left
            left = new_left

        return left + right

    def blocks(self, bits):
        # Cut the bit string into pieces of 12 bits (one block each)
        pieces = []

        for start in range(0, len(bits), 12):
            pieces.append(bits[start:start + 12])

        return pieces
    ###########################################################################
    # End of the pieces
    ###########################################################################

    ###########################################################################
    # Encryption of simplified DES
    ###########################################################################
    def encrypt(self):
        if not self.hasKey():
            print("ERROR: THE KEY MUST BE 9 BITS")
            return

        if len(self.plaintext) == 0 or len(self.plaintext) % 12 != 0:
            print("ERROR: THE PLAINTEXT MUST BE A MULTIPLE OF 12 BITS")
            return

        # Encrypt each block on its own and stick the results together
        result = ""

        for block in self.blocks(self.plaintext):
            result = result + self.encryptBlock(block)

        self.ciphertext = result
    ###########################################################################
    # End of simplified DES encryption
    ###########################################################################

    ###########################################################################
    # Decryption of simplified DES
    ###########################################################################
    def decrypt(self):
        if not self.hasKey():
            print("ERROR: THE KEY MUST BE 9 BITS")
            return

        if len(self.ciphertext) == 0 or len(self.ciphertext) % 12 != 0:
            print("ERROR: THE CIPHERTEXT MUST BE A MULTIPLE OF 12 BITS")
            return

        result = ""

        for block in self.blocks(self.ciphertext):
            result = result + self.decryptBlock(block)

        self.plaintext = result

        print(self.plaintext)
    ###########################################################################
    # End of simplified DES decryption
    ###########################################################################

    ###########################################################################
    # Helpers for the differential attack on 3 rounds
    ###########################################################################
    def keyFromK3(self, k3, missing_bit):
        # K_3 is bits 3..9 and then bit 1 of K, so only bit 2 of K is missing from it
        # k3[7] is bit 1 of K, then the missing bit 2, then k3[:7] is bits 3..9.
        return k3[7] + missing_bit + k3[:7]

    def sboxCandidates(self, table, x, x_star, out_diff):
        # Every 4 bit key piece k with S(x + k) + S(x* + k) = out_diff
        # "found" is a set: a collection with no repeated items and no order.
        found = set()

        # try all 16 possible 4 bit key pieces
        for k in range(16):
            k_bits = format(k, "04b")
            a = self.sbox(table, xorBits(x, k_bits))
            b = self.sbox(table, xorBits(x_star, k_bits))

            # Keep this key piece only if the two outputs differ by exactly out_diff
            if xorBits(a, b) == out_diff:
                found.add(k_bits)

        return found

    def consistentKeys(self, cand1, cand2, pairs):
        # Try every K_3 left over, and both values of the missing bit of K
        keys = []

        for part1 in sorted(cand1):
            for part2 in sorted(cand2):
                # looping over a string gives "0" then "1"
                for missing in "01":
                    key = self.keyFromK3(part1 + part2, missing)
                    trial = SimplifiedDES(key, 3)

                    # The key is only good if it encrypts EVERY known plaintext
                    # to the ciphertext the machine really gave.
                    key_is_good = True

                    for pair in pairs:
                        known_plain = pair[0]
                        known_cipher = pair[1]

                        # one mismatch is enough, stop checking
                        if trial.encryptBlock(known_plain) != known_cipher:
                            key_is_good = False
                            break

                    if key_is_good:
                        keys.append(key)

        return keys
    ###########################################################################
    # End of helpers
    ###########################################################################
    """
        Differential cryptanalysis of 3 rounds (chosen plaintext attack).

        Eve may use the encryption machine (this object holds the secret key).
        She sends pairs of plaintexts L0 R0 and L0* R0 that have the SAME right half
        and whose left halves differ by D = L0 + L0*.

        Round 1: f(R0, K1) is the same for both, so R1 + R1* = D, and L2 + L2* = D.
        Round 3: R3 = L2 + f(R2, K3) and R2 = L3, so
                 f(L3, K3) + f(L3*, K3) = R3 + R3* + D
        Eve knows L3, L3*, R3, R3* from the two ciphertexts, so she knows what goes
        into the S-boxes (apart from K3) and what difference comes out. Only a few of
        the 16 values for each half of K3 fit one pair, and the true value fits every
        pair, so a handful of pairs leaves one answer.
        K3 is 8 of the 9 key bits. The last bit is found by trying both values.
        """
    def attackCipher(self):
        if self.rounds != 3:
            print("ERROR: this attack is for the 3 round version (set the rounds to 3)")
            return 0

        if not self.hasKey():
            print("ERROR: set the secret key before the attack (Eve uses the machine that holds it)")
            return 0

        # The difference between the two left halves. Use the default if the
        # user's answer is not 6 bits or is all zeros (no difference at all).
        default_delta = "001000"
        delta = cleanBits(input(f"Plaintext difference L0 + L0* as 6 bits (Enter for {default_delta}): "))

        if len(delta) != 6 or "1" not in delta:
            delta = default_delta

        # The most pairs to try. Use 30 if the answer is blank or not a positive number.
        limit_text = input("Largest number of chosen pairs (Enter for 30): ").strip()
        limit = 30

        if limit_text.isdigit() and int(limit_text) > 0:
            limit = int(limit_text)

        # Start by saying all 16 values are possible for each half of K3.
        # Each chosen pair then removes the values that cannot be right.

        # possible first halves of K3 (S1)
        cand1 = set()
        # possible second halves of K3 (S2)
        cand2 = set()

        for k in range(16):
            cand1.add(format(k, "04b"))
            cand2.add(format(k, "04b"))

        pairs = []
        keys = []

        print(f"Using the difference {delta} between the left halves, and the same right half.")

        for n in range(1, limit + 1):
            # Eve's chosen pair of plaintexts: same R0, left halves differ by delta
            left = format(random.randrange(64), "06b")
            right = format(random.randrange(64), "06b")
            left_star = xorBits(left, delta)

            # The pair goes through the encryption machine
            plain = left + right
            plain_star = left_star + right
            cipher = self.encryptBlock(plain)
            cipher_star = self.encryptBlock(plain_star)
            pairs.append((plain, cipher))
            pairs.append((plain_star, cipher_star))

            # What Eve can work out from the ciphertexts.
            # After 3 rounds the ciphertext is L3 R3, so split it in half.
            l3 = cipher[:6]
            r3 = cipher[6:]
            l3_star = cipher_star[:6]
            r3_star = cipher_star[6:]

            # f(L3, K3) + f(L3*, K3) = R3 + R3* + delta
            out_diff = xorBits(xorBits(r3, r3_star), delta)

            # The S-box inputs (before the unknown key is mixed in)
            e = self.expand(l3)
            e_star = self.expand(l3_star)

            # Keep only the key pieces that fit this pair. "x = x & y" on two
            # sets keeps only the items that are in BOTH sets.
            cand1 = cand1 & self.sboxCandidates(S_1, e[:4], e_star[:4], out_diff[:3])
            cand2 = cand2 & self.sboxCandidates(S_2, e[4:], e_star[4:], out_diff[3:])

            print(f"pair {n:2d}: {plain} -> {cipher}, {plain_star} -> {cipher_star}"
                  f"  | K3 pieces left: S1 {len(cand1)}, S2 {len(cand2)}")

            # Stop early once only one choice is left for each half
            if len(cand1) == 1 and len(cand2) == 1:
                break

        # K3 is known (or nearly), so only the missing bit of K is left to try
        keys = self.consistentKeys(cand1, cand2, pairs)
        if len(keys) == 0:
            print("No key matches those pairs.")
            return 0

        # Show K3 if it is fully known, or "?" for a half that is still unsure
        first_half = "?"

        if len(cand1) == 1:
            first_half = sorted(cand1)[0]

        second_half = "?"

        if len(cand2) == 1:
            second_half = sorted(cand2)[0]

        print(f"K_3 = {first_half}{second_half} after {n} pairs")

        for key in keys:
            print(f"Candidate key: K = {key}")

        if len(keys) == 1:
            self.key = keys[0]
            self.makeSubkeys()
            print("K_3 gives 8 of the 9 bits, and the last bit was found by trying both values.")
            print(f"Using K = {self.key}")
        else:
            print("More than one key is still possible; try again with more pairs.")

        return 0


###############################################################################
# Part 3: the full 64 bit DES
###############################################################################
class DES:
    def __init__(self, key=""):
        # User defined values (16 hex digits = 64 bits, 8 of them are parity bits)
        self.key = cleanHex(key)

        # Empty values for the cipher to define
        self.subkeys = []
        self.plaintext = ""
        self.ciphertext = ""
        self.makeSubkeys()

    ###########################################################################
    # Helpers for setting the text (either cipher or plain)
    # Text is kept as hex digits (16 digits = one 64 bit block)
    ###########################################################################
    def setPlaintext(self, message):
        self.plaintext = cleanHex(message)

    def setCiphertext(self, message):
        self.ciphertext = cleanHex(message)
    ###########################################################################
    # End set text helpers
    ###########################################################################

    ###########################################################################
    # Setting the text (cipher/plain) for DES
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
        self.makeSubkeys()

    def getKey(self):
        return self.key

    def hasKey(self):
        return len(self.key) == 16

    def getSubkeys(self):
        return self.subkeys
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

        # A DES block is 8 bytes. Work out how many zero bytes are needed to fill
        # the last block. The extra "% 8" makes this 0 (not 8) when the text
        # already fills the blocks exactly.
        padding_needed = (8 - len(data) % 8) % 8
        data = data + b"\x00" * padding_needed

        # Write every byte as 2 hex digits
        hex_string = ""

        for byte in data:
            hex_string = hex_string + format(byte, "02X")

        return hex_string

    def hexToText(self, hex_string):
        data = bytes.fromhex(hex_string)  # hex digits -> raw bytes

        # Remove the zero padding bytes from the END of the data.
        # `end` starts after the last byte and moves left past every zero.
        end = len(data)

        while end > 0 and data[end - 1] == 0:
            end = end - 1

        data = data[0:end]

        # Raw bytes -> text. Bytes that are not valid text become a "?" symbol.
        return data.decode("utf-8", errors="replace")
    ###########################################################################
    # End of text conversion
    ###########################################################################

    ###########################################################################
    # The pieces of the algorithm
    ###########################################################################
    def makeSubkeys(self):
        # All 16 subkeys are made at once and kept in a list.
        self.subkeys = []
        if not self.hasKey():
            return

        # PC1 drops the 8 parity bits (64 -> 56 bits) and shuffles the rest
        bits = permute(hexToBits(self.key), PC1)

        # Split into two 28 bit halves called C and D
        c = bits[:28]
        d = bits[28:]

        for shift in SHIFTS:
            # Rotate both halves left by 1 or 2 places (the amount comes from SHIFTS).
            # Each round keeps rotating the result of the round before it.
            c = rotateLeft(c, shift)
            d = rotateLeft(d, shift)

            # PC2 picks 48 of the 56 bits and shuffles them to make this round's subkey
            self.subkeys.append(permute(c + d, PC2))

    def f(self, r, subkey):
        # 1. Expand the 32 bit half to 48 bits and mix in the 48 bit subkey
        mixed = xorBits(permute(r, E_TABLE), subkey)

        # 2. Cut it into eight 6 bit chunks. Each chunk goes through its own
        #    S-box and comes out as 4 bits (so 32 bits in total).
        out = ""

        for box in range(8):
            start = box * 6
            chunk = mixed[start:start + 6]

            # The S-box row is made from the first and last bit of the chunk,
            # and the column from the 4 middle bits.
            row = int(chunk[0] + chunk[5], 2)
            col = int(chunk[1:5], 2)

            number = DES_S_BOXES[box][row][col]
            out = out + format(number, "04b")

        # 3. Shuffle the 32 bits with the P table
        return permute(out, P_TABLE)

    def cryptBlock(self, block_bits, subkeys):
        # The same steps both encrypt and decrypt. The only difference is the
        # ORDER of the subkeys that is passed in.

        # Initial permutation, then split into two 32 bit halves
        bits = permute(block_bits, IP)
        left = bits[:32]
        right = bits[32:]

        # 16 Feistel rounds
        for subkey in subkeys:
            new_right = xorBits(left, self.f(right, subkey))
            left = right
            right = new_right

        # The halves are swapped at the end (right goes first), then the
        # final permutation (the inverse of IP) is applied.
        return permute(right + left, IP_inverse)

    def encryptBlock(self, hex_block):
        # hex digits -> bits, run the rounds, bits -> hex digits
        return bitsToHex(self.cryptBlock(hexToBits(hex_block), self.subkeys))

    def decryptBlock(self, hex_block):
        # The same steps with the 16 subkeys in the opposite order.
        # Build a new list by walking the subkeys from the last one to the first.
        backwards = []

        for i in range(len(self.subkeys) - 1, -1, -1):
            backwards.append(self.subkeys[i])

        return bitsToHex(self.cryptBlock(hexToBits(hex_block), backwards))

    def blocks(self, hex_string):
        # Cut the hex string into pieces of 16 digits (one 64 bit block each)
        pieces = []

        for start in range(0, len(hex_string), 16):
            pieces.append(hex_string[start:start + 16])

        return pieces
    ###########################################################################
    # End of the pieces
    ###########################################################################

    ###########################################################################
    # Encryption of DES
    ###########################################################################
    def encrypt(self):
        if not self.hasKey():
            print("ERROR: THE KEY MUST BE 16 HEX DIGITS")
            return

        if len(self.plaintext) == 0 or len(self.plaintext) % 16 != 0:
            print("ERROR: THE PLAINTEXT MUST BE A MULTIPLE OF 16 HEX DIGITS")
            return

        # Encrypt each block on its own and stick the results together
        result = ""

        for block in self.blocks(self.plaintext):
            result = result + self.encryptBlock(block)

        self.ciphertext = result
    ###########################################################################
    # End of DES encryption
    ###########################################################################

    ###########################################################################
    # Decryption of DES
    ###########################################################################
    def decrypt(self):
        if not self.hasKey():
            print("ERROR: THE KEY MUST BE 16 HEX DIGITS")
            return

        if len(self.ciphertext) == 0 or len(self.ciphertext) % 16 != 0:
            print("ERROR: THE CIPHERTEXT MUST BE A MULTIPLE OF 16 HEX DIGITS")
            return

        result = ""

        for block in self.blocks(self.ciphertext):
            result = result + self.decryptBlock(block)

        self.plaintext = result

        print(self.plaintext)
    ###########################################################################
    # End of DES decryption
    ###########################################################################

    ###########################################################################
    # Check against the given values: M, K and the verified output C_verify
    ###########################################################################
    def verify(self):
        check = DES(K)
        check.setText(M, 0)
        check.encrypt()

        matches = (check.ciphertext == C_verify)

        print(f"Message    M = {M}")
        print(f"Key        K = {K}")
        print(f"Encrypted      {check.ciphertext}")
        print(f"Verified   C = {C_verify}")

        if matches:
            print("MATCH")
        else:
            print("DOES NOT MATCH")

        return matches
    ###########################################################################
    # End of the check
    ###########################################################################