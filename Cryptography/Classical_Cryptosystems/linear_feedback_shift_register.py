"""
Definition:
Let z_i, c_j in Z_2 and let m be the degree of the register

Keystream:  z_(i+m) congruent to sum_(j=0)^(m-1) (c_j * z_(i+j)) (mod 2)
Encryption: e_z(x_i) = y_i congruent to (x_i + z_i) (mod 2)
Decryption: d_z(y_i) = x_i congruent to (y_i + z_i) (mod 2)

with the key: k = (z_0, ..., z_(m-1)), the initial state of the register,
and the constants (c_0, ..., c_(m-1)) which say which cells are fed back.

Text is handled as 8-bit ASCII. The ciphertext is kept as a hex string.

READING GUIDE (for the comments in this file)
    * "bit" means the integer 0 or 1.
    * XOR (the ^ symbol) is addition mod 2:  0^0=0, 0^1=1, 1^0=1, 1^1=0.
    * AND (the & symbol) is multiplication mod 2: only 1&1 gives 1.
    * A list of bits like [1, 0, 1, 1] is how the register and keys are stored.
"""

from MyLibrary.cryptomath import ALPHABET_FREQ, calculateFrequency, sanitizeMessage


class LinearFeedbackShiftRegister:
    def __init__(self, coeffs=None, state=None):
        # User defined values (lists of 0/1, coeffs[j] = c_j, state[j] = z_j)
        # If the user gave nothing, start with an empty list.
        self.coeffs = []
        if coeffs:
            self.coeffs = list(coeffs)  # list(...) makes a copy of the list

        self.state = []
        if state:
            self.state = list(state)

        # Empty values for the cipher to define
        self.degree = len(self.coeffs)
        self.plaintext = ""
        self.ciphertext = ""

    ###########################################################################
    # Helpers for setting the text (either cipher or plain)
    # Plaintext: letters only, uppercase. Ciphertext: hex digits only.
    ###########################################################################
    def keepHexDigits(self, message):
        # Goes through the message one character at a time and keeps only
        # the characters that are valid hex digits (0-9 and A-F).
        hex_digits = "0123456789ABCDEF"
        cleaned = ""

        for ch in message.upper():
            if ch in hex_digits:
                cleaned = cleaned + ch

        return cleaned

    def setPlaintext(self, message):
        self.plaintext = sanitizeMessage(message)

    def setCiphertext(self, message):
        self.ciphertext = self.keepHexDigits(message)
    ###########################################################################
    # End set text helpers
    ###########################################################################

    ###########################################################################
    # Setting the text (cipher/plain) for the LFSR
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
    def setCoeffs(self, value):
        self.coeffs = list(value)
        self.degree = len(self.coeffs)

    def getCoeffs(self):
        return self.coeffs

    def setState(self, value):
        self.state = list(value)

    def getState(self):
        return self.state

    def getDegree(self):
        return self.degree

    def setKeyFromStrings(self, coeff_string, state_string):
        # Takes bit strings like "1011" and "0110". Returns True if the key is usable.
        # Turn each string into a list of ints, ignoring any character that is not 0 or 1.
        coeffs = []
        for ch in coeff_string:
            if ch == "0" or ch == "1":
                coeffs.append(int(ch))

        state = []
        for ch in state_string:
            if ch == "0" or ch == "1":
                state.append(int(ch))

        if len(coeffs) == 0 or len(coeffs) != len(state):
            return False

        self.setCoeffs(coeffs)
        self.setState(state)

        return self.hasKey()

    def hasKey(self):
        # A key needs coefficients, a state of the same length, and a state that
        # is not all zeros (an all zero register only ever outputs zeros).
        if len(self.coeffs) == 0:
            return False
        if len(self.coeffs) != len(self.state):
            return False

        for bit in self.state:
            if bit == 1:
                # found a 1, so the state is not all zeros
                return True

        return False
    ###########################################################################
    # End of setters and getters for the key
    ###########################################################################

    ###########################################################################
    # Bit conversion helpers
    ###########################################################################
    def textToBits(self, text):
        # Each character becomes 8 bits. Example: "A" -> 65 -> "01000001" -> [0,1,0,0,0,0,0,1]
        bits = []

        for ch in text:
            # character -> ASCII number
            number = ord(ch)
            # number -> 8 digit binary string
            eight_bit_string = format(number, "08b")

            for digit in eight_bit_string:
                # "0"/"1" -> 0/1
                bits.append(int(digit))

        return bits

    def bitsToText(self, bits):
        # Reverse of textToBits: every group of 8 bits becomes one character.
        # Any left over bits (fewer than 8 at the end) are ignored.
        chars = []
        start = 0

        while start + 8 <= len(bits):
            # Glue the 8 bits together into a string like "01000001"
            bit_string = ""

            for k in range(8):
                bit_string = bit_string + str(bits[start + k])

            # binary string -> number (base 2)
            value = int(bit_string, 2)

            # Only printable ASCII (32 to 126) is shown, anything else becomes "?"
            if value >= 32 and value < 127:
                chars.append(chr(value))
            else:
                chars.append("?")

            start = start + 8

        # Join the list of single characters into one string
        return "".join(chars)

    def bitsToHex(self, bits):
        # Every group of 4 bits becomes one hex digit (0-9, A-F).
        hex_string = ""
        start = 0

        while start + 4 <= len(bits):
            bit_string = ""

            for k in range(4):
                bit_string = bit_string + str(bits[start + k])

            # "1010" -> 10
            value = int(bit_string, 2)
            # 10 -> "A"
            hex_string = hex_string + format(value, "X")
            start = start + 4

        return hex_string

    def hexToBits(self, hex_string):
        # Every hex digit becomes 4 bits. Example: "A" -> 10 -> "1010" -> [1,0,1,0]
        bits = []
        for ch in hex_string:
            # base 16
            value = int(ch, 16)
            four_bit_string = format(value, "04b")

            for digit in four_bit_string:
                bits.append(int(digit))

        return bits

    def bitString(self, bits):
        # [1, 0, 1, 1] -> "1011"  (used for printing)
        result = ""

        for b in bits:
            result = result + str(b)

        return result
    ###########################################################################
    # End of bit conversion helpers
    ###########################################################################

    ###########################################################################
    # The register itself
    ###########################################################################
    def keystream(self, n, coeffs=None, state=None):
        """
        Produces n keystream bits.

        Each step of the register:
            1. The left-most cell reg[0] is the output bit.
            2. The new bit is c_0*z_0 + c_1*z_1 + ... (mod 2). We use AND for
               the multiply and XOR for the add.
            3. Everything shifts one cell to the left and the new bit is
               placed on the right end.
        """
        # If the caller did not give a key, use the one stored in the object
        if coeffs is None:
            coeffs = self.coeffs

        if state is None:
            state = self.state

        # make a copy so self.state is never changed
        reg = list(state)
        out = []

        for _ in range(n):
            # 1. Output the left-most bit
            out.append(reg[0])

            # 2. Work out the feedback bit
            new_bit = 0
            cells = min(len(coeffs), len(reg))

            for j in range(cells):
                new_bit = new_bit ^ (coeffs[j] & reg[j])

            # 3. Shift left: drop reg[0], keep reg[1..end], add new_bit at the end
            shifted = []

            for j in range(1, len(reg)):
                shifted.append(reg[j])

            shifted.append(new_bit)
            reg = shifted

        return out

    def xorBits(self, bits):
        # XOR the data bits with the keystream, one bit at a time.
        # The same function encrypts and decrypts (x XOR k XOR k = x).
        ks = self.keystream(len(bits))
        result = []

        for i in range(len(bits)):
            result.append(bits[i] ^ ks[i])

        return result
    ###########################################################################
    # End of the register
    ###########################################################################

    ###########################################################################
    # Helpers for attacking the LFSR
    ###########################################################################
    def numberToBits(self, number, length):
        # Turns a number into a list of `length` bits, lowest bit first.
        # Example: number=6, length=4 -> [0, 1, 1, 0]
        # Used so a loop that counts 0, 1, 2, 3... can try every possible key.
        bits = []

        for j in range(length):
            # shift right j places so bit j is the last bit
            moved = number >> j
            # & 1 keeps only that last bit
            bits.append(moved & 1)

        return bits

    def berlekampMassey(self, bits):
        """
        Finds the shortest LFSR that produces the bit sequence.
        Returns (L, C) where C = [1, C_1, ..., C_L] and s_n = sum C_i * s_(n-i).
        The sequence needs at least 2L bits for the answer to be trustworthy.

        Names used below:
            C     = the current guess at the feedback polynomial
            B     = a saved copy of C from the last time C had to change
            L     = the current register length
            shift = how many steps ago B was saved (B gets slid over by this much)
            d     = the "discrepancy": does the current guess predict bits[i]?
                    0 means yes, 1 means no and C must be fixed.
        """
        n = len(bits)

        # C and B start as the polynomial "1": [1, 0, 0, 0, ...]
        C = [0] * (n + 1)
        C[0] = 1
        B = [0] * (n + 1)
        B[0] = 1

        L = 0
        shift = 1

        for i in range(n):
            # Work out what the current register predicts, and compare to the real bit.
            d = bits[i]

            for j in range(1, L + 1):
                d = d ^ (C[j] & bits[i - j])

            if d == 0:
                # The guess was right
                shift = shift + 1

            elif 2 * L <= i:
                # The guess was wrong AND the register has to get longer, then save C
                old_C = list(C)

                # C = C + (B slid over by `shift` places), all mod 2
                for j in range(n + 1 - shift):
                    C[j + shift] = C[j + shift] ^ B[j]

                new_L = i + 1 - L
                B = old_C
                L = new_L
                shift = 1

            else:
                # The guess was wrong but the register is already long enough,
                # so just correct C.
                for j in range(n + 1 - shift):
                    C[j + shift] = C[j + shift] ^ B[j]

                shift = shift + 1

        # C has a lot of unused zeros at the end; keep only the first L+1 entries
        trimmed = []

        for j in range(L + 1):
            trimmed.append(C[j])

        return L, trimmed

    def rewind(self, coeffs, state, steps):
        # Runs the register backwards. Only possible when c_0 = 1.
        # Going forward:  new_bit = c_0*z_0 + c_1*z_1 + ... + c_(m-1)*z_(m-1)
        # and everything shifts left, so the old z_0 is lost off the left end.
        # Going backward we know the new bit (the right-most cell) and every
        # old cell except z_0, so we solve the equation for z_0. That only
        # works if c_0 = 1 (otherwise z_0 was multiplied by 0 and is lost).
        m = len(coeffs)
        reg = list(state)

        for _ in range(steps):
            # Start from the right-most cell
            previous = reg[m - 1]

            # Subtract (XOR) away every term except the c_0*z_0 term.
            # After the shift, old z_j sits in cell j-1.
            for j in range(1, m):
                previous = previous ^ (coeffs[j] & reg[j - 1])

            # Shift right: the recovered bit goes on the left, the right-most cell is dropped
            unshifted = [previous]

            for j in range(m - 1):
                unshifted.append(reg[j])

            reg = unshifted

        return reg

    def recoverFromKeystream(self, ks, offset=0):
        """Returns (coeffs, state_at_start, skip) or None. offset = where ks begins in the stream."""
        L, C = self.berlekampMassey(ks)

        if L == 0:
            print("The keystream is all zeros, so no register can be found.")
            return None

        if 2 * L > len(ks):
            print(f"WARNING: only {len(ks)} keystream bits for degree {L}; "
                  f"{2 * L} are needed to be sure.")

        # C is stored as [1, C_1, ..., C_L] where C_i multiplies the bit i steps back.
        # The register wants c_0..c_(m-1) where c_j multiplies cell j, and cell j
        # is (L - j) steps back, so the order is reversed: c_j = C_(L-j).
        coeffs = []

        for j in range(L):
            index = L - j
            if index < len(C):
                coeffs.append(C[index])
            else:
                coeffs.append(0)

        # The first L keystream bits are the register's starting contents.
        state = []

        for j in range(L):
            state.append(ks[j])

        if offset != 0:
            # The keystream we have does not start at the beginning of the message,
            # so run the register backwards to find the real starting state.
            if coeffs[0] == 0:
                print(f"WARNING: c_0 = 0, so the register cannot be run back {offset} bits. "
                      "Only the text from that position onward can be decrypted.")
                return coeffs, state, offset

            state = self.rewind(coeffs, state, offset)

        return coeffs, state, 0

    def applyKey(self, result):
        if not result:
            print("No key found.")
            return

        # result holds three things: the coefficients, the state, and how many bits to skip
        coeffs = result[0]
        state = result[1]
        skip = result[2]

        self.setCoeffs(coeffs)
        self.setState(state)
        print(f"Using coefficients c = {self.bitString(coeffs)} (degree {len(coeffs)})")
        print(f"Using initial state z = {self.bitString(state)}")
        if self.ciphertext:
            self.decrypt(skip_bits=skip)
            if not self.plaintext.isalpha():
                print("WARNING: the decrypted text has non-letters, so the key may be wrong or "
                      "incomplete (use more known text, or the register may have c_0 = 0).")

    def tryDecrypt(self, coeffs, state, cipher_bits):
        # Decrypt one guess; give up as soon as a byte is not a capital letter.
        # Returns the decrypted text, or None if the guess is wrong.
        # This is the same register step as keystream(), written inline here
        # because the attack calls it a huge number of times and has to be fast.
        reg = list(state)
        out = []

        # Go through the ciphertext 8 bits (one character) at a time
        start = 0

        while start + 8 <= len(cipher_bits):
            byte = 0

            for k in range(8):
                # Decrypt one bit: ciphertext bit XOR the register's output bit
                plain_bit = cipher_bits[start + k] ^ reg[0]

                # Build the number one bit at a time (like reading 1,0,1 as 101).
                # Multiplying by 2 moves the bits we have so far one place left.
                byte = byte * 2 + plain_bit

                # Step the register (same as in keystream)
                new_bit = 0
                cells = min(len(coeffs), len(reg))

                for j in range(cells):
                    new_bit = new_bit ^ (coeffs[j] & reg[j])

                shifted = []

                for j in range(1, len(reg)):
                    shifted.append(reg[j])

                shifted.append(new_bit)
                reg = shifted

            # ASCII 65 to 90 are the capital letters A to Z
            if byte < 65 or byte > 90:
                # Not a letter
                return None

            out.append(chr(byte))

            start = start + 8

        return "".join(out)

    def score(self, text):
        # Chi-squared style score: how far the letter frequencies in `text`
        # are from normal English. A LOWER score looks more like English.
        freq = calculateFrequency(text, verbose=False)
        total = 0

        for letter, expected in ALPHABET_FREQ.items():
            seen = freq.get(letter, 0)  # .get gives 0 if the letter never appeared
            total = total + (seen - expected) ** 2 / expected

        return total
    ###########################################################################
    # End of helpers
    ###########################################################################

    ###########################################################################
    # Encryption of the LFSR
    ###########################################################################
    def encrypt(self):
        if not self.hasKey():
            print("ERROR: NO KEY SET (need coefficients and a nonzero initial state of the same length)")
            return

        plain_bits = self.textToBits(self.plaintext)
        cipher_bits = self.xorBits(plain_bits)
        self.ciphertext = self.bitsToHex(cipher_bits)
    ###########################################################################
    # End of LFSR encryption
    ###########################################################################

    ###########################################################################
    # Decryption of the LFSR
    ###########################################################################
    def decrypt(self, skip_bits=0):
        if not self.hasKey():
            print("ERROR: NO KEY SET (need coefficients and a nonzero initial state of the same length)")
            return

        all_bits = self.hexToBits(self.ciphertext)

        # The register could only be run forward from skip_bits onward,
        # so throw away the bits before that.
        bits = []

        for i in range(skip_bits, len(all_bits)):
            bits.append(all_bits[i])

        self.plaintext = self.bitsToText(self.xorBits(bits))
        print(self.plaintext)
    ###########################################################################
    # End of LFSR decryption
    ###########################################################################
    """
        The attack method will let the user identify how to attack the cipher with
        the following options:
            1. CIPHERTEXT ONLY - TYPE: 0
                - Eve has only a copy of the ciphertext. She tries every register up to
                  a chosen degree and keeps the ones whose output is all capital letters,
                  smallest register first.
            2. KNOWN PLAINTEXT - TYPE: 1
                - Eve has a copy of the ciphertext and the correct corresponding
                  plaintext. Plaintext + ciphertext (mod 2) gives the keystream, and
                  2m keystream bits are enough to find the register (Berlekamp-Massey).
            3. CHOSEN PLAINTEXT - TYPE: 2
                - Eve gains temporary access to the encryption machine. She encrypts
                  a string of zero bits, and the output is the keystream.
            4. CHOSEN CIPHERTEXT - TYPE: 3
                - Eve obtains temporary access to the decryption machine. She decrypts
                  a string of zero bits, and the output is the keystream. (For a
                  stream cipher this is the same trick as the chosen plaintext attack.)
        """
    def attackCipher(self):
        # Prompt the user for which attack type they would like to use
        attk_type = input(
            "Input which attack method to be used: \n\t"
            "0 - CIPHERTEXT ONLY\n\t"
            "1 - KNOWN PLAINTEXT\n\t"
            "2 - CHOSEN PLAINTEXT\n\t"
            "3 - CHOSEN CIPHERTEXT\n"
        )

        # Type cast string to int for the input value from user.
        attk_type = int(attk_type)

        if attk_type == 0:
            ###################################################################
            # CIPHERTEXT ONLY: try every register and keep the ones that give
            # nothing but capital letters.
            ###################################################################
            if len(self.ciphertext) < 16:
                print("Ciphertext is too short to attack.")
                return 0

            # Ask for the biggest degree to try. Use 8 if the answer is blank
            # or not a positive number, and never go above 10.
            limit = input("Largest degree to try, 1 to 10 (Enter for 8): ").strip()
            max_m = 8

            if limit.isdigit() and int(limit) > 0:
                max_m = int(limit)
                if max_m > 10:
                    max_m = 10

            cipher_bits = self.hexToBits(self.ciphertext)

            # found maps  decrypted text -> (coeffs, state)
            # Different registers can give the same text; only the first
            # (smallest) one is kept.
            found = {}

            for m in range(1, max_m + 1):
                # A register of degree m has m coefficient bits, so there are
                # 2^m possible coefficient lists. (1 << m) is 2 to the power m.
                # We count 0, 1, 2, ... and turn each number into a list of bits.
                all_coeffs = []

                for cmask in range(1 << m):
                    all_coeffs.append(self.numberToBits(cmask, m))

                # Same for the starting state, but starting at 1 because an
                # all zero state is not allowed.
                all_states = []

                for smask in range(1, 1 << m):
                    all_states.append(self.numberToBits(smask, m))

                # Try every pairing of coefficients and starting state
                for coeffs in all_coeffs:
                    for state in all_states:
                        text = self.tryDecrypt(coeffs, state, cipher_bits)

                        if text is None:
                            continue  # not all capital letters, wrong guess

                        if text not in found:
                            found[text] = (coeffs, state)

            if len(found) == 0:
                print(f"No register up to degree {max_m} gives all capital letters.")
                return 0

            # Build a list of (degree, score, text) for every candidate.
            # A bigger register can copy a smaller one and change the first few
            # letters, so the smallest register is ranked first, then the letter score.
            ranked = []

            for text in found:
                coeffs = found[text][0]  # (coeffs, state)[0] is the coeffs
                ranked.append((len(coeffs), self.score(text), text))

            # Sorting a list of tuples compares the first item, and if those
            # tie it compares the second item, and so on. So this sorts by
            # degree, then by score, then by text.
            ranked.sort()

            print("Top candidates:")
            shown = min(5, len(ranked))
            for i in range(shown):
                m = ranked[i][0]
                sc = ranked[i][1]
                text = ranked[i][2]
                coeffs = found[text][0]
                state = found[text][1]

                # In the f-string, :2d pads a whole number to 2 characters wide,
                # and :.3f shows a decimal number with 3 digits after the point.
                print(f"degree={m:2d}, c={self.bitString(coeffs)}, z={self.bitString(state)}, "
                      f"score={sc:.3f}: {text[:60]}")

            # Use the best (first) candidate as the answer
            best_text = ranked[0][2]
            self.setCoeffs(found[best_text][0])
            self.setState(found[best_text][1])
            self.plaintext = best_text

            return 0

        elif attk_type == 1:
            ###################################################################
            # KNOWN PLAINTEXT: plaintext XOR ciphertext = keystream, then
            # Berlekamp-Massey turns the keystream into the register.
            ###################################################################
            known_plain = sanitizeMessage(input("Enter the known plaintext: "))
            known_cipher = self.keepHexDigits(input("Enter the matching ciphertext (hex): "))

            offset_text = input("Position (in letters) in the message where they start (Enter for 0): ").strip()
            offset = 0

            if offset_text.isdigit():
                offset = int(offset_text)

            plain_bits = self.textToBits(known_plain)
            cipher_bits = self.hexToBits(known_cipher)

            if len(plain_bits) != len(cipher_bits) or len(plain_bits) == 0:
                print("Plaintext and ciphertext must be the same (nonzero) length.")
                return 0

            # XOR each plaintext bit with the matching ciphertext bit
            ks = []

            for i in range(len(plain_bits)):
                ks.append(plain_bits[i] ^ cipher_bits[i])

            # offset is in letters and every letter is 8 bits, so multiply by 8
            self.applyKey(self.recoverFromKeystream(ks, offset * 8))

            return 0

        elif attk_type == 2:
            ###################################################################
            # CHOSEN PLAINTEXT: encrypt all zeros. 0 XOR keystream = keystream.
            ###################################################################
            if not self.hasKey():
                print("ERROR: set the secret key before a chosen text attack.")
                return 0

            length_text = input("How many zero bits should be encrypted? (Enter for 64): ").strip()
            length = 64

            if length_text.isdigit() and int(length_text) > 0:
                length = int(length_text)

            # Eve submits the zeros to the encryption machine (this object holds the secret key)
            zeros = [0] * length
            ks = self.xorBits(zeros)
            self.applyKey(self.recoverFromKeystream(ks))

            return 0

        elif attk_type == 3:
            ###################################################################
            # CHOSEN CIPHERTEXT: decrypting all zeros gives the keystream too,
            # since XOR is the same operation in both directions.
            ###################################################################
            if not self.hasKey():
                print("ERROR: set the secret key before a chosen text attack.")
                return 0

            length_text = input("How many zero bits should be decrypted? (Enter for 64): ").strip()
            length = 64

            if length_text.isdigit() and int(length_text) > 0:
                length = int(length_text)

            # Eve submits the zeros to the decryption machine (this object holds the secret key)
            zeros = [0] * length
            ks = self.xorBits(zeros)
            self.applyKey(self.recoverFromKeystream(ks))

            return 0

        else:
            return 0