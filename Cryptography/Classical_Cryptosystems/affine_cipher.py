"""
Definition:
Let x, y, a, b in Z_26

Encryption: e_k(x) = y congruent to (a * x) + b (mod 26)
Decryption: d_k(y) = x congruent to (a^-1 * (y - b)) (mod 26)

with the key: k = (a, b), which has the restriction: gcd(a, 26) = 1
"""

from MyLibrary.cryptomath import findModInverse, ALPHABET, calculateFrequency, ALPHABET_FREQ, calcGCD

VALID_A = [a for a in range(1, 26) if calcGCD(a, 26) == 1]

class Affine:
    def __init__(self, alpha=0, beta=0):
        # User defined values
        self.a = alpha
        self.b = beta

        # Empty values for the cipher to define
        self.history = []
        self.plaintext = ""
        self.ciphertext = ""
        self.gcd = 0
        self.a_inverse = 0

    # SET THE GCD
    def setGCD(self, value):
        self.gcd = value

    # PRINT THE GCD
    def printGCD(self):
        print(self.gcd)

    ###########################################################################
    # Helpers for setting the text (either cipher or plain)
    ###########################################################################
    def setPlaintext(self, message):
        self.plaintext = message

    def setCiphertext(self, message):
        self.ciphertext = message
    ###########################################################################
    # End set text helpers
    ###########################################################################

    ###########################################################################
    # Setting the text (cipher/plain) for the affine cipher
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
    # Setter and getter for the alpha variable
    ###########################################################################
    def setAlpha(self, value):
        self.a = value

    def getAlpha(self):
        return self.a
    ###########################################################################
    # End of setter and getter for alpha
    ###########################################################################

    ###########################################################################
    # Setter and getter for the beta variable
    ###########################################################################
    def setBeta(self, value):
        self.b = value

    def getBeta(self):
        return self.b
    ###########################################################################
    # End of setter and getter for beta
    ###########################################################################

    ###########################################################################
    # Helpers for attacking affine cipher
    ###########################################################################
    def decryptWith(self, a, b, text):
        # Only exists if gcd == 1, finding the modular multiplicative inverse
        inv = findModInverse(a, 26)

        # Build reverse lookup table
        num_to_letter = {}
        for letter, number in ALPHABET.items():
            num_to_letter[number] = letter

        # Decrypt one character at a time
        decrypted_chars = []
        for c in text:
            y = ALPHABET[c]
            x = (inv * (y - b)) % 26
            decrypted_chars.append(num_to_letter[x])

        # Return the list of characters back into a single string
        return "".join(decrypted_chars)

    def solveKey(self, pairs):
        # Brute force for affine cipher
        valid_keys = []

        # Try every allowed multipler. VALID_A should hold only values of a that are
        # coprime with 26
        for a in VALID_A:
            # Try every possible shift from 0 to 25
            for b in range(26):
                # Assume this pair works until a pair proves it does not
                key_works = True

                for p, c in pairs:
                    # Encrypt the plaintext number with this candidate key and compare
                    # to known ciphertext number
                    if (a * p * b) % 26 != c:
                        key_works = False
                        break

                # Keep the valid pairs
                if key_works:
                    valid_keys.append((a, b))

        return valid_keys

    def applyKey(self, candidates):
        # Catch for if nothing is in candidiates
        if len(candidates) == 0:
            print("No valid key matches those pairs.")
            return

        for candidate in candidates:
            a = candidate[0]
            b = candidate[1]
            print("Candidate key: a = " + str(a) + ", b = " + str(b))

        # First candidate
        self.a, self.b = candidates[0]

        # Get the inverse of a mod 26, needed for decryption
        self.a_inverse = findModInverse(self.a, 26)

        print(f"Using a = {self.a}, b = {self.b}, a^-1 = {self.a_inverse}")

        # Decrypt if the ciphertext has been loaded
        if self.ciphertext:
            self.decrypt()
    ###########################################################################
    # End of helpers
    ###########################################################################

    ###########################################################################
    # Encryption of affine
    ###########################################################################
    def encrypt(self):
        # Key is only valid under this condition
        if calcGCD(self.a, 26) != 1:
            print("GCD NOT EQUAL TO ONE")
            return

        self.ciphertext = ""

        # Reverse look up table, much easier than previously coded to use in one line
        num_to_letter = {v: k for k, v in ALPHABET.items()}

        # Put everything into the ciphertext in the right ordering
        for letter in self.plaintext:
            self.ciphertext += num_to_letter[(ALPHABET[letter] * self.a + self.b) % 26]
    ###########################################################################
    # End of Affine encryption
    ###########################################################################

    ###########################################################################
    # Decryption of affine
    ###########################################################################
    def decrypt(self):
        # Valid under this condition
        if calcGCD(self.a, 26) != 1:
            print("ERROR: GCD != 1")
            return

        # Calulate the invsere of a
        self.a_inverse = findModInverse(self.a, 26)

        # Same reverse lookup table
        num_to_letter = {v: k for k, v in ALPHABET.items()}

        decrypted_chars = []
        for c in self.ciphertext:
            y = ALPHABET[c]
            x = (self.a_inverse * (y - self.b)) % 26

            decrypted_chars.append(num_to_letter[x])

        # Output the decrypted message
        print(self.plaintext)
    ###########################################################################
    # End of Affine decryption
    ###########################################################################
    """
        The attack method will let the user identify how to attack the cipher with 
        the following options:
            1. CIPHERTEXT ONLY - TYPE: 0
                - Eve has only a copy of the ciphertext.
            2. KNOWN PLAINTEXT - TYPE: 1
                - Eve has a copy of the ciphertext and the correct corresponding 
                  plaintext.
            3. CHOSEN PLAINTEXT - TYPE: 2
                - Eve gains temporary access to the encryption machine. She cannot 
                  open it to find the key; however, she can encrypt a large number 
                  of suitably chosen plaintexts and try to use the resulting ciphertexts 
                  to deduce the key.
            4. CHOSEN CIPHERTEXT - TYPE: 3
                - Eve obtains temporary access to the decryption machine, uses it to 
                  decrypt several strings of symbols, and tries to use the results to 
                  deduce the key
                  
        The return value should be the whole message in string format in
        this ordering
            (letter)(letter)(letter)(letter)(letter)(space)(restart sequence)
            WELCO METOC RYPTO GRAPHY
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
        
        match attk_type:
            # Default will be running a ciphertext only attack
            case 0:
                """
                There are two different ways to approach this method:
                    1. brute force (12 * 26 = 312 different options)
                    2. using the extended euclidean algorithm
                """
                ranked = []
                for a in VALID_A:
                    for b in range(26):
                        # Decrypt with this candidate key and count letter frequencies
                        guess = self.decryptWith(a, b, self.ciphertext)
                        freq = calculateFrequency(guess, verbose=False)

                        # Chi-squared score: how far the guess's letter frequencies
                        # are from normal English. Lower score = more English-like.
                        score = 0
                        for ch, exp in ALPHABET_FREQ.items():
                            observed = freq.get(ch, 0)  # 0 if the letter never appears
                            score += (observed - exp) ** 2 / exp

                        ranked.append((score, a, b, guess))

                # Tuples sort by their first element, so the lowest score ends up first
                ranked.sort()

                print("Top 5 candidates:")

                # ranked[:5] is a slice: just the first five entries.
                # Each tuple is unpacked into four named variables.
                for score, a, b, guess in ranked[:5]:
                    # In the f-string, :2d pads an int to width 2,
                    # :.3f shows 3 decimals, and guess[:60] is the first 60 characters
                    print(f"a={a:2d}, b={b:2d}, score={score:.3f}: {guess[:60]}")

                # Take the best (lowest-score) candidate and make it the active key.
                # Index 0 is the score, which we don't need.
                best = ranked[0]
                self.a = best[1]
                self.b = best[2]
                best_guess = best[3]

                self.a_inverse = findModInverse(self.a, 26)
                self.plaintext = best_guess

                return 0
            case 1:
                known_pairs = []
                print("Enter known plaintext/ciphertext letters. Enter '0' as plaintext to finish.")

                while True:
                    p = input("Enter Plaintext Character: ")

                    if p == '0':
                        break

                    c = input("Enter Ciphertext Character: ")
                    known_pairs.append((ALPHABET[p.upper()], ALPHABET[c.upper()]))

                self.applyKey(self.solveKey(known_pairs))

                return 0
            case 2:
                if calcGCD(self.a, 26) != 1:
                    print("ERROR: set the secret key (a, b) before a chosen text attack.")
                    return 0

                # Read input, uppercase it, and split on whitespace into a list
                choice = input("Type '0' to use A and B, or enter two letters (e.g. 'C D'): ")
                choice = choice.upper()
                choice = choice.split()

                # Fall back to A and B unless we got exactly two valid letters
                use_default = False

                if len(choice) != 2:
                    use_default = True
                else:
                    for c in choice:
                        if c not in ALPHABET:
                            use_default = True

                if use_default:
                    chosen = ["A", "B"]
                else:
                    chosen = choice

                # Eve submits the plaintext to the encryption machine
                # Save the object's current text so we can restore it afterward
                saved_plain = self.plaintext
                saved_cipher = self.ciphertext

                self.setPlaintext("".join(chosen))
                self.encrypt()

                # Pair up each plaintext letter with its ciphertext letter (by position)
                # and convert both to numbers
                known_pairs = []
                for i in range(len(self.plaintext)):
                    p = self.plaintext[i]
                    c = self.ciphertext[i]
                    known_pairs.append((ALPHABET[p], ALPHABET[c]))

                # Put the original text back
                self.plaintext = saved_plain
                self.ciphertext = saved_cipher

                self.applyKey(self.solveKey(known_pairs))
                return 0
            case 3:
                if calcGCD(self.a, 26) != 1:
                    print("ERROR: set the secret key (a, b) before a chosen text attack.")
                    return 0

                # Same input handling as case 2
                choice = input("Type '0' to use A and B, or enter two letters (e.g. 'C D'): ")
                choice = choice.upper()
                choice = choice.split()

                use_default = False
                if len(choice) != 2:
                    use_default = True
                else:
                    for c in choice:
                        if c not in ALPHABET:
                            use_default = True

                if use_default:
                    chosen = ["A", "B"]
                else:
                    chosen = choice

                # Eve submits the ciphertext to the decryption machine (this object holds the secret key)
                saved_plain = self.plaintext
                saved_cipher = self.ciphertext

                self.setCiphertext("".join(chosen))
                self.decrypt()  # sets self.plaintext

                known_pairs = []
                for i in range(len(self.plaintext)):
                    p = self.plaintext[i]
                    c = self.ciphertext[i]
                    known_pairs.append((ALPHABET[p], ALPHABET[c]))

                self.plaintext = saved_plain
                self.ciphertext = saved_cipher

                self.applyKey(self.solveKey(known_pairs))
                return 0
            case _:
                return 0