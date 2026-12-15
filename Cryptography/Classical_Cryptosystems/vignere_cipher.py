"""
Vigenere cipher (step-by-step version)

Definition:
Let x, y, k in Z_26 and let m be the key length

Encryption: e_k(x_i) = y_i congruent to (x_i + k_(i mod m)) (mod 26)
Decryption: d_k(y_i) = x_i congruent to (y_i - k_(i mod m)) (mod 26)

with the key: k = (k_0, k_1, ..., k_(m-1)), a word made of m letters

In plain words:
    Every letter is turned into a number (A=0, B=1, ... Z=25).
    The key word is written over the message again and again, and each message
    letter is moved forward by the number of the key letter above it.

    Message:  W E L C O M E
    Key:      L E M O N L E      (the key LEMON repeats: L E M O N L E ...)
    Shift by: 11 4 12 14 13 11 4
    Result:   H I X Q B X I

    Going past Z wraps around to A. That wrap-around is the "mod 26" part.
"""

from MyLibrary.cryptomath import ALPHABET, ALPHABET_FREQ, calculateFrequency, sanitizeMessage

# ALPHABET turns a letter into a number:   {"A": 0, "B": 1, ... "Z": 25}
# NUM_TO_LETTER does the opposite:         {0: "A", 1: "B", ... 25: "Z"}
# We build it by walking through ALPHABET and flipping every pair around.
NUM_TO_LETTER = {}
for letter in ALPHABET:
    number = ALPHABET[letter]
    NUM_TO_LETTER[number] = letter

# The index of coincidence (IC) of normal English text is about 0.065.
# It is the sum of (frequency of each letter squared), using the English letter
# frequency table. Random text gives about 0.038. The attack below compares
# against this number to find the key length.
ENGLISH_IC = 0
for letter in ALPHABET_FREQ:
    frequency = ALPHABET_FREQ[letter]
    ENGLISH_IC = ENGLISH_IC + frequency ** 2

class Vigenere:
    def __init__(self, key=""):
        # User defined values
        # sanitizeMessage keeps only the letters and makes them capitals,
        # so the key "le-mon 1" becomes "LEMON".
        self.key = sanitizeMessage(key)

        # Empty values for the cipher to define
        self.key_length = len(self.key)
        self.plaintext = ""
        self.ciphertext = ""

    ###########################################################################
    # Helpers for setting the text (either cipher or plain)
    # Text is sanitized: letters only, uppercase
    ###########################################################################
    def setPlaintext(self, message):
        self.plaintext = sanitizeMessage(message)

    def setCiphertext(self, message):
        self.ciphertext = sanitizeMessage(message)
    ###########################################################################
    # End set text helpers
    ###########################################################################

    ###########################################################################
    # Setting the text (cipher/plain) for the vigenere cipher
    # cipher_type 0 means "this is plaintext", anything else means "ciphertext"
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
        self.key = sanitizeMessage(value)
        self.key_length = len(self.key)

    def getKey(self):
        return self.key

    def getKeyLength(self):
        return self.key_length
    ###########################################################################
    # End of setter and getter for key
    ###########################################################################

    ###########################################################################
    # Prompts so the user can type in their own key and text
    ###########################################################################
    def promptKey(self):
        self.setKey(input("Enter the key (letters only): "))

    def promptText(self, cipher_type):
        if cipher_type == 0:
            label = "plaintext"
        else:
            label = "ciphertext"

        self.setText(input("Enter the " + label + ": "), cipher_type)
    ###########################################################################
    # End of prompts
    ###########################################################################

    ###########################################################################
    # Helpers for attacking vigenere cipher
    ###########################################################################

    # Decrypt "text" with any key we like (it does not change self.key).
    # The attacks use this to try out guesses.
    def decryptWith(self, key, text):
        result = ""
        key_length = len(key)

        # Walk through the text one letter at a time. i is the position (0, 1, 2, ...)
        for i in range(len(text)):
            cipher_number = ALPHABET[text[i]]

            # i % key_length makes the key repeat: with a 5 letter key,
            # positions 0 1 2 3 4 5 6 use key letters 0 1 2 3 4 0 1
            key_letter = key[i % key_length]
            key_number = ALPHABET[key_letter]

            # Move backwards by the key number. "% 26" wraps below A back to Z.
            plain_number = (cipher_number - key_number) % 26
            result = result + NUM_TO_LETTER[plain_number]

        return result

    # Index of coincidence = the chance that two letters picked at random from
    # the text are the same letter. English text scores about 0.065.
    # Text that was shifted by ONE key letter keeps that score, but text shifted
    # by several different key letters mixes up and drops toward 0.038.
    def indexOfCoincidence(self, text):
        n = len(text)

        # With fewer than 2 letters there are no pairs to compare
        if n < 2:
            return 0.0

        total = 0
        for letter in ALPHABET:
            count = text.count(letter)
            # count * (count - 1) is the number of ordered pairs of this letter
            total = total + count * (count - 1)

        # Divide by the total number of ordered pairs of any letters
        return total / (n * (n - 1))

    # If the key has m letters, every m-th letter of the message was shifted by
    # the SAME key letter. Split the text into m "columns" so each column is
    # just a simple shift cipher.
    #
    # Example with m = 3 and the text ABCDEFGH:
    #     column 0 = A D G      (positions 0, 3, 6)
    #     column 1 = B E H      (positions 1, 4, 7)
    #     column 2 = C F        (positions 2, 5)
    def splitColumns(self, text, m):
        columns = []

        for start in range(m):
            column = ""
            position = start

            while position < len(text):
                column = column + text[position]
                position = position + m

            columns.append(column)

        return columns

    # Average IC of the columns for a guessed key length m.
    # When m is right, each column is one shift cipher, so the average is near 0.065.
    def averageIC(self, text, m):
        columns = self.splitColumns(text, m)
        total = 0

        for column in columns:
            total = total + self.indexOfCoincidence(column)

        return total / m

    # Try every key length from 1 up to max_len and remember each score.
    # Returns a dictionary like {1: 0.041, 2: 0.043, 3: 0.040, 4: 0.042, 5: 0.0706, ...}
    def lengthScores(self, text, max_len=20):
        # Do not try key lengths longer than half the text
        limit = len(text) // 2

        if max_len < limit:
            limit = max_len

        if limit < 1:
            limit = 1

        scores = {}
        for m in range(1, limit + 1):
            scores[m] = self.averageIC(text, m)

        return scores

    # Pick the most likely key length from the scores.
    # Multiples of the true length (10, 15, 20 when the key is 5 long) score
    # almost as well as the true length, so we pick the SMALLEST length that is
    # close to the best score ("close" = at least 90% of the best).
    def guessKeyLength(self, scores):
        # Step 1: find the best (highest) score
        best = None

        for m in scores:
            if best is None or scores[m] > best:
                best = scores[m]

        # Step 2: find the smallest length that scores at least 90% of the best
        cutoff = 0.9 * best
        smallest = None

        for m in scores:
            if scores[m] >= cutoff:
                if smallest is None or m < smallest:
                    smallest = m

        return smallest

    # Kasiski examination: look for three-letter groups that appear more than
    # once. The distance between two copies of a group is often a multiple of
    # the key length, so factors that divide many distances are good guesses.
    # Returns a list of (factor, how_many_times) sorted from most to least common.
    def kasiski(self, text, max_len=20, gram=3):
        # Step 1: remember every place each 3-letter group appears
        # positions["ABC"] = [4, 19, 40]  means "ABC" starts at those places
        positions = {}

        for i in range(len(text) - gram + 1):
            group = text[i:i + gram]

            if group not in positions:
                positions[group] = []

            positions[group].append(i)

        # Step 2: for every pair of copies of the same group, measure the distance
        # and count which factors (2 to max_len) divide it evenly.
        counts = {}
        for group in positions:
            spots = positions[group]

            for x in range(len(spots)):
                for y in range(x + 1, len(spots)):
                    distance = spots[y] - spots[x]
                    for factor in range(2, max_len + 1):
                        if distance % factor == 0:

                            if factor not in counts:
                                counts[factor] = 0

                            counts[factor] = counts[factor] + 1

        # Step 3: sort the results. Most common first; if two factors are tied,
        # the smaller factor goes first. (Repeatedly pick the best remaining one.)
        remaining = []
        for factor in counts:
            remaining.append((factor, counts[factor]))

        ordered = []
        while len(remaining) > 0:
            best_index = 0

            for k in range(1, len(remaining)):
                factor = remaining[k][0]
                count = remaining[k][1]
                best_factor = remaining[best_index][0]
                best_count = remaining[best_index][1]

                if count > best_count or (count == best_count and factor < best_factor):
                    best_index = k

            ordered.append(remaining[best_index])
            del remaining[best_index]

        return ordered

    # Solve ONE column (which is just a Caesar/shift cipher).
    # Try all 26 shifts and keep the one whose letter counts look most like English.
    # The score is a chi-squared style number: SMALLER means closer to English.
    def bestShift(self, column):
        best_score = None
        best_shift = 0

        for shift in range(26):
            # Pretend the key letter is this shift and decrypt the column
            guess = self.decryptWith(NUM_TO_LETTER[shift], column)
            freq = calculateFrequency(guess, verbose=False)

            # Compare each letter's frequency with how often English uses it
            score = 0
            for letter in ALPHABET_FREQ:
                expected = ALPHABET_FREQ[letter]
                seen = freq.get(letter, 0)    # 0 if the letter never appears
                score = score + (seen - expected) ** 2 / expected

            # Keep the lowest score seen so far
            if best_score is None or score < best_score:
                best_score = score
                best_shift = shift

        return best_shift

    # Build the whole key: solve every column and turn each best shift into a letter.
    def findKey(self, text, m):
        key = ""
        columns = self.splitColumns(text, m)

        for column in columns:
            shift = self.bestShift(column)
            key = key + NUM_TO_LETTER[shift]

        return key

    # "stream" is a list of numbers that is the key repeated (like 11 4 12 14 13 11 4 ...).
    # Find the shortest block that, repeated, gives the whole stream.
    # Returns (the block, True/False for "is it confirmed").
    # It is confirmed only when the block repeated at least twice, which is when
    # the stream is at least 2 * block length long.
    def smallestRepeat(self, stream):
        n = len(stream)
        if n == 0:
            return [], False

        # Try block lengths 1, 2, 3, ... until the stream matches itself
        # when shifted by that many places.
        for m in range(1, n + 1):
            matches = True
            for i in range(n - m):
                if stream[i] != stream[i + m]:
                    matches = False
                    break
            if matches:
                return stream[:m], n >= 2 * m

    # Turn the stream of key numbers into key letters.
    # "offset" is where in the message the known text started. If the known text
    # began at position 7, the stream starts part-way through the key, so we
    # rotate it back to the start of the key.
    def keyFromStream(self, stream, offset=0):
        unit, confirmed = self.smallestRepeat(stream)
        m = len(unit)
        if m == 0:
            return ""

        key = ""
        for j in range(m):
            number = unit[(j - offset) % m]
            key = key + NUM_TO_LETTER[number]

        if not confirmed:
            print("WARNING: the key never repeated in " + str(len(stream)) +
                  " letters, so it may be longer than " + str(m) + ".")

        return key

    # Use the key we found: save it, show it, and decrypt the ciphertext with it.
    def applyKey(self, key):
        if not key:
            print("No key found.")
            return

        self.setKey(key)
        print(f"Using key = {self.key} (length {self.key_length})")

        if self.ciphertext:
            self.decrypt()
    ###########################################################################
    # End of helpers
    ###########################################################################

    ###########################################################################
    # Encryption of vigenere
    ###########################################################################
    def encrypt(self):
        if not self.key:
            print("ERROR: NO KEY SET")
            return

        self.ciphertext = ""
        for i in range(len(self.plaintext)):
            letter = self.plaintext[i]

            # Pick the key letter for this position (the key repeats)
            key_letter = self.key[i % self.key_length]
            shift = ALPHABET[key_letter]

            # Move forward by the shift. "% 26" wraps past Z back to A.
            cipher_number = (ALPHABET[letter] + shift) % 26
            self.ciphertext = self.ciphertext + NUM_TO_LETTER[cipher_number]
    ###########################################################################
    # End of Vigenere encryption
    ###########################################################################

    ###########################################################################
    # Decryption of vigenere
    ###########################################################################
    def decrypt(self):
        if not self.key:
            print("ERROR: NO KEY SET")
            return

        self.plaintext = self.decryptWith(self.key, self.ciphertext)
        print(self.plaintext)
    ###########################################################################
    # End of Vigenere decryption
    ###########################################################################

    # The attack method will let the user identify how to attack the cipher with
    # the following options:
    #     1. CIPHERTEXT ONLY - TYPE: 0
    #         - Eve has only a copy of the ciphertext. She finds the key length,
    #           then solves one shift cipher for every letter of the key.
    #     2. KNOWN PLAINTEXT - TYPE: 1
    #         - Eve has a copy of the ciphertext and the correct corresponding
    #           plaintext. Ciphertext - plaintext gives the repeating key.
    #     3. CHOSEN PLAINTEXT - TYPE: 2
    #         - Eve gains temporary access to the encryption machine. She encrypts
    #           a string of A's, and the output is the key repeated.
    #     4. CHOSEN CIPHERTEXT - TYPE: 3
    #         - Eve obtains temporary access to the decryption machine. She decrypts
    #           a string of A's, and the output is the negative of the key repeated.
    def attackCipher(self, max_len=20):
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

        ###########################################################################
        # Attack 0: CIPHERTEXT ONLY  (Eve has nothing but the ciphertext)
        ###########################################################################
        if attk_type == 0:
            if len(self.ciphertext) < 4:
                print("Ciphertext is too short to attack.")
                return 0

            # Step 1: score every possible key length using the index of coincidence
            scores = self.lengthScores(self.ciphertext, max_len)

            # Step 2: show the 5 best lengths (highest IC first).
            # We pick the best one, print it, take it out of the running, and repeat.
            print("Top 5 key lengths by index of coincidence (English is about 0.065):")
            already_shown = []

            for round_number in range(5):
                best_m = None

                for m in scores:
                    if m in already_shown:
                        continue
                    if best_m is None or scores[m] > scores[best_m]:
                        best_m = m

                if best_m is None:
                    break    # fewer than 5 lengths were tried

                already_shown.append(best_m)

                # {best_m:2d} = pad to 2 characters wide, {...:.4f} = 4 decimal places
                print(f"  length {best_m:2d}: IC = {scores[best_m]:.4f}")

            # Step 3: Kasiski examination gives a second opinion on the key length
            kasiski = self.kasiski(self.ciphertext, max_len)

            if kasiski:
                # Build text like "5 (23x), 2 (16x), 10 (15x)" from the 5 most common factors
                summary = ""
                how_many = len(kasiski)

                if how_many > 5:
                    how_many = 5

                for k in range(how_many):
                    if k > 0:
                        summary = summary + ", "

                    summary = summary + str(kasiski[k][0]) + " (" + str(kasiski[k][1]) + "x)"

                print("Kasiski: most common factors of repeat distances:", summary)

            # Step 4: suggest a key length and let the user accept or change it
            guess = self.guessKeyLength(scores)
            choice = input("Suggested key length is " + str(guess) + ". "
                           "Press Enter to accept, or type a different length: ").strip()

            if choice.isdigit() and int(choice) > 0:
                m = int(choice)
            else:
                m = guess

            # Step 5: solve one shift cipher per key letter, then decrypt with the result
            self.applyKey(self.findKey(self.ciphertext, m))

            return 0
        ###########################################################################
        # Attack 1: KNOWN PLAINTEXT  (Eve knows some plaintext and its ciphertext)
        ###########################################################################
        elif attk_type == 1:
            known_plain = sanitizeMessage(input("Enter the known plaintext: "))
            known_cipher = sanitizeMessage(input("Enter the matching ciphertext: "))
            offset = input("Position in the message where they start (Enter for 0): ").strip()

            if offset.isdigit():
                offset = int(offset)
            else:
                offset = 0

            # The two pieces have to line up letter for letter
            if len(known_plain) != len(known_cipher) or not known_plain:
                print("Plaintext and ciphertext must be the same (nonzero) length.")
                return 0

            # Ciphertext minus plaintext = the key number used at each position.
            # Example: plaintext W (22), ciphertext H (7)  ->  (7 - 22) % 26 = 11 = L
            stream = []
            for i in range(len(known_plain)):
                plain_number = ALPHABET[known_plain[i]]
                cipher_number = ALPHABET[known_cipher[i]]
                stream.append((cipher_number - plain_number) % 26)

            self.applyKey(self.keyFromStream(stream, offset))

            return 0
        ###########################################################################
        # Attack 2: CHOSEN PLAINTEXT  (Eve can use the encryption machine)
        ###########################################################################
        elif attk_type == 2:
            if not self.key:
                print("ERROR: set the secret key before a chosen text attack.")
                return 0

            length = input("How many A's should be encrypted? (Enter for 40): ").strip()

            if length.isdigit() and int(length) > 0:
                length = int(length)
            else:
                length = 40

            # Eve submits the plaintext to the encryption machine (this object holds the secret key)
            # First put the real texts aside so we can put them back afterwards.
            saved_plain = self.plaintext
            saved_cipher = self.ciphertext

            # A is number 0, so adding the key to A leaves just the key.
            # Encrypting "AAAAAAAA..." therefore prints the key itself, repeated.
            self.setPlaintext("A" * length)
            self.encrypt()
            stream = []
            for letter in self.ciphertext:
                stream.append(ALPHABET[letter])

            # Put the real texts back
            self.plaintext = saved_plain
            self.ciphertext = saved_cipher

            self.applyKey(self.keyFromStream(stream))
            return 0

        ###########################################################################
        # Attack 3: CHOSEN CIPHERTEXT  (Eve can use the decryption machine)
        ###########################################################################
        elif attk_type == 3:
            if not self.key:
                print("ERROR: set the secret key before a chosen text attack.")
                return 0

            length = input("How many A's should be decrypted? (Enter for 40): ").strip()

            if length.isdigit() and int(length) > 0:
                length = int(length)
            else:
                length = 40

            # Eve submits the ciphertext to the decryption machine (this object holds the secret key)
            # First put the real texts aside so we can put them back afterwards.
            saved_plain = self.plaintext
            saved_cipher = self.ciphertext

            # Decrypting "AAAA..." gives (0 - key) = the NEGATIVE of the key, repeated.
            # decrypt() prints that text and stores it in self.plaintext.
            self.setCiphertext("A" * length)
            self.decrypt()

            # Flip the sign of each number to turn "negative key" back into the key.
            # Example: key letter L = 11, the machine returned (0 - 11) % 26 = 15 (P),
            # and (-15) % 26 = 11 gives us L again.
            stream = []
            for letter in self.plaintext:
                stream.append((-ALPHABET[letter]) % 26)

            # Put the real texts back
            self.plaintext = saved_plain
            self.ciphertext = saved_cipher

            self.applyKey(self.keyFromStream(stream))
            return 0
        else:
            return 0