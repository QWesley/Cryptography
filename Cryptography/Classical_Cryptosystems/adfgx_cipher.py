"""
Definition:
Let the key be k = (S, T) where
    S is a 5x5 Polybius square (the letters I and J share one cell)
    T is the transposition keyword, with m letters

Encryption: 1. Replace every letter of the message by its row and column labels
               (each one of A, D, F, G, X), so every letter becomes two letters.
            2. Write those letters in rows of m under the keyword T.
            3. Read the columns top to bottom, taking the columns in the
               alphabetical order of the keyword letters.

Decryption: 1. Cut the ciphertext into columns (their lengths follow from the message
               length and m) and put them back in keyword order.
            2. Read the rows left to right, then turn each pair of letters back into
               a letter with the square.

The square S is built from a keyword: the keyword's letters first, then the rest
of the alphabet. Every J is treated as I.
"""

from MyLibrary.cryptomath import sanitizeMessage

LABELS = "ADFGX"
SQUARE_LETTERS = "ABCDEFGHIKLMNOPQRSTUVWXYZ"

class ADFGX:
    def __init__(self, square_key="", transposition_key=""):
        # User defined values
        self.square_key = self.cleanKey(square_key)
        self.transposition_key = self.cleanKey(transposition_key)

        # Empty values for the cipher to define
        self.square = self.buildSquare(self.square_key)
        self.plaintext = ""
        self.ciphertext = ""

    ###########################################################################
    # Helpers for cleaning the text and the keys
    ###########################################################################
    def cleanKey(self, key):
        cleaned = sanitizeMessage(key)
        cleaned = cleaned.replace("J", "I")

        return cleaned

    def cleanPlaintext(self, message):
        cleaned = sanitizeMessage(message)
        cleaned = cleaned.replace("J", "I")

        return cleaned

    def cleanCiphertext(self, message):
        # Keep only the five cipher letters A D F G X
        cleaned = ""

        for ch in message.upper():
            if ch in LABELS:
                cleaned += ch

        return cleaned
    ###########################################################################
    # End of cleaning helpers
    ###########################################################################

    ###########################################################################
    # Helpers for setting the text (either cipher or plain)
    # Plaintext: letters only, uppercase, J becomes I. Ciphertext: A D F G X only.
    ###########################################################################
    def setPlaintext(self, message):
        self.plaintext = self.cleanPlaintext(message)

    def setCiphertext(self, message):
        self.ciphertext = self.cleanCiphertext(message)
    ###########################################################################
    # End set text helpers
    ###########################################################################

    ###########################################################################
    # Setting the text (cipher/plain) for the ADFGX cipher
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
    # Setters and getters for the keys
    ###########################################################################
    def setSquareKey(self, value):
        self.square_key = self.cleanKey(value)
        self.square = self.buildSquare(self.square_key)

    def getSquareKey(self):
        return self.square_key

    def setTranspositionKey(self, value):
        self.transposition_key = self.cleanKey(value)

    def getTranspositionKey(self):
        return self.transposition_key

    def getSquare(self):
        return self.square

    def buildSquare(self, keyword):
        # Keyword letters first (no repeats), then the rest of the alphabet
        letters = ""
        for ch in keyword + SQUARE_LETTERS:
            if ch not in letters:
                letters += ch

        # Cut the 25 letters into 5 rows of 5 letters each
        rows = []
        for row in range(5):
            start = row * 5
            end = start + 5
            rows.append(letters[start:end])

        return rows

    def printSquare(self):
        # Header line: the five column labels, two spaces apart
        header = "    "
        for i in range(len(LABELS)):
            header += LABELS[i]
            if i < len(LABELS) - 1:
                header += "  "

        print(header)

        # One line per row: the row label, then that row's letters
        for r in range(len(self.square)):
            line = LABELS[r] + "   "
            row = self.square[r]
            for c in range(len(row)):
                line += row[c]
                if c < len(row) - 1:
                    line += "  "

            print(line)
    ###########################################################################
    # End of setters and getters for the keys
    ###########################################################################

    ###########################################################################
    # Helpers for the square and the transposition
    ###########################################################################
    def letterToPair(self, letter):
        # Find the letter in the square; its row and column become two labels
        for r in range(len(self.square)):
            row = self.square[r]
            c = row.find(letter)

            # -1 is the signal for not being in the row
            if c != -1:
                return LABELS[r] + LABELS[c]

        return ""

    def pairToLetter(self, pair):
        # Reverse of letterToPair: two labels -> row and column -> letter
        row_index = LABELS.index(pair[0])
        col_index = LABELS.index(pair[1])

        return self.square[row_index][col_index]

    def columnOrder(self):
        # Column positions sorted by keyword letter; equal letters go left to right
        key = self.transposition_key

        # Pair each keyword letter with its position
        letter_positions = []
        for i in range(len(key)):
            letter_positions.append((key[i], i))

        # Sort by letter first, then by position
        letter_positions.sort()

        # Keep only the positions
        order = []
        for letter, position in letter_positions:
            order.append(position)

        return order

    def groupByFive(self, text):
        # Split text into chunks of 5 and put a space between chunks
        result = ""
        for i in range(0, len(text), 5):
            if result != "":
                result += " "
            result += text[i:i + 5]

        return result
    ###########################################################################
    # End of helpers
    ###########################################################################

    ###########################################################################
    # Encryption of ADFGX
    ###########################################################################
    def encrypt(self):
        if self.transposition_key == "":
            print("ERROR: NO TRANSPOSITION KEY SET")
            return

        # Step 1: every letter becomes two letters
        pairs = ""
        for ch in self.plaintext:
            pairs += self.letterToPair(ch)

        # Step 2: write the pairs in rows of m under the keyword.
        # Column i holds every m-th letter, starting at position i.
        m = len(self.transposition_key)

        columns = []
        for i in range(m):
            column = ""
            pos = i
            while pos < len(pairs):
                column += pairs[pos]
                pos += m
            columns.append(column)

        # Step 3: read the columns in keyword (alphabetical) order
        self.ciphertext = ""
        for i in self.columnOrder():
            self.ciphertext += columns[i]
    ###########################################################################
    # End of ADFGX encryption
    ###########################################################################

    ###########################################################################
    # Decryption of ADFGX
    ###########################################################################
    def decrypt(self):
        if self.transposition_key == "":
            print("ERROR: NO TRANSPOSITION KEY SET")
            return

        if len(self.ciphertext) % 2 != 0:
            print("ERROR: THE CIPHERTEXT MUST HAVE AN EVEN NUMBER OF LETTERS")
            return

        m = len(self.transposition_key)
        n = len(self.ciphertext)

        # complete rows, and letters left over
        full_rows, extra = divmod(n, m)

        # The first `extra` columns have one more letter than the rest
        lengths = []
        for i in range(m):
            if i < extra:
                lengths.append(full_rows + 1)
            else:
                lengths.append(full_rows)

        # Cut the ciphertext into columns, in keyword order
        columns = [""] * m
        pos = 0

        for i in self.columnOrder():
            columns[i] = self.ciphertext[pos:pos + lengths[i]]
            pos += lengths[i]

        # Read the rows back out, left to right, top to bottom
        pairs = ""
        for row in range(full_rows + 1):
            for col in columns:
                # shorter columns have no letter in the last row
                if row < len(col):
                    pairs += col[row]

        # Turn each pair of letters back into one plaintext letter
        plaintext = ""
        for i in range(0, len(pairs), 2):
            pair = pairs[i:i + 2]
            plaintext += self.pairToLetter(pair)

        self.plaintext = plaintext
        print(self.plaintext)
    ###########################################################################
    # End of ADFGX decryption
    ###########################################################################