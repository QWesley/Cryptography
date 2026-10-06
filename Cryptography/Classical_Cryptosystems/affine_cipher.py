from MyLibrary import *
from MyLibrary.cryptomath import ALPHABET, findModInverse

"""
Definition:
Let x, y, a, b in Z_26

Encryption: e_k(x) = y congruent to (a * x) + b (mod 26)
Decryption: d_k(y) = x congruent to (a^-1 * (y - b)) (mod 26)

with the key: k = (a, b), which has the restriction: gcd(a, 26) = 1
"""
class Affine:
    # The BETA value is not really needed for this initialization.
    # The only reason it will be included as an option will be for
    # later implementation to create an overall cipher class that
    # will be the main class structure with the specific ciphers
    # inheriting
    def __init__(self, alpha, beta):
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
    def setText(self, message, type):
        if type == 0:
            setPlaintext(message)
        else:
            setCiphertext(message)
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
    # Encryption of affine
    ###########################################################################
    def encrypt(self):
        if calcGCD(self.a, 26) == 1:
            for letter in self.plaintext:
                temp_value = (ALPHABET[letter] * self.a) + self.b
                temp_value = temp_value % 26

                for key, value in ALPHABET.items():
                    if temp_value == value:
                        self.ciphertext += key

            # print(self.ciphertext)
        else:
            print("GCD NOT EQUAL TO ONE")

    ###########################################################################
    # End of Affine encryption
    ###########################################################################

    ###########################################################################
    # Decryption of affine
    ###########################################################################
    def decrypt(self):
        decoded_message = []

        gcd, x, y = extendedGCD(self.a, self.b)
        self.setPlaintext("")

        if gcd == 1:
            for i in self.ciphertext:
                holder = ALPHABET[i]
                a_inverse = findModInverse(self.a, 26)

                decoded_message.append((a_inverse * (holder - self.b)) % 26)
        for i in decoded_message:
            for key, value in ALPHABET.items():
                if i == value:
                    self.plaintext += key

        print(self.plaintext)
    ###########################################################################
    # End of Affine decryption
    ###########################################################################

    # Attack Option: Integer value in range 0-3 that indicates which the
    # following attacks will be used to decrypt the AFFINE cipher:
    #     0: CIPHERTEXT ONLY
    #     1: KNOWN PLAINTEXT
    #     2: CHOSEN PLAINTEXT
    #     3: CHOSEN CIPHERTEXT
    # The return value should be the whole message in string format in
    # this ordering
    #     (letter)(letter)(letter)(letter)(letter)(space)(restart sequence)
    #     WELCO METOC RYPTO GRAPHY
    def attackCipher(self):
        print("start attack")
