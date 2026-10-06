from MyLibrary import *
from MyLibrary.cryptomath import ALPHABET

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

    # ALPHA FUNCTIONS
    def setAlpha(self, value):
        self.a = value

    def getAlpha(self):
        return self.a

    # BETA FUNCTIONS
    def setBeta(self, value):
        self.b = value

    def getBeta(self):
        return self.b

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

    def decrypt(self):
        # This is the brute force option
        decrypted_text = ""
        count = 0

        for i in range(1, 25):
            # if calculateGCD(self.a * i, 26) == 1:
            if (self.a * i) % 26 == 1:
                # print(i)
                for letter in self.ciphertext:
                    temp_value = i * (ALPHABET[letter] - self.b) % 26

                    for key, value in ALPHABET.items():
                        if temp_value == value:
                            # print(key)
                            decrypted_text += key
                            count += 1

                            if count > 4:
                                decrypted_text += " "
                                count = 0

                print(decrypted_text)
            decrypted_text = ""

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
    def attackCipher(self, text, option):
        print("start attack")
