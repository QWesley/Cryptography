from Basic_Number_Theory.Header import alphabet_values, calculateGCD


class Affine:
    # The BETA value is not really needed for this initialization.
    # The only reason it will be included as an option will be for
    # later implementation to create an overall cipher class that
    # will be the main class structure with the specific ciphers
    # inheriting
    def __init__(self, alpha, beta = 26):
        self.a = alpha
        self.a_inverse = 0
        self.b = beta
        self.history = []
        self.plaintext = ""
        self.ciphertext = ""
        self.gcd = 0

    # PRINT THE HISTORY OF GCD EUCLIDEAN ALGORITHM
    def printHistory(self):
        print(self.history)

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
        if calculateGCD(self.a, self.b) == 1:
            for letter in self.plaintext:
                temp_value = (alphabet_values[letter] * self.a) + self.b
                temp_value = temp_value % 26

                for key, value in alphabet_values.items():
                    if temp_value == value:
                        self.ciphertext += key

            print(self.ciphertext)
        else:
            print("GCD NOT EQUAL TO ONE")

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
    def decrypt(self, attack_option):
        # This is the brute force option
        decrypted_text = ""
        count = 0

        for i in range(1, 25):
            # if calculateGCD(self.a * i, 26) == 1:
            if (self.a * i) % 26 == 1:
                print(i)
                for letter in self.ciphertext:
                    temp_value = i * (alphabet_values[letter] - self.b) % 26

                    for key, value in alphabet_values.items():
                        if temp_value == value:
                            # print(key)
                            decrypted_text += key
                            count += 1

                            if count > 4:
                                decrypted_text += " "
                                count = 0

                print(decrypted_text)
            decrypted_text = ""