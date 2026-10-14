from fontTools.misc.eexec import encrypt
from sympy import print_tree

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
        else:
            print("ERROR: GCD != 1")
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

                return 0
            case 1:
                plaintext_list = ""
                ciphertext_list = ""
                known_pairs = []

                print("Input the known plaintext followed by the corresponding ciphertext: \n\t"
                      "- When you are finished, input '0' during the input of the plaintext\n\t"
                      "- Input is not case-sensitive\n")

                while True:
                    known_plaintext = input("Enter Plaintext Character: ")

                    if known_plaintext == '0':
                        break

                    known_ciphertext = input("Enter Ciphertext Character: ")

                    known_pairs.append([ALPHABET[known_plaintext.upper()], ALPHABET[known_ciphertext.upper()]])

                ## ##
                ## Now we can just decrypt with the know pair values
                ## ##

                return 0
            case 2:
                """
                Recommended from the textbook, we will choose the letters 'A' and 'B' as 
                the chosen plaintext.

                For the purposes of this function, there will be a prompt that asks the user 
                if they would like to use the book recommendation, or if they would like to 
                choose their own chosen plaintext.
                """

                # chosen_plaintext = input(
                print(
                    "Choose two letters you would like as your plaintext: \n\t"
                    "- If you would like to use the textbook options, type '0'\n\t"
                    "-Not case sensitive\n"
                )
                chosen_plaintext = []

                while True:
                    user_plaintext = input()

                    if user_plaintext == '0':
                        break

                    chosen_plaintext.append(user_plaintext.upper())

                if len(chosen_plaintext) < 1:
                    chosen_plaintext.append("A")
                    chosen_plaintext.append("B")

                self.plaintext = chosen_plaintext
                self.encrypt()

                known_pairs = []

                for i in range(len(self.plaintext)):
                    known_pairs.append([ALPHABET[self.plaintext[i].upper()], ALPHABET[self.ciphertext[i].upper()]])

                ## ##
                ## Now we can just decrypt with the know pair values
                ## ##

                return 0
            case 3:
                """
                Recommended from the textbook, we will choose the letters 'A' and 'B' as 
                the chosen ciphertext. 
                
                For the purposes of this function, there will be a prompt that asks the user 
                if they would like to use the book recommendation, or if they would like to 
                choose their own chosen ciphertext.
                """

                chosen_ciphertext = input(
                    "Choose two letters you would like as your ciphertext: \n\t- If you would like to use the textbook options, type '0'\n"
                    "\t-Enter your input in the following format 'letter, letter', not case sensitive\n")

                print(chosen_ciphertext)

                if chosen_ciphertext == '0':
                    print("Using recommendations: A and B")

                ## ##
                ## Now we can just decrypt with the know pair values
                ## ##

                return 0
            case _:
                return 0