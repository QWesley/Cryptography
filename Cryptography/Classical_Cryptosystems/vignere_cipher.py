from MyLibrary import *
from MyLibrary.cryptomath import ALPHABET, findModInverse

class Vigenere:

    def __init__(self, key):
        # User defined values
        self.key = key

        # Empty values for the cipher to define
        self.plaintext = ""
        self.ciphertext = ""

    def encrypt(self):
        print("encrypt message")

    def decrypt(self):
        print("decrypt message")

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
    def attack(self, attk_type):
        print("attack cipher")
