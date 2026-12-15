"""
Definition:
Let x_i, y_i, p_i in Z_2 (the bits of the message, ciphertext and pad)

Encryption: e_p(x_i) = y_i congruent to (x_i + p_i) (mod 2)
Decryption: d_p(y_i) = x_i congruent to (y_i + p_i) (mod 2)

with the key: the pad p = (p_0, p_1, ..., p_(n-1)), which must be at least as long
as the message and must never be used twice.

The pad can come from:
    1. Random bits - a true one-time pad (perfect secrecy)
    2. An LinearFeedbackShiftRegister - a pseudo random pad (only as strong as the register)

Text is handled as 8-bit ASCII. The ciphertext and the pad are kept as hex strings.
"""

import secrets

from Cryptography.Classical_Cryptosystems.linear_feedback_shift_register import *
from MyLibrary.cryptomath import sanitizeMessage

class OneTimePad:
    def __init__(self, pad=None):
        # User defined values
        # Copy the given bits into our own list, so changing the caller's list
        # later does not change our pad. No pad given means an empty pad.
        self.pad = []

        if pad is not None:
            for bit in pad:
                self.pad.append(bit)

        # Empty values for the cipher to define
        self.plaintext = ""
        self.ciphertext = ""
        self.pad_source = ""

        # The LinearFeedbackShiftRegister class does the bit conversions and the register work
        self.helper = LinearFeedbackShiftRegister()

    ###########################################################################
    # Helpers for setting the text (either cipher or plain)
    # Plaintext: letters only, uppercase. Ciphertext: hex digits only.
    ###########################################################################
    def setPlaintext(self, message):
        self.plaintext = sanitizeMessage(message)

    def setCiphertext(self, message):
        self.ciphertext = self.cleanHex(message)
    ###########################################################################
    # End set text helpers
    ###########################################################################

    ###########################################################################
    # Setting the text (cipher/plain) for the one time pad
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
    # Setters and getters for the pad
    ###########################################################################
    def setPad(self, bits):
        # Copy the bits into a fresh list
        self.pad = []

        for bit in bits:
            self.pad.append(bit)

    def getPad(self):
        return self.pad

    def getPadHex(self):
        return self.bitsToHex(self.pad)

    def setPadFromHex(self, hex_string):
        cleaned = self.cleanHex(hex_string)
        self.pad = self.hexToBits(cleaned)

        self.pad_source = "given"

    def hasPad(self):
        # True when the pad has at least one bit
        return len(self.pad) > 0

    def generateRandomPad(self, n_bits):
        # secrets uses the operating system's random source, so it is safe for a real pad
        self.pad = []

        for i in range(n_bits):
            self.pad.append(secrets.randbits(1))

        self.pad_source = "random"

    def generateLinearFeedbackShiftRegisterPad(self, n_bits, coeff_string, state_string):
        register = LinearFeedbackShiftRegister()

        # Load the register's settings; give up if they are not valid
        if not register.setKeyFromStrings(coeff_string, state_string):
            return False

        # Run the register to get n_bits of pseudo random bits
        self.pad = register.keystream(n_bits)
        self.pad_source = "LinearFeedbackShiftRegister"

        return True
    ###########################################################################
    # End of setters and getters for the pad
    ###########################################################################

    ###########################################################################
    # Bit conversion helpers (the LinearFeedbackShiftRegister class already has them)
    ###########################################################################
    def cleanHex(self, text):
        # Uppercase the text, then keep only the valid hex digits
        cleaned = ""

        for ch in text.upper():
            if ch in "0123456789ABCDEF":
                cleaned += ch

        return cleaned

    def textToBits(self, text):
        return self.helper.textToBits(text)

    def bitsToText(self, bits):
        return self.helper.bitsToText(bits)

    def bitsToHex(self, bits):
        return self.helper.bitsToHex(bits)

    def hexToBits(self, hex_string):
        return self.helper.hexToBits(hex_string)

    def xorBits(self, bits, pad=None):
        # If no pad was passed in, use the one stored in this object
        if pad is None:
            pad = self.pad

        # Only go as far as the shorter of the two lists, so we never run off the end
        count = len(bits)
        if len(pad) < count:
            count = len(pad)

        # XOR (^) each message bit with the pad bit in the same position.
        # 0^0=0, 0^1=1, 1^0=1, 1^1=0, which is the same as adding mod 2.
        result = []
        for i in range(count):
            result.append(bits[i] ^ pad[i])

        return result
    ###########################################################################
    # End of bit conversion helpers
    ###########################################################################

    ###########################################################################
    # Encryption of the one time pad
    ###########################################################################
    def encrypt(self):
        # Turn the plaintext letters into bits (8 bits per letter)
        bits = self.textToBits(self.plaintext)

        if not self.hasPad():
            print("ERROR: NO PAD SET")
            return

        # The pad must have at least one bit for every message bit
        if len(self.pad) < len(bits):
            print("ERROR: the pad has " + str(len(self.pad)) +
                  " bits but the message needs " + str(len(bits)))
            return

        # XOR message bits with pad bits, then store the result as hex
        self.ciphertext = self.bitsToHex(self.xorBits(bits))
    ###########################################################################
    # End of one time pad encryption
    ###########################################################################

    ###########################################################################
    # Decryption of the one time pad
    ###########################################################################
    def decrypt(self):
        # Turn the ciphertext hex digits back into bits
        bits = self.hexToBits(self.ciphertext)

        if not self.hasPad():
            print("ERROR: NO PAD SET")
            return

        # The pad must have at least one bit for every ciphertext bit
        if len(self.pad) < len(bits):
            print("ERROR: the pad has " + str(len(self.pad)) +
                  " bits but the ciphertext needs " + str(len(bits)))
            return

        # XOR again with the same pad to undo the encryption, then turn bits into letters
        self.plaintext = self.bitsToText(self.xorBits(bits))
        print(self.plaintext)
    ###########################################################################
    # End of one time pad decryption
    ###########################################################################