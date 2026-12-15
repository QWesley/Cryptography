"""
Library Name: cryptomath

Description:
The purpose of this library is to assist in encryption/decryption of commonly
used ciphers.

Functions:
    1. calcGCD
    2. extendedGCD
    3. findModInverse
    4. isPrimitiveRoot / findPrimitiveRoot
    5. findSQRTs
    6. findInverseMatrix
    7. readInPlaintext
    8. printMessage
    9. sanitizeMessage
    10. calculateFrequency
    11. createCiphertext
    12. is_prime (Fermat, Miller-Rabin and Solovay-Strassen tests)
    13. random_prime
    (convertCFtoFraction, convertFractiontoCF, convertDECtoCF and
     convertSimpleSQRTtoCF are still stubs)
"""

from .cryptomath import (
    ALPHABET, ALPHABET_FREQ,
    calcGCD, extendedGCD, findModInverse,
    isPrimitiveRoot, findPrimitiveRoot, findSQRTs, findInverseMatrix,
    readInPlaintext, printMessage, sanitizeMessage, calculateFrequency,
    createCiphertext, is_prime, random_prime,
)