from Classical_Cryptosystems.affine_cipher import *
from MyLibrary.cryptomath import printMessage, calculateFrequency, findModInverse


def main():
    temp = ''
    cipher = Affine(9, 2)

    cipher.plaintext = readInPlaintext('Test_Files/test_3.txt')
    printMessage(cipher.plaintext)
    cipher.encrypt()
    printMessage(cipher.ciphertext)
    a_inverse = findModInverse(9, 26)
    print(f"A Inverse: {a_inverse}")
    cipher.decode()
    # cipher.decrypt(1)

    # m = 7
    # n = 11
    #
    # a = 4
    # b = 6
    #
    # gcd, x, y = extendedGCD(m, n)
    # print(f"GCD: {gcd}\nX: {x}\nY: {y}")
    #
    # print(f"bmx = {b * x * m}")
    # print(f"any = {a * y * n}")
    # print(f"Missing: {(b * x * m + a * y * n) + 77}")
    #
    # calculateFrequency("Welcome to the South Dakota School of Mines Cryptography class. Here you will learn about all sorts of encryption and decryption techniques, and more.")

if __name__ == '__main__':
    main()

