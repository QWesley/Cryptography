from Classical_Cryptosystems.affine_cipher import *
from MyLibrary.cryptomath import printMessage, calculateFrequency, findModInverse


def main():
    temp = ''
    cipher = Affine(9, 2)

    cipher.attackCipher()
    #
    # cipher.plaintext = readInPlaintext('Test_Files/test_3.txt')
    # printMessage(cipher.plaintext)
    # cipher.encrypt()
    # printMessage(cipher.ciphertext)
    # a_inverse = findModInverse(9, 26)
    # print(f"A Inverse: {a_inverse}")
    # cipher.decode()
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

    # gcd = calcGCD(4, 6)
    #
    # print(gcd)
    #
    # gcd = calcGCD(15, 21)
    # gcd, x, y = extendedGCD(4, 6)
    #
    # print(gcd)
    # print(x)
    # print(y)
    #
    # print(gcd)
    #
    # print(findModInverse(1, 7))
    # print(findModInverse(4, 11))
    # print(findModInverse(8, 13))
    # print(findModInverse(1, 5))
if __name__ == '__main__':
    main()

