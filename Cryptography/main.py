from Classical_Cryptosystems.affine_cipher import *
from MyLibrary.cryptomath import printMessage


def main():
    temp = ''
    cipher = Affine(9, 2)

    cipher.plaintext = readInPlaintext('Test_Files/test_3.txt')
    printMessage(cipher.plaintext)
    cipher.encrypt()
    printMessage(cipher.ciphertext)

    cipher.decrypt(1)

if __name__ == '__main__':
    main()

