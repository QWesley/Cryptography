from Affine import *
from Header import *

def main():
    # Using the books example to compare values with expect from the book
    affine = Affine(9, 2)

    affine.plaintext = readInPlaintext('Test_Files/test_1.txt').upper().replace(" ", "")
    affine.encrypt()
    createCipherText(affine.ciphertext, 'Test_Files/test_1_ciphertext.txt')
    affine.decrypt(1)


if __name__ == '__main__':
    main()

