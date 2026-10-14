from Classical_Cryptosystems.affine_cipher import *
from MyLibrary.cryptomath import printMessage, calculateFrequency, findModInverse, sanitizeMessage

def main():
    while True:
        print("#" * 50)
        print(" " * 14 + "Welcome to Cryptography")
        print("#" * 50)
        print("Author: Wesley Quigley\n"
              "Language: Python 3.12")
        print("#" * 50)
        print("Description: \n\t"
              "The purposes of this program is to provide familiarity of classical \n"
              "\tciphers used in cryptography.")
        print("#" * 50)
        print("Choose from the following options: ")
        print("\t1. Affine Cipher")
        print("\t2. Vigenere Cipher")
        print("\t3. Linear Feedback Shift Register")
        print("\t4. Block Cipher")
        print("\t0. Exit")
        print("#" * 50)
        user_input = input("Enter Input: ")
        user_input = int(user_input)

        match user_input:
            case 0:
                exit(0)
            case 1:
                while True:
                    print("#" * 50)
                    print(" " * 17 + "\033[31mAFFINE CIPHER\033[0m")
                    print("#" * 50)
                    print("Available Options: \n\t"
                          "1. Encrypt\n\t"
                          "2. Decrypt\n\t"
                          "3. Attack\n\t"
                          "0. Exit")
                    print("#" * 50)

                    user_input = input("Enter Input: ")

                    match int(user_input):
                        case 0:
                            break
                        case 1:
                            user_alpha = input("ENTER ALPHA VALUE: ")
                            user_beta = input("ENTER BETA VALUE: ")
                            user_text = input("ENTER DATA FILE: ")

                            # Initialize the affine cipher with alpha and beta
                            cipher = Affine(int(user_alpha), int(user_beta))

                            # Read in the data and sanitize the message for encryption
                            plaintext_message = readInPlaintext(user_text)
                            plaintext_message = sanitizeMessage(plaintext_message)

                            # Set the plaintext message
                            cipher.setText(plaintext_message, 0)

                            # Encrypt the message
                            cipher.encrypt()

                            printMessage(cipher.plaintext)
                            printMessage(cipher.ciphertext)

                        case 2:
                            user_alpha = input("ENTER ALPHA VALUE: ")
                            user_beta = input("ENTER BETA VALUE: ")
                            user_text = input("ENTER DATA FILE: ")

            # cipher = Affine(9, 2)
            # cipher.attackCipher()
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

