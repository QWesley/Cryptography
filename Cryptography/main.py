"""
Cryptography Program

The purpose of this project is to build familiarity with different types of cryptography
algorithms and understand how each can be attack, with some provided information.

Note:
    Some of these algorithms were made before the other so some of the reuse functions are not
    used because this was completed out of order.

    There are some bigs within the code, for example setting ciphertext in adfgx cipher causes
    issues with overwriting information.

    There needs to be more error handling with user input. As the project was being completed,
    some error handling was being introduced, but time was a limiting factor when completing.

    The helpers input option was being used for, if time allowed, allowing the user to run
    the helper number theory functions by itself with output. This was put in there because
    during the semester this was created, it was useful to run the functions individual for
    quick reference. This connection is not setup yet and should be updated in the future.

"""
from Classical_Cryptosystems.affine_cipher import *
from Classical_Cryptosystems.vignere_cipher import *
from Classical_Cryptosystems.one_time_pads import *
from Classical_Cryptosystems.linear_feedback_shift_register import *
from Classical_Cryptosystems.adfgx_cipher import *
from DES.des import *
from DES.aes import *
from RSA.rsa import *
from Topic.rc4 import *
from Topic.diffie_hellman import *
from MyLibrary.cryptomath import calcGCD, readInPlaintext, sanitizeMessage, printMessage, createCiphertext, FACTOR_METHODS

# Color/Symbols for text in terminal
RED = "\033[31m"
GREEN = "\033[32m"
BLUE = "\033[34m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
MAGENTA = "\033[35m"
RESET = "\033[0m"
ALPHA = "\u03b1"
BETA = "\u03b2"

def readInt(prompt):
    # Keep asking until the user types a whole number
    while True:
        try:
            return int(input(prompt))
        except ValueError:
            print(f"{RED}Please enter a whole number.{RESET}")

def main():
    while True:
        print("#" * 50)
        print(" " * 11 + f"{RED}<<<Welcome to Cryptography>>>{RESET}")
        print("#" * 50)
        print(f"{GREEN}Author:{RESET} Me\n"
              f"{GREEN}Language:{RESET} Python 3.12")
        print("#" * 50)
        print(f"{GREEN}Description:{RESET} \n\t"
              "The purposes of this program is to provide familiarity of classical \n"
              "\tciphers used in cryptography.")
        print("#" * 50)
        print(f"{GREEN}Choose from the following options: {RESET}")
        print("\t1. Affine Cipher")
        print("\t2. Vigenere Cipher")
        print("\t3. Linear Feedback Shift Register (ATTACK ONLY)")
        print("\t4. One-Time Pads (LFSR Sequence)")
        print("\t5. ADFGX Cipher")
        print("\t6. DES")
        print("\t7. AES")
        print("\t8. RSA")
        print("\t9. Helpers")
        print("\t0. Exit")
        print("#" * 50)
        user_input = readInt(f"{GREEN}Enter Input: {RESET}")

        match user_input:
            case 0:
                exit(0)
            case 1:
                while True:
                    print("#" * 50)
                    print(" " * 14 + f"{RED}<<<AFFINE CIPHER>>>{RESET}")
                    print("#" * 50)
                    print(f"{GREEN}Available Options: {RESET}\n\t"
                          "1. Encrypt\n\t"
                          "2. Decrypt\n\t"
                          "3. Attack\n\t"
                          "0. Exit")
                    print("#" * 50)

                    user_input = readInt(f"{GREEN}Enter Input: {RESET}")

                    match user_input:
                        case 0:
                            break
                        case 1:
                            user_alpha = readInt(f"\n{GREEN}Enter {ALPHA} value: {RESET}")
                            user_beta = readInt(f"{GREEN}Enter {BETA} value: {RESET}")

                            if calcGCD(user_alpha, 26) != 1:
                                print(f"{RED}{ALPHA} must be coprime to 26.{RESET}")
                                continue

                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            # Initialize the affine cipher with alpha and beta
                            cipher = Affine(user_alpha, user_beta)

                            # Read in the data and sanitize the message for encryption
                            plaintext_message = readInPlaintext(user_text)
                            plaintext_message = sanitizeMessage(plaintext_message)

                            # Set the plaintext message
                            cipher.setText(plaintext_message, 0)

                            # Encrypt the message
                            cipher.encrypt()
                            printMessage(f"\n{GREEN}Original Message:{RESET} {cipher.plaintext}")
                            printMessage(f"{GREEN}Encrypted Message:{RESET} {cipher.ciphertext}")

                        case 2:
                            user_alpha = readInt(f"\n{GREEN}Enter {ALPHA} value: {RESET}")
                            user_beta = readInt(f"{GREEN}Enter {BETA} value: {RESET}")

                            if calcGCD(user_alpha, 26) != 1:
                                print(f"{RED}{ALPHA} must be coprime to 26.{RESET}")
                                continue

                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            cipher = Affine(user_alpha, user_beta)

                            ciphertext_message = readInPlaintext(user_text)
                            ciphertext_message = sanitizeMessage(ciphertext_message)

                            cipher.setText(ciphertext_message, 1)

                            printMessage(f"\n{GREEN}Encrypted Message:{RESET} {cipher.ciphertext}")
                            printMessage(f"{GREEN}Decrypted Message:{RESET}")
                            cipher.decrypt()

                        case 3:
                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            # Only the chosen plaintext/ciphertext attacks need the secret key
                            # (Eve is using the encryption/decryption machine that holds it)
                            print(f"{GREEN}Secret key for the chosen text attacks "
                                  f"(press Enter to skip):{RESET}")
                            secret_alpha = input(f"{GREEN}  {ALPHA}: {RESET}").strip()
                            secret_beta = input(f"{GREEN}  {BETA}: {RESET}").strip()
                            if secret_alpha.lstrip('-').isdigit() and secret_beta.lstrip('-').isdigit():
                                cipher = Affine(int(secret_alpha), int(secret_beta))
                            else:
                                cipher = Affine()

                            ciphertext_message = readInPlaintext(user_text)
                            ciphertext_message = sanitizeMessage(ciphertext_message)

                            cipher.setText(ciphertext_message, 1)

                            cipher.attackCipher()
            case 2:
                while True:
                    print("#" * 50)
                    print(" " * 13 + f"{RED}<<<VIGENERE CIPHER>>>{RESET}")
                    print("#" * 50)
                    print(f"{GREEN}Available Options: {RESET}\n\t"
                          "1. Encrypt\n\t"
                          "2. Decrypt\n\t"
                          "3. Attack\n\t"
                          "0. Exit")
                    print("#" * 50)

                    user_input = readInt(f"{GREEN}Enter Input: {RESET}")

                    match user_input:
                        case 0:
                            break
                        case 1:
                            user_key = input(f"\n{GREEN}Enter key (letters only): {RESET}")
                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            # Initialize the vigenere cipher with the key
                            cipher = Vigenere(user_key)
                            if not cipher.getKey():
                                print(f"{RED}The key must contain at least one letter.{RESET}")
                                continue

                            # Read in the data and sanitize the message for encryption
                            plaintext_message = readInPlaintext(user_text)
                            plaintext_message = sanitizeMessage(plaintext_message)

                            # Set the plaintext message
                            cipher.setText(plaintext_message, 0)

                            # Encrypt the message
                            cipher.encrypt()
                            printMessage(f"\n{GREEN}Key:{RESET} {cipher.getKey()}")
                            printMessage(f"{GREEN}Original Message:{RESET} {cipher.plaintext}")
                            printMessage(f"{GREEN}Encrypted Message:{RESET} {cipher.ciphertext}")

                        case 2:
                            user_key = input(f"\n{GREEN}Enter key (letters only): {RESET}")
                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            cipher = Vigenere(user_key)
                            if not cipher.getKey():
                                print(f"{RED}The key must contain at least one letter.{RESET}")
                                continue

                            # Read in the ciphertext (spaces/newlines are removed by sanitizeMessage)
                            ciphertext_message = readInPlaintext(user_text)
                            ciphertext_message = sanitizeMessage(ciphertext_message)

                            cipher.setText(ciphertext_message, 1)

                            # Decrypt the message (decrypt() prints the plaintext)
                            printMessage(f"\n{GREEN}Key:{RESET} {cipher.getKey()}")
                            printMessage(f"{GREEN}Encrypted Message:{RESET} {cipher.ciphertext}")
                            printMessage(f"{GREEN}Decrypted Message:{RESET}")
                            cipher.decrypt()

                        case 3:
                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")
                            # Only the chosen plaintext/ciphertext attacks need the secret key
                            # (Eve is using the encryption/decryption machine that holds it)
                            secret_key = input(f"{GREEN}Secret key for the chosen text attacks "
                                               f"(press Enter to skip): {RESET}")

                            ciphertext_message = readInPlaintext(user_text)
                            ciphertext_message = sanitizeMessage(ciphertext_message)

                            cipher = Vigenere(secret_key)
                            cipher.setText(ciphertext_message, 1)

                            cipher.attackCipher()
            case 3:
                while True:
                    print("#" * 50)
                    print(" " * 6 + f"{RED}<<<LINEAR FEEDBACK SHIFT REGISTER>>>{RESET}")
                    print("#" * 50)
                    print(f"{GREEN}Available Options: {RESET}\n\t"
                          "1. Attack\n\t"
                          "0. Exit")
                    print("#" * 50)

                    user_input = readInt(f"{GREEN}Enter Input: {RESET}")

                    match user_input:
                        case 0:
                            break
                        case 1:
                            user_text = input(f"{GREEN}\nEnter ciphertext file name (Use Test_Files/LFSR_test_plaintext.txt for test): {RESET}")
                            # Only the chosen plaintext/ciphertext attacks need the secret key
                            # (Eve is using the encryption/decryption machine that holds it)
                            print(f"{GREEN}Secret key for the chosen text attacks "
                                  f"(press Enter to skip):{RESET}")
                            secret_coeffs = input(f"{GREEN}  coefficients (Use 1011 for test): {RESET}")
                            secret_state = input(f"{GREEN}  initial state (Use 0110 for test): {RESET}")

                            cipher = LinearFeedbackShiftRegister()
                            cipher.setKeyFromStrings(secret_coeffs, secret_state)
                            cipher.setText(readInPlaintext(user_text), 1)

                            cipher.attackCipher()
            case 4:
                while True:
                    print("#" * 50)
                    print(" " * 15 + f"{RED}<<<ONE-TIME PAD>>>{RESET}")
                    print("#" * 50)
                    print(f"{GREEN}Available Options: {RESET}\n\t"
                          "1. Encrypt\n\t"
                          "2. Decrypt\n\t"
                          "0. Exit")
                    print("#" * 50)

                    user_input = readInt(f"{GREEN}Enter Input: {RESET}")

                    match user_input:
                        case 0:
                            break
                        case 1:
                            user_text = input(f"\n{GREEN}Enter file name: {RESET}")
                            pad_type = input(
                                f"{GREEN}Pad from random bits or an LFSR? (r/l, Enter for r): {RESET}").strip().lower()

                            # Read in the data and sanitize the message for encryption
                            plaintext_message = readInPlaintext(user_text)
                            plaintext_message = sanitizeMessage(plaintext_message)

                            cipher = OneTimePad()
                            cipher.setText(plaintext_message, 0)

                            # The pad needs 8 bits for every letter
                            pad_bits = 8 * len(cipher.plaintext)
                            if pad_type == "l":
                                user_coeffs = input(f"{GREEN}Enter LFSR coefficients as bits (For test 1 - 10111000): {RESET}")
                                user_state = input(f"{GREEN}Enter LFSR initial state as bits (For test 1 - 10110101): {RESET}")
                                if not cipher.generateLinearFeedbackShiftRegisterPad(pad_bits, user_coeffs, user_state):
                                    print(f"{RED}The coefficients and state must be bits of the same length, "
                                          f"and the state cannot be all zeros.{RESET}")
                                    continue
                            else:
                                cipher.generateRandomPad(pad_bits)

                            # Encrypt the message
                            cipher.encrypt()
                            printMessage(f"\n{GREEN}Original Message:{RESET} {cipher.plaintext}")
                            printMessage(f"{GREEN}Pad (hex):{RESET} {cipher.getPadHex()}")
                            printMessage(f"{GREEN}Encrypted Message (hex):{RESET} {cipher.ciphertext}")

                            pad_name = input(f"{GREEN}Save pad to a file (press Enter to skip): {RESET}").strip()
                            if pad_name:
                                with open(pad_name, "w") as f:
                                    f.write(cipher.getPadHex())
                            cipher_name = input(f"{GREEN}Save ciphertext to a file (press Enter to skip): {RESET}").strip()
                            if cipher_name:
                                with open(cipher_name, "w") as f:
                                    f.write(cipher.ciphertext)

                        case 2:
                            user_text = input(f"\n{GREEN}Enter ciphertext file name (hex): {RESET}")
                            pad_file = input(f"{GREEN}Enter pad file name (hex): {RESET}")

                            cipher = OneTimePad()
                            cipher.setPadFromHex(readInPlaintext(pad_file))

                            # Read in the ciphertext (spaces/newlines are removed by setCiphertext)
                            cipher.setText(readInPlaintext(user_text), 1)

                            printMessage(f"\n{GREEN}Encrypted Message (hex):{RESET} {cipher.ciphertext}")
                            printMessage(f"{GREEN}Decrypted Message:{RESET}")
                            cipher.decrypt()
            case 5:
                while True:
                    print("#" * 50)
                    print(" " * 14 + f"{RED}<<<ADFGX CIPHER>>>{RESET}")
                    print("#" * 50)
                    print(f"{GREEN}Available Options: {RESET}\n\t"
                          "1. Encrypt\n\t"
                          "2. Decrypt\n\t"
                          "0. Exit")
                    print("#" * 50)

                    user_input = readInt(f"{GREEN}Enter Input: {RESET}")

                    match user_input:
                        case 0:
                            break
                        case 1:
                            user_square = input(f"\n{GREEN}Enter square keyword (letters, Enter for none): {RESET}")
                            user_key = input(f"{GREEN}Enter transposition keyword (letters only): {RESET}")
                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            # Initialize the ADFGX cipher with the two keywords
                            cipher = ADFGX(user_square, user_key)
                            if not cipher.getTranspositionKey():
                                print(f"{RED}The transposition keyword must contain at least one letter.{RESET}")
                                continue

                            # Read in the data and sanitize the message for encryption (J becomes I)
                            plaintext_message = readInPlaintext(user_text)
                            cipher.setText(plaintext_message, 0)

                            # Encrypt the message
                            cipher.encrypt()
                            print(f"\n{GREEN}Polybius square:{RESET}")
                            cipher.printSquare()
                            printMessage(f"\n{GREEN}Original Message:{RESET} {cipher.plaintext}")
                            printMessage(f"{GREEN}Encrypted Message:{RESET} {cipher.groupByFive(cipher.ciphertext)}")

                            save_name = input(f"{GREEN}Save ciphertext to a file (press Enter to skip): {RESET}").strip()
                            if save_name:
                                createCiphertext(cipher.ciphertext, save_name)

                        case 2:
                            user_square = input(f"\n{GREEN}Enter square keyword (letters, Enter for none): {RESET}")
                            user_key = input(f"{GREEN}Enter transposition keyword (letters only): {RESET}")
                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            cipher = ADFGX(user_square, user_key)
                            if not cipher.getTranspositionKey():
                                print(f"{RED}The transposition keyword must contain at least one letter.{RESET}")
                                continue

                            # Read in the ciphertext (everything except A, D, F, G, X is removed)
                            cipher.setText(readInPlaintext(user_text), 1)

                            printMessage(f"\n{GREEN}Encrypted Message:{RESET} {cipher.groupByFive(cipher.ciphertext)}")
                            printMessage(f"{GREEN}Decrypted Message:{RESET}")
                            cipher.decrypt()
            case 6:
                while True:
                    print("#" * 50)
                    print(" " * 19 + f"{RED}<<<DES>>>{RESET}")
                    print("#" * 50)
                    print(f"{GREEN}Available Options: {RESET}\n\t"
                          "1. Simplified DES - Encrypt\n\t"
                          "2. Simplified DES - Decrypt\n\t"
                          "3. Simplified DES - Differential attack (3 rounds)\n\t"
                          "4. DES - Encrypt\n\t"
                          "5. DES - Decrypt\n\t"
                          "6. DES - Check the test vector\n\t"
                          "0. Exit")
                    print("#" * 50)

                    user_input = readInt(f"{GREEN}Enter Input: {RESET}")

                    match user_input:
                        case 0:
                            break
                        case 1 | 2:
                            user_key = input(f"\n{GREEN}Enter key (9 bits): {RESET}")
                            user_rounds = input(f"{GREEN}Enter number of rounds (Enter for 4): {RESET}").strip()
                            user_rounds = int(user_rounds) if user_rounds.isdigit() and int(user_rounds) > 0 else 4
                            user_kind = input(
                                f"{GREEN}File holds (b)its or (t)ext? (Enter for b): {RESET}").strip().lower()
                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            # Initialize the simplified DES with the key and the number of rounds
                            cipher = SimplifiedDES(user_key, user_rounds)
                            if not cipher.hasKey():
                                print(f"{RED}The key must be exactly 9 bits (0 and 1).{RESET}")
                                continue

                            data = readInPlaintext(user_text)

                            if user_input == 1:
                                # Text has to be turned into bits first (padded to a multiple of 12)
                                if user_kind == "t":
                                    data = cipher.textToBits(data)
                                cipher.setText(data, 0)
                                cipher.encrypt()
                                printMessage(f"\n{GREEN}Subkeys:{RESET} {' '.join(cipher.getSubkeys())}")
                                printMessage(f"{GREEN}Original Message:{RESET} {cipher.plaintext}")
                                printMessage(f"{GREEN}Encrypted Message:{RESET} {cipher.ciphertext}")
                            else:
                                # The ciphertext file always holds bits
                                cipher.setText(data, 1)
                                printMessage(f"\n{GREEN}Subkeys:{RESET} {' '.join(cipher.getSubkeys())}")
                                printMessage(f"{GREEN}Encrypted Message:{RESET} {cipher.ciphertext}")
                                printMessage(f"{GREEN}Decrypted Message:{RESET}")
                                cipher.decrypt()
                                # If the original was text, show it as text too
                                if user_kind == "t" and cipher.plaintext:
                                    printMessage(f"{GREEN}As text:{RESET} {cipher.bitsToText(cipher.plaintext)}")
                        case 3:
                            # Eve uses the encryption machine, so the machine needs the secret key
                            user_key = input(f"\n{GREEN}Enter the machine's secret 9 bit key: {RESET}")

                            cipher = SimplifiedDES(user_key, 3)
                            if not cipher.hasKey():
                                print(f"{RED}The key must be exactly 9 bits (0 and 1).{RESET}")
                                continue

                            cipher.attackCipher()

                        case 4 | 5:
                            user_key = input(f"\n{GREEN}Enter key (16 hex digits): {RESET}")
                            user_kind = input(
                                f"{GREEN}File holds (h)ex or (t)ext? (Enter for h): {RESET}").strip().lower()
                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            cipher = DES(user_key)
                            if not cipher.hasKey():
                                print(f"{RED}The key must be exactly 16 hex digits.{RESET}")
                                continue

                            data = readInPlaintext(user_text)
                            if user_input == 4:
                                # Text is turned into hex blocks (zero bytes fill the last block)
                                cipher.setText(cipher.textToHex(data) if user_kind == "t" else data, 0)
                                cipher.encrypt()
                                printMessage(f"\n{GREEN}Original Message (hex):{RESET} {cipher.plaintext}")
                                printMessage(f"{GREEN}Encrypted Message (hex):{RESET} {cipher.ciphertext}")

                                save_name = input(
                                    f"{GREEN}Save ciphertext to a file (press Enter to skip): {RESET}").strip()
                                if save_name:
                                    with open(save_name, "w") as f:
                                        f.write(cipher.ciphertext)
                            else:
                                cipher.setText(data, 1)
                                printMessage(f"\n{GREEN}Encrypted Message (hex):{RESET} {cipher.ciphertext}")
                                printMessage(f"{GREEN}Decrypted Message (hex):{RESET}")
                                cipher.decrypt()
                                if user_kind == "t" and cipher.plaintext:
                                    printMessage(f"{GREEN}As text:{RESET} {cipher.hexToText(cipher.plaintext)}")

                        case 6:
                            print()
                            DES(K).verify()
            case 7:
                while True:
                    print("#" * 50)
                    print(" " * 19 + f"{RED}<<<AES>>>{RESET}")
                    print("#" * 50)
                    print(f"{GREEN}Available Options: {RESET}\n\t"
                          "1. Encrypt\n\t"
                          "2. Decrypt\n\t"
                          "3. Check the test vectors\n\t"
                          "0. Exit")
                    print("#" * 50)

                    user_input = readInt(f"{GREEN}Enter Input: {RESET}")

                    match user_input:
                        case 0:
                            break
                        case 1 | 2:
                            user_key = input(f"\n{GREEN}Enter key (32, 48 or 64 hex digits): {RESET}")
                            user_kind = input(
                                f"{GREEN}File holds (h)ex or (t)ext? (Enter for h): {RESET}").strip().lower()
                            user_text = input(f"{GREEN}\nEnter file name: {RESET}")

                            # The key size sets the number of rounds: 128 bits = 10, 192 = 12, 256 = 14
                            cipher = AES(user_key)
                            if not cipher.hasKey():
                                print(f"{RED}The key must be 32, 48 or 64 hex digits (128, 192 or 256 bits).{RESET}")
                                continue
                            printMessage(f"{GREEN}Key size:{RESET} {cipher.getKeySize()} bits, {cipher.rounds} rounds")

                            data = readInPlaintext(user_text)
                            if user_input == 1:
                                # Text is turned into hex blocks (zero bytes fill the last block)
                                cipher.setText(cipher.textToHex(data) if user_kind == "t" else data, 0)
                                cipher.encrypt()
                                printMessage(f"\n{GREEN}Original Message (hex):{RESET} {cipher.plaintext}")
                                printMessage(f"{GREEN}Encrypted Message (hex):{RESET} {cipher.ciphertext}")

                                save_name = input(
                                    f"{GREEN}Save ciphertext to a file (press Enter to skip): {RESET}").strip()
                                if save_name:
                                    with open(save_name, "w") as f:
                                        f.write(cipher.ciphertext)
                            else:
                                cipher.setText(data, 1)
                                printMessage(f"\n{GREEN}Encrypted Message (hex):{RESET} {cipher.ciphertext}")
                                printMessage(f"{GREEN}Decrypted Message (hex):{RESET}")
                                cipher.decrypt()
                                if user_kind == "t" and cipher.plaintext:
                                    printMessage(f"{GREEN}As text:{RESET} {cipher.hexToText(cipher.plaintext)}")

                        case 3:
                            print()
                            AES("0" * 32).verify()
            case 8:
                while True:
                    print("#" * 50)
                    print(" " * 19 + f"{RED}<<<RSA>>>{RESET}")
                    print("#" * 50)
                    print(f"{GREEN}Available Options: {RESET}\n\t"
                          "1. Generate a key\n\t"
                          "2. Encrypt a file\n\t"
                          "3. Decrypt a file\n\t"
                          "4. Textbook example (choose p, q, e and a number)\n\t"
                          "5. Attack: factor a small n\n\t"
                          "6. Check the test example\n\t"
                          "0. Exit")
                    print("#" * 50)

                    user_input = readInt(f"{GREEN}Enter Input: {RESET}")

                    match user_input:
                        case 0:
                            break
                        case 1:
                            user_bits = readInt(f"\n{GREEN}Key size in bits (at least 16, 1024 is common): {RESET}")
                            user_e = input(f"{GREEN}Enter e (press Enter to let the program choose): {RESET}").strip()

                            cipher = RSA()
                            try:
                                cipher.generateKeys(user_bits, int(user_e) if user_e else None)
                            except ValueError as error:
                                print(f"{RED}{error}{RESET}")
                                continue
                            print()
                            cipher.showKey()

                            pub_name = input(f"\n{GREEN}Save public key to a file (press Enter to skip): {RESET}").strip()
                            if pub_name:
                                cipher.savePublicKey(pub_name)
                            priv_name = input(f"{GREEN}Save private key to a file (press Enter to skip): {RESET}").strip()
                            if priv_name:
                                cipher.savePrivateKey(priv_name)

                        case 2:
                            key_file = input(f"\n{GREEN}Enter public key file name: {RESET}")
                            user_text = input(f"{GREEN}Enter file name: {RESET}")
                            use_padding = input(
                                f"{GREEN}Use random padding? (y/n, Enter for y): {RESET}").strip().lower() != "n"

                            cipher = RSA()
                            if not cipher.loadKey(key_file):
                                print(f"{RED}The key file could not be read (it needs n= and e= lines in hex).{RESET}")
                                continue

                            ciphertext = cipher.encryptText(readInPlaintext(user_text), use_padding)
                            if ciphertext is None:
                                print(f"{RED}The key is too small for this mode. Padding needs a key of more than 88 bits "
                                      f"(11 bytes of padding plus data); turn padding off for smaller keys.{RESET}")
                                continue
                            printMessage(f"\n{GREEN}Key size:{RESET} {cipher.keyBits()} bits, "
                                         f"{cipher.maxPlainBytes(use_padding)} message bytes per block")
                            printMessage(f"{GREEN}Encrypted Message (hex blocks):{RESET} {ciphertext}")

                            cipher_name = input(f"{GREEN}Save ciphertext to a file (press Enter to skip): {RESET}").strip()
                            if cipher_name:
                                with open(cipher_name, "w") as f:
                                    f.write(ciphertext)

                        case 3:
                            key_file = input(f"\n{GREEN}Enter private key file name: {RESET}")
                            user_text = input(f"{GREEN}Enter ciphertext file name (hex blocks): {RESET}")
                            use_padding = input(
                                f"{GREEN}Was random padding used? (y/n, Enter for y): {RESET}").strip().lower() != "n"

                            cipher = RSA()
                            if not cipher.loadKey(key_file) or not cipher.hasPrivateKey():
                                print(f"{RED}The key file could not be read or has no private key (d=).{RESET}")
                                continue

                            plaintext = cipher.decryptText(readInPlaintext(user_text), use_padding)
                            if plaintext is None:
                                print(f"{RED}Could not decrypt. The key, the blocks or the padding setting "
                                      f"do not match.{RESET}")
                                continue
                            printMessage(f"\n{GREEN}Decrypted Message:{RESET}")
                            printMessage(plaintext)

                        case 4:
                            user_p = readInt(f"\n{GREEN}Enter prime p: {RESET}")
                            user_q = readInt(f"{GREEN}Enter prime q: {RESET}")
                            user_e = readInt(f"{GREEN}Enter e: {RESET}")

                            cipher = RSA()
                            error = cipher.setKeyFromPrimes(user_p, user_q, user_e)
                            if error:
                                print(f"{RED}{error}{RESET}")
                                continue
                            printMessage(f"\n{GREEN}n = p * q ={RESET} {cipher.n}")
                            printMessage(f"{GREEN}phi(n) = (p - 1)(q - 1) ={RESET} {(user_p - 1) * (user_q - 1)}")
                            printMessage(f"{GREEN}d = e^-1 mod phi(n) ={RESET} {cipher.d}")

                            user_m = readInt(f"\n{GREEN}Enter a number m to encrypt (0 to {cipher.n - 1}): {RESET}")
                            c = cipher.encryptInt(user_m)
                            if c is None:
                                print(f"{RED}m must be from 0 to n - 1.{RESET}")
                                continue
                            printMessage(f"{GREEN}c = m^e mod n ={RESET} {c}")
                            printMessage(f"{GREEN}m = c^d mod n ={RESET} {cipher.decryptInt(c)}")

                        case 5:
                            key_file = input(
                                f"\n{GREEN}Enter public key file name (press Enter to type n and e instead): {RESET}").strip()
                            victim = RSA()
                            if key_file:
                                if not victim.loadKey(key_file):
                                    print(f"{RED}The key file could not be read.{RESET}")
                                    continue
                                victim.setPublicKey(victim.n, victim.e)  # use only the public part
                            else:
                                user_n = readInt(f"{GREEN}Enter n: {RESET}")
                                user_e = readInt(f"{GREEN}Enter e: {RESET}")
                                victim.setPublicKey(user_n, user_e)

                            print(f"{GREEN}Choose a factoring method:{RESET}")
                            for number, name in FACTOR_METHODS.items():
                                print(f"\t{number}. {name}")
                            user_method = readInt(f"{GREEN}Enter Input: {RESET}")
                            if user_method not in FACTOR_METHODS:
                                print(f"{RED}Please choose one of the methods listed.{RESET}")
                                continue

                            printMessage(f"\n{GREEN}Key size:{RESET} {victim.keyBits()} bits")
                            result = victim.breakPublicKey(user_method)
                            if result is None:
                                print(f"{RED}No luck. The method gave up, or n is prime, or n is over 128 bits "
                                      f"(this attack is only for small keys).{RESET}")
                                continue
                            printMessage(f"{GREEN}Factored:{RESET} n = {result[0]} * {result[1]}")
                            printMessage(f"{GREEN}phi(n) ={RESET} {(result[0] - 1) * (result[1] - 1)}")
                            printMessage(f"{GREEN}d = e^-1 mod phi(n) ={RESET} {victim.d}")

                            user_text = input(f"\n{GREEN}Ciphertext file to decrypt (press Enter to skip): {RESET}").strip()
                            if user_text:
                                use_padding = input(
                                    f"{GREEN}Was random padding used? (y/n, Enter for y): {RESET}").strip().lower() != "n"
                                plaintext = victim.decryptText(readInPlaintext(user_text), use_padding)
                                if plaintext is None:
                                    print(f"{RED}Could not decrypt that file with the recovered key.{RESET}")
                                else:
                                    printMessage(f"{GREEN}Decrypted Message:{RESET}")
                                    printMessage(plaintext)

                        case 6:
                            print()
                            RSA().verify()

if __name__ == '__main__':
    main()