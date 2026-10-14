ALPHABET = {
    "A": 0,
    "B": 1,
    "C": 2,
    "D": 3,
    "E": 4,
    "F": 5,
    "G": 6,
    "H": 7,
    "I": 8,
    "J": 9,
    "K": 10,
    "L": 11,
    "M": 12,
    "N": 13,
    "O": 14,
    "P": 15,
    "Q": 16,
    "R": 17,
    "S": 18,
    "T": 19,
    "U": 20,
    "V": 21,
    "W": 22,
    "X": 23,
    "Y": 24,
    "Z": 25
}

ALPHABET_FREQ = {
    "A": 0.082,
    "B": 0.015,
    "C": 0.028,
    "D": 0.043,
    "E": 0.127,
    "F": 0.022,
    "G": 0.020,
    "H": 0.061,
    "I": 0.070,
    "J": 0.002,
    "K": 0.008,
    "L": 0.040,
    "M": 0.024,
    "N": 0.067,
    "O": 0.075,
    "P": 0.019,
    "Q": 0.001,
    "R": 0.060,
    "S": 0.063,
    "T": 0.091,
    "U": 0.028,
    "V": 0.010,
    "W": 0.023,
    "X": 0.001,
    "Y": 0.020,
    "Z": 0.001
}

def calcGCD(a, b):
    if b >= 1:
        # print(f"{a} = {int(a // b)}({b}) + {a % b}")
        return calcGCD(b, a % b)
    else:
        # print(f"GCD: {a}")
        return a

def extendedGCD(a, n):
    if a == 0:
        return n, 0, 1

    gcd, prev_x, prev_y = extendedGCD(n % a, a)

    x = prev_y - (n // a) * prev_x
    y = prev_x

    return gcd, x, y

def findModInverse(a, n):
    a = a % n

    gcd, x, y = extendedGCD(a, n)

    if gcd != 1:
        print("ERROR: GCD(A, B) HAS NO INVERSE.")
        return -1

    return x % n

def findPrimitiveRoot(a, n):
    print("finish primitive root")

def findSQRTs(a, n):
    print("finish later")

def findInverseMatrix(m, n):
    print("finish later")

def convertCFtoFraction(a, b):
    print("finish convert cf to fraction")

def convertFractiontoCF(a, b):
    print("finish convert cf to fraction")

def convertDECtoCF(a, b):
    print("finish conversion")

def convertSimpleSQRTtoCF(a, b):
    print("finish later")

def readInPlaintext(filename):
    with open(filename, 'r') as file:
        plaintext_message = file.read()
    # print(plaintext_message)

    return plaintext_message

def printMessage(message):
    print(message)

def sanitizeMessage(message):
    sanitized_message = "".join(t for t in message if t.isalpha())
    return sanitized_message.replace(" ", "").strip().upper()

def  calculateFrequency(message):
    count_frequency = []
    disregard = []
    message_copy_1 = sanitizeMessage(message)
    message_copy_2 = sanitizeMessage(message)

    # Quick Error Checking
    # print(message_copy_2)
    # print(message_copy_1)

    for ch in message_copy_1:
        if ch not in disregard:
            disregard.append(ch)
            count_frequency.append(message_copy_2.count(ch))

    if len(count_frequency) > 26:
        print("ERROR: SIZE SHOULD NOT EXCEED ENGLISH ALPHABET SIZE")

    for ch, count in zip(disregard, count_frequency):
        print(f"{ch} | {count}: {count / len(message_copy_2)}")

def createCiphertext(text, output_filename):
    count = 0

    with open(output_filename, "w") as f:
        for letter in text:
            f.write(letter)
            count += 1

            if count > 4:
                count = 0
                f.write(" ")