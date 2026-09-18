# gcd_test_values = [
#     [48, 18],                   # GCD = 6
#     [56, 98],                   # GCD = 14
#     [17, 5],                    # GCD = 1
#     [100, 75],                  # GCD = 25
#     [12345678987654321, 100]    # GCD = 1
# ]
from pydoc import plain

alphabet_values = {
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

alphabet_freq_values = {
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

def readInPlaintext(filename):
    file = open(filename, 'r')
    plaintext_message = file.read()
    print(plaintext_message)

    return plaintext_message

def calculateGCD(alpha, beta, history=[]):
    if beta >= 1:
        # print(f"{alpha} = {int(alpha/beta)}({beta}) + {alpha % beta}")
        history.append(f"{alpha} = {int(alpha/beta)}({beta}) + {alpha % beta}")
        return calculateGCD(beta, alpha % beta, history)
    else:
        # print(f"GCD: {alpha}")
        return alpha

def calculateMultiplicativeInverse(alpha, n):
    if calculateGCD(alpha, n) == 1:
        print("MultiplcativeInverse: Fix Later")
    else:
        print("Unable to calculate multiplicative inverse, 'ax' not congruent to 1.")
        return

def createCipherText(text, output_filename):
    count = 0

    with open(output_filename, "w") as f:
        for letter in text:
            f.write(letter)
            count += 1

            if count > 4:
                count = 0
                f.write(" ")
