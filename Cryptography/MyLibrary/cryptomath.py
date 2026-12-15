import secrets
from math import isqrt

# Dictionary for the english alphabet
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

# Dictionary for alphabet frequency, from the textbook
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
    # if b >= 1:
    #     # print(f"{a} = {int(a // b)}({b}) + {a % b}")
    #     return calcGCD(b, a % b)
    # else:
    #     # print(f"GCD: {a}")
    #     return a

    while b >= 1:
        a, b = b, a % b
    return a

def extendedGCD(a, n):
    # if a == 0:
    #     return n, 0, 1
    #
    # gcd, prev_x, prev_y = extendedGCD(n % a, a)
    #
    # x = prev_y - (n // a) * prev_x
    # y = prev_x
    #
    # return gcd, x, y

    x0, y0 = 1, 0   # coefficients for a
    x1, y1 = 0, 1   # coefficients for n
    while a != 0:
        q = n // a
        n, a = a, n % a
        x0, x1 = x1 - q * x0, x0
        y0, y1 = y1 - q * y0, y0
    return n, x1, y1

def findModInverse(a, n):
    a = a % n

    gcd, x, y = extendedGCD(a, n)

    if gcd != 1:
        print("ERROR: GCD(A, B) HAS NO INVERSE.")
        return -1

    return x % n

def isPrimitiveRoot(a, n):
    if calcGCD(a, n) != 1:
        return False

    phi = sum(1 for k in range(1, n) if calcGCD(k, n) == 1)

    return len({pow(a, k, n) for k in range(1, n + 1)}) == phi

def findPrimitiveRoot(a, n):
    for g in range(1, n):
        if isPrimitiveRoot(g, n):
            return g
    return None

def findSQRTs(a, n):
    return [x for x in range(n) if (x * x) % n == a % n]

# THIS ONLY TESTS 2x2 and 3x3
def findInverseMatrix(m, n):
    size = len(m)

    if size == 2:
        (a, b), (c, d) = m
        det = a * d - b * c
        adj = [[d, -b],
               [-c, a]]

    elif size == 3:
        (a, b, c), (d, e, f), (g, h, i) = m
        det = a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)
        adj = [[e * i - f * h, c * h - b * i, b * f - c * e],
               [f * g - d * i, a * i - c * g, c * d - a * f],
               [d * h - e * g, b * g - a * h, a * e - b * d]]

    else:
        print("ERROR: ONLY 2x2 AND 3x3 MATRICES ARE SUPPORTED.")
        return None

    det_inv = findModInverse(det % n, n)
    if det_inv == -1:
        return None

    return [[(x * det_inv) % n for x in row] for row in adj]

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
    sanitized_message = "".join(t for t in message if t.isascii() and t.isalpha())
    return sanitized_message.replace(" ", "").strip().upper()

def  calculateFrequency(message, verbose=True):
    message = sanitizeMessage(message)
    if not message:
        return {}

    output_dict = {}
    for ch in message:
        if ch not in output_dict:
            output_dict[ch] = message.count(ch) / len(message)
            if verbose:
                print(f"{ch} | {message.count(ch)}: {output_dict[ch]}")
    return output_dict

def createCiphertext(text, output_filename):
    count = 0

    with open(output_filename, "w") as f:
        for letter in text:
            f.write(letter)
            count += 1

            if count > 4:
                count = 0
                f.write(" ")

###############################################################################
# Primality testing
# Three tests are used. Each one takes the number n and a base a, and answers
# "n might be prime" (True) or "n is definitely composite" (False).
###############################################################################
def jacobiSymbol(a, n):
    # The Jacobi symbol (a / n) for odd n > 0. It is 1, -1 or 0.
    a = a % n
    result = 1
    while a != 0:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a = a % n
    return result if n == 1 else 0

# Test 1: Fermat. If n is prime then a^(n-1) = 1 (mod n).
# Carmichael numbers such as 561 pass this for every base that shares no factor with n.
def fermatTest(n, a):
    return pow(a, n - 1, n) == 1

# Test 2: Miller-Rabin. Write n - 1 = 2^k * m with m odd. If n is prime then either
# a^m = 1 (mod n), or a^(m * 2^j) = -1 (mod n) for some 0 <= j < k.
def millerRabinTest(n, a):
    k, m = 0, n - 1
    while m % 2 == 0:
        m //= 2
        k += 1
    b = pow(a, m, n)
    if b == 1 or b == n - 1:
        return True
    for _ in range(k - 1):
        b = (b * b) % n
        if b == n - 1:
            return True
    return False

# Test 3: Solovay-Strassen. If n is an odd prime then a^((n-1)/2) = (a / n) (mod n),
# where (a / n) is the Jacobi symbol.
def solovayStrassenTest(n, a):
    if calcGCD(a, n) != 1:
        return False
    return pow(a, (n - 1) // 2, n) == jacobiSymbol(a, n) % n

# n is called prime only if it passes all three tests for `rounds` random bases a.
# A composite number slips through one round of Miller-Rabin with probability at most 1/4,
# so with 20 rounds the chance of a wrong "prime" is below 1 in a trillion.
def is_prime(n, rounds=20):
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)  # a random base from 2 to n - 2
        if not (fermatTest(n, a) and millerRabinTest(n, a) and solovayStrassenTest(n, a)):
            return False
    return True

# A random prime p with 2^b - 1 <= p <= 2^(b+1) - 1. Random numbers from that range
# are tried until one passes is_prime, so every prime in the range is equally likely.
def random_prime(b):
    if b < 1:
        raise ValueError("b must be at least 1")
    low = 2 ** b - 1
    high = 2 ** (b + 1) - 1
    while True:
        candidate = low + secrets.randbelow(high - low + 1)
        if candidate != 2 and candidate % 2 == 0:
            continue
        if is_prime(candidate):
            return candidate

###############################################################################
# Factoring a composite number
###############################################################################
# These methods are meant for modest sizes, so n is limited to 128 bits. Each method
# also stops after a set number of steps and gives up (returns None) instead of running forever.
MAX_FACTOR_BITS = 128

# Fermat's method: look for x and y with x^2 - y^2 = n, so n = (x - y)(x + y).
# Start at x = ceil(sqrt(n)) and go up until x^2 - n is a perfect square.
# Fast when n has two factors close together, slow when they are far apart.
def fermatFactor(n, limit=1000000):
    x = isqrt(n)
    if x * x < n:
        x += 1
    for _ in range(limit):
        y_squared = x * x - n
        y = isqrt(y_squared)
        if y * y == y_squared:
            d = x - y
            return d if 1 < d < n else None
        x += 1
    return None

# Pollard rho: follow x -> x^2 + c (mod n) with a slow and a fast copy. When the two
# copies agree modulo a prime factor p, gcd(x - y, n) shows p. About sqrt(p) steps.
def pollardRhoFactor(n, limit=2000000):
    used = 0
    for c in range(1, 20):
        x = y = 2
        d = 1
        while used < limit:
            # Multiply 50 differences together and take one gcd, which is much cheaper
            saved_x, saved_y = x, y
            product = 1
            for _ in range(50):
                x = (x * x + c) % n
                y = (y * y + c) % n
                y = (y * y + c) % n
                product = (product * abs(x - y)) % n
            used += 50
            d = calcGCD(product, n)
            if d == 1:
                continue
            # A factor showed up in this batch, so repeat it one step at a time
            x, y = saved_x, saved_y
            for _ in range(50):
                x = (x * x + c) % n
                y = (y * y + c) % n
                y = (y * y + c) % n
                d = calcGCD(abs(x - y), n)
                if d != 1:
                    break
            break
        else:
            return None
        if 1 < d < n:
            return d
    return None

# Pollard p - 1: if p - 1 divides j! for a prime p | n, then a^(j!) = 1 (mod p), so
# gcd(a^(j!) - 1, n) shows p. Works when some prime factor p has p - 1 made of small
# primes. If every factor shows up at once (gcd = n) another base a is tried.
def pollardPMinus1Factor(n, limit=100000):
    for a in (2, 3, 5, 7, 11):
        b = a
        j = 2
        while j <= limit:
            # Raise to the next 100 powers, then take one gcd
            saved_b, saved_j = b, j
            for _ in range(100):
                if j > limit:
                    break
                b = pow(b, j, n)
                j += 1
            d = calcGCD((b - 1) % n, n)
            if d == 1:
                continue
            if d < n:
                return d
            # Every factor showed up inside this block: go through it one j at a time
            b, j = saved_b, saved_j
            for _ in range(100):
                if j > limit:
                    break
                b = pow(b, j, n)
                j += 1
                d = calcGCD((b - 1) % n, n)
                if d != 1:
                    break
            if 1 < d < n:
                return d
            break  # d = n for this base, so try the next base
    return None

# Shanks' square forms factorization (SQUFOF). It follows the continued fraction of
# sqrt(k * n) and stops when a denominator Q_i (i even) is a perfect square r^2. Then it
# walks the cycle backwards from the square root form, and the number P where the walk
# turns around gives gcd(P, n), a factor of n. Some k * n fail, so several small
# multipliers k are tried (the last few help numbers made only of 3, 5, 7 and 11). Each run takes about (k * n)^(1/4) steps, which is fast up to
# roughly 80 bits and far too slow beyond that.
SHANKS_MULTIPLIERS = [1, 3, 5, 7, 11, 15, 21, 33, 35, 55, 77, 105, 165, 231, 13, 17, 19, 23, 29, 31]

def shanksOneRun(n, k, limit):
    kn = k * n
    p0 = isqrt(kn)
    if p0 * p0 == kn:
        return None
    p_prev, q_prev, q = p0, 1, kn - p0 * p0

    # Forward: run until Q_i is a perfect square for an even i
    for i in range(2, limit + 2):
        b = (p0 + p_prev) // q
        p = b * q - p_prev
        q_next = q_prev + b * (p_prev - p)
        p_prev, q_prev, q = p, q, q_next
        if i % 2 == 0:
            r = isqrt(q)
            if r * r == q:
                break
    else:
        return None
    if r == 1:
        return None

    # Backward: start from the square root form and go until P stops changing
    b = (p0 - p_prev) // r
    p_prev = b * r + p_prev
    q_prev = r
    q = (kn - p_prev * p_prev) // q_prev
    for _ in range(limit):
        b = (p0 + p_prev) // q
        p = b * q - p_prev
        if p == p_prev:
            d = calcGCD(n, p)
            return d if 1 < d < n else None
        q_next = q_prev + b * (p_prev - p)
        p_prev, q_prev, q = p, q, q_next
    return None

def shanksFactor(n, limit=500000):
    for k in SHANKS_MULTIPLIERS:
        if calcGCD(n, k) != 1:  # a shared factor would only confuse the method
            continue
        d = shanksOneRun(n, k, limit)
        if d is not None:
            return d
    return None

FACTOR_METHODS = {1: "Fermat's method", 2: "Pollard rho", 3: "Pollard p-1", 4: "Shanks' square forms"}

# factor(n, m): returns a factor d of the composite number n with 1 < d < n.
#   m = 1 or "fermat"  - Fermat's method
#   m = 2 or "rho"     - Pollard rho
#   m = 3 or "p-1"     - Pollard p-1
#   m = 4 or "shanks"  - Shanks' square forms (also "squfof" or "square forms")
# limit (optional) changes how long the method runs: the number of x values for Fermat, the
# number of steps for rho, the largest j for p-1, and the steps per multiplier for Shanks.
# Returns None if the method gives up.
# An even n gives 2 and a perfect square gives its square root, for every method.
def factor(n, m, limit=None):
    if n < 4:
        raise ValueError("n must be a composite number")
    if n.bit_length() > MAX_FACTOR_BITS:
        raise ValueError(f"n is limited to {MAX_FACTOR_BITS} bits")
    if is_prime(n):
        raise ValueError("n must be composite, but it passed the primality tests")

    method = m
    if isinstance(m, str):
        name = m.lower().replace(" ", "")
        if "fermat" in name:
            method = 1
        elif "rho" in name:
            method = 2
        elif "p-1" in name or "p1" in name or "minus" in name:
            method = 3
        elif "shanks" in name or "squfof" in name or "square" in name:
            method = 4
    if method not in FACTOR_METHODS:
        raise ValueError("m must be 1 (Fermat), 2 (Pollard rho), 3 (Pollard p-1) or 4 (Shanks)")

    if n % 2 == 0:
        return 2
    root = isqrt(n)
    if root * root == n:
        return root

    if method == 1:
        return fermatFactor(n) if limit is None else fermatFactor(n, limit)
    if method == 2:
        return pollardRhoFactor(n) if limit is None else pollardRhoFactor(n, limit)
    if method == 3:
        return pollardPMinus1Factor(n) if limit is None else pollardPMinus1Factor(n, limit)
    return shanksFactor(n) if limit is None else shanksFactor(n, limit)

###############################################################################
# Sieve of Sundaram
###############################################################################
def sundaram(n):
    k_max = (n - 1) // 2
    marked = [False] * (k_max + 1)
    for i in range(1, k_max + 1):
        j = i
        while i + j + 2 * i * j <= k_max:
            marked[i + j + 2 * i * j] = True
            j += 1
    primes = [2] if n >= 2 else []
    primes += [2 * k + 1 for k in range(1, k_max + 1) if not marked[k]]
    return primes