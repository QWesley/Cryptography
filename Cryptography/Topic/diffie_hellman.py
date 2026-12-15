"""
Definition:
Diffie-Hellman lets two people (Alice and Bob) agree on a shared secret number while
talking only over a channel that an eavesdropper (Eve) can read completely.

Public values, chosen by anyone and seen by everyone:
    p: a large prime
    g: a generator (primitive root) of Z_p*, so powers of g hit every value 1..p-1

Secret values, never sent:
    a: Alice's secret exponent
    b: Bob's secret exponent

Exchange:   Alice sends A = g^a (mod p)
            Bob sends B = g^b (mod p)

Shared key: Alice computes s = B^a (mod p) = g^(ab) (mod p)
            Bob computes s = A^b (mod p) = g^(ab) (mod p)

Both get the same number because exponents multiply in either order:
    - (g^b)^a = g^(ab) = (g^a)^b.

Why Eve cannot do the same: she sees p, g, A and B, but to get g^(ab) she needs a or b.
Getting a from A = g^a (mod p) is the discrete logarithm problem, which has no fast
method for a large p. (She cannot just multiply A and B: A * B = g^(a+b), not g^(ab).)

Weaknesses worth knowing:
    1. A small p is easy to break: Eve just tries every exponent (see bruteForceSecret).
    2. Plain Diffie-Hellman does not prove who you are talking to. A "man in the middle"
       can run one exchange with Alice and another with Bob, and read everything.
       Signatures or certificates are needed on top of it.
    3. The shared number is a number, not a ready made key. Real systems hash it first.

This is the same group arithmetic as RSA (modular exponentiation), which is why the
file sits next to rsa.py.
"""

import secrets

from MyLibrary.cryptomath import is_prime

MIN_PRIME_BITS = 8


class DiffieHellman:
    def __init__(self):
        # Public parameters (None until they are generated or set)
        self.p = None
        self.g = None

        # Each person's secret exponent and public value
        self.a = None   # Alice's secret
        self.b = None   # Bob's secret
        self.A = None   # Alice's public value, g^a mod p
        self.B = None   # Bob's public value,   g^b mod p

        # The agreed secret (both sides get this)
        self.shared = None

    ###########################################################################
    # Setting the public parameters p and g
    ###########################################################################
    def hasParameters(self):
        return self.p is not None and self.g is not None

    def isGenerator(self, g, p):
        """
        True if g is a primitive root mod p, meaning its powers reach every number
        1..p-1. A generator makes the public values A and B spread over the whole group,
        so Eve gets no shortcut by knowing they lie in a small corner of it.

        Checking all p-1 powers is far too slow for a big p. Instead use this fact:
        g is a primitive root exactly when g^((p-1)/r) != 1 (mod p) for every prime r that
        divides p - 1. Factoring p - 1 is the hard part, so for a "safe prime"
        p = 2q + 1 (q prime) the only prime factors of p - 1 are 2 and q, which makes
        this test two lines long. That is why generateParameters makes safe primes.
        """
        if not 1 < g < p - 1:
            return False

        # Prime factors of p - 1, found by trial division (fine for small p, and for
        # a safe prime the loop is replaced by the shortcut below)
        factors = self.primeFactors(p - 1)

        return all(pow(g, (p - 1) // r, p) != 1 for r in factors)

    def primeFactors(self, n):
        # Trial division. Only called for small p and for the "is this a safe prime" check.
        if n > 10 ** 12:
            # For a big p the program generates a safe prime itself, so p - 1 = 2 * q.
            q = n // 2
            return {2, q} if n % 2 == 0 and is_prime(q) else set()

        factors, d = set(), 2

        while d * d <= n:
            while n % d == 0:
                factors.add(d)
                n //= d
            d += 1

        if n > 1:
            factors.add(n)

        return factors

    def generateSafePrime(self, bits):
        # Find a prime p = 2q + 1 where q is also prime, with p having `bits` bits.
        # Why: it makes the group order p - 1 = 2q, so there are only two small
        # subgroups to avoid, and finding a generator is easy (see isGenerator).
        while True:
            q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
            p = 2 * q + 1

            if p.bit_length() == bits and is_prime(q) and is_prime(p):
                return p

    def generateParameters(self, bits=64):
        # Makes a random safe prime p of `bits` bits and a generator g.
        if bits < MIN_PRIME_BITS:
            raise ValueError(f"The prime must be at least {MIN_PRIME_BITS} bits")

        p = self.generateSafePrime(bits)

        # Try g = 2, 3, 4, ... until one is a generator. About half of all numbers are.
        g = 2

        while not self.isGenerator(g, p):
            g += 1

        self.setParameters(p, g)

    def setParameters(self, p, g):
        # For textbook examples. Returns an error message as a string if p and g do not
        # work, otherwise None.
        if not is_prime(p):
            return "p must be prime."

        if not 1 < g < p - 1:
            return "g must be between 1 and p - 1."

        if p <= 2000 and not self.isGenerator(g, p):
            return "g must be a primitive root of p (its powers must reach every number 1 to p - 1)."

        self.p, self.g = p, g
        self.a = self.b = self.A = self.B = self.shared = None

        return None
    ###########################################################################
    # End of setting the parameters
    ###########################################################################

    ###########################################################################
    # Alice's side and Bob's side
    ###########################################################################
    def makeSecret(self):
        # A random secret exponent from 2 to p - 2. It must come from a real random
        # source (secrets, not random): anyone who guesses it learns the key.
        return 2 + secrets.randbelow(self.p - 3)

    def setAliceSecret(self, a=None):
        if not self.hasParameters():
            return None
        self.a = a if a is not None else self.makeSecret()
        # Alice's public value. pow(g, a, p) does fast modular exponentiation, so even a
        # 2000 bit exponent takes a blink, while going backwards (the discrete log) does not.
        self.A = pow(self.g, self.a, self.p)
        return self.A

    def setBobSecret(self, b=None):
        if not self.hasParameters():
            return None
        self.b = b if b is not None else self.makeSecret()
        self.B = pow(self.g, self.b, self.p)
        return self.B

    def computeShared(self):
        # Alice combines Bob's PUBLIC value with her SECRET, Bob does the reverse. They
        # arrive at the same number, g^(ab), without it ever being sent.
        if self.a is None or self.b is None:
            return None
        from_alice = pow(self.B, self.a, self.p)
        from_bob = pow(self.A, self.b, self.p)
        if from_alice != from_bob:  # cannot happen if the math is right; a safety net
            return None
        self.shared = from_alice
        return self.shared

    def sharedKeyBytes(self, length=16):
        # The shared number is not uniformly random bytes, so real systems pass it through
        # a hash or key derivation function before using it as a cipher key. SHA-256 from
        # the standard library does that here. Gives `length` bytes (up to 32) as hex.
        import hashlib
        if self.shared is None:
            return None
        size = (self.p.bit_length() + 7) // 8
        digest = hashlib.sha256(self.shared.to_bytes(size, "big")).digest()
        return digest[:length].hex().upper()
    ###########################################################################
    # End of Alice and Bob
    ###########################################################################

    ###########################################################################
    # Attack: Eve finds the secret by brute force (discrete logarithm)
    ###########################################################################
    def bruteForceSecret(self, public_value, limit=10 ** 7):
        # Eve knows p, g and A = g^a. She tries a = 1, 2, 3, ... until g^a = A.
        # This takes up to p - 1 steps, so it is fine for a small p and hopeless for a
        # large one. That gap is the entire security of Diffie-Hellman.
        # Returns the exponent, or None if she gave up after `limit` steps.
        if not self.hasParameters():
            return None
        value = 1
        for exponent in range(1, min(limit, self.p - 1) + 1):
            value = (value * self.g) % self.p
            if value == public_value:
                return exponent
        return None

    def breakExchange(self, limit=10 ** 7):
        # Eve reads A and B off the wire, finds Alice's exponent a, then does what Bob
        # would do: B^a = g^(ab). Returns the shared secret she recovered, or None.
        if self.A is None or self.B is None:
            return None
        found = self.bruteForceSecret(self.A, limit)
        if found is None:
            return None
        return pow(self.B, found, self.p)
    ###########################################################################
    # End of the attack
    ###########################################################################

    ###########################################################################
    # Check against known values
    ###########################################################################
    def verify(self):
        # The small textbook example: p = 23, g = 5, Alice picks 6, Bob picks 15.
        # A = 5^6 mod 23 = 8, B = 5^15 mod 23 = 19, shared = 19^6 mod 23 = 8^15 mod 23 = 2
        check = DiffieHellman()
        check.setParameters(23, 5)
        check.setAliceSecret(6)
        check.setBobSecret(15)
        check.computeShared()
        ok_small = (check.A, check.B, check.shared) == (8, 19, 2)
        print(f"p = 23, g = 5, a = 6, b = 15: A = {check.A}, B = {check.B}, "
              f"shared = {check.shared} {'OK' if ok_small else 'WRONG'}")

        # Eve breaks that tiny exchange by trying every exponent
        ok_attack = check.breakExchange() == check.shared
        print(f"Eve's brute force finds the shared secret {'OK' if ok_attack else 'WRONG'}")

        # A fresh 128 bit exchange with random secrets: both sides must agree
        big = DiffieHellman()
        big.generateParameters(128)
        big.setAliceSecret()
        big.setBobSecret()
        ok_big = big.computeShared() is not None and big.shared == pow(big.A, big.b, big.p)
        print(f"128 bit prime, random secrets: both sides agree {'OK' if ok_big else 'WRONG'}")
        return ok_small and ok_attack and ok_big
    ###########################################################################
    # End of the check
    ###########################################################################