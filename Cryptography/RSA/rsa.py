"""
Definition:
Choose two different large primes p and q and let n = p * q, so phi(n) = (p - 1)(q - 1).
Choose e with gcd(e, phi(n)) = 1 and let d be the inverse of e mod phi(n).

Public key:  (n, e)
Private key: d  (with p and q, which are needed to use the Chinese remainder theorem)

Encryption: c = m^e (mod n)       where 0 <= m < n
Decryption: m = c^d (mod n)

Python integers have no size limit, so numbers with hundreds or thousands of bits work with
no extra library. Every number is stored as a normal int.

Text is turned into bytes (UTF-8) and cut into blocks. Two modes are available:
    1. Padding on  - each block is padded the way PKCS#1 v1.5 does it: 00 02 (random bytes) 00 (data).
                     The random bytes mean the same message gives a different ciphertext each time.
    2. Padding off - "textbook RSA". The block is just the bytes of the message as a number.
                     The same message always gives the same ciphertext, which is weak.
A ciphertext is a list of hex blocks separated by spaces.

Factoring n gives p and q, which gives d. That is the attack: breakPublicKey uses the factor
function from cryptomath, so it only works on small keys (n of 128 bits or less).

READING GUIDE (for the comments in this file)
    * "x mod n" (written x % n in Python) is the remainder after dividing x by n.
    * Bits and bytes: a byte is 8 bits. "n.bit_length()" is how many bits it takes to
      write the number n in binary.
    * Shifts and masks, written out in words where they appear:
          1 << k   is the number 2 to the power k (a 1 followed by k zero bits)
          x >> 1   is x divided by 2, dropping the remainder
          x & 1    is the last bit of x (1 if x is odd, 0 if x is even)
          a | b    sets every bit that is set in either a or b
    * Bytes values (written b"...") are like text, but made of raw bytes.
"""

import secrets

from MyLibrary.cryptomath import calcGCD, findModInverse, is_prime, factor

# Values of e that are tried in order when no e is given
DEFAULT_E_VALUES = [65537, 257, 17, 5, 3]
MIN_KEY_BITS = 16


class RSA:
    def __init__(self):
        # The key (None until it is generated or set)
        self.n = None
        self.e = None
        self.d = None
        self.p = None
        self.q = None

        # Values for the Chinese remainder theorem: d mod (p - 1), d mod (q - 1), q^-1 mod p
        self.dp = None
        self.dq = None
        self.qinv = None

    ###########################################################################
    # Math helpers
    # (@staticmethod means the function does not use "self", so it needs no
    #  object: it can be called as RSA.modPow(...) or self.modPow(...))
    ###########################################################################
    @staticmethod
    def modPow(base, exp, mod):
        # Square and multiply: base^exp mod mod, using the bits of exp from the lowest up.
        # This is much faster than computing base^exp first and then taking the
        # remainder, because the numbers never get bigger than mod squared.
        #
        # Idea: base^exp is a product of base^1, base^2, base^4, base^8, ... one
        # for each 1 bit in exp. Squaring `base` each time gives those powers.
        if mod == 1:
            return 0

        result = 1
        base = base % mod

        while exp > 0:
            # if the last bit of exp a 1?
            if exp & 1:
                # then this power is part of the answer
                result = (result * base) % mod

            # square: base, base^2, base^4, ...
            base = (base * base) % mod
            # move on to the next bit of exp
            exp = exp >> 1

        return result

    @staticmethod
    def modInverse(a, n):
        # Uses findModInverse, but gives None (and prints nothing) when there is no inverse.
        # An inverse only exists when a and n share no common factor (gcd is 1).
        if calcGCD(a % n, n) != 1:
            return None

        return findModInverse(a, n)

    @staticmethod
    def generatePrime(bits):
        # A random prime with exactly `bits` bits. The top two bits are set so that
        # a product of two of these has exactly the bits that were asked for.
        while True:
            # Start from `bits` random bits, then force three bits to be 1:
            candidate = secrets.randbits(bits)

            # the highest bit: makes it exactly `bits` long
            top_bit = 1 << (bits - 1)
            # the next bit down: so p * q is not one bit short
            second_bit = 1 << (bits - 2)
            # the "| 1" makes it odd (primes are odd)
            candidate = candidate | top_bit | second_bit | 1

            if is_prime(candidate):
                # otherwise loop and try a new random number
                return candidate

    ###########################################################################
    # Setting the key
    ###########################################################################
    def hasPublicKey(self):
        if self.n is None:
            return False

        if self.e is None:
            return False

        return True

    def hasPrivateKey(self):
        if not self.hasPublicKey():
            return False

        if self.d is None:
            return False

        return True

    def hasPrimes(self):
        if self.p is None:
            return False

        if self.q is None:
            return False

        return True

    def setPublicKey(self, n, e):
        self.n = n
        self.e = e

        # A new public key means any old private values no longer belong to it
        self.d = None
        self.p = None
        self.q = None
        self.dp = None
        self.dq = None
        self.qinv = None

    def setPrivateKey(self, n, e, d, p=None, q=None):
        # p and q are optional. With them, decryption can use the Chinese remainder theorem.
        self.setPublicKey(n, e)
        self.d = d

        # Only keep p and q if they were given AND they really multiply to n
        if p is not None and q is not None:
            if p * q == n:
                self.p = p
                self.q = q
                self.makeCRTValues()

    def makeCRTValues(self):
        # Three numbers worked out once, to make every decryption faster
        self.dp = self.d % (self.p - 1)
        self.dq = self.d % (self.q - 1)
        self.qinv = findModInverse(self.q, self.p)

    def setKeyFromPrimes(self, p, q, e):
        # Build a key from chosen primes (for textbook examples). Returns an error message
        # as a string if the values do not work, otherwise None.
        if p == q:
            return "p and q must be different."

        if not is_prime(p) or not is_prime(q):
            return "p and q must both be prime."

        phi = (p - 1) * (q - 1)

        # e has to be strictly between 1 and phi(n)
        if e <= 1 or e >= phi:
            return "e must be between 1 and phi(n) = " + str(phi) + "."

        if calcGCD(e, phi) != 1:
            return "gcd(e, phi(n)) must be 1, but it is " + str(calcGCD(e, phi)) + "."

        # d is the inverse of e mod phi(n), so that e * d = 1 (mod phi(n))
        d = findModInverse(e, phi)
        self.setPrivateKey(p * q, e, d, p, q)

        return None

    def generateKeys(self, bits=1024, e=None):
        # Makes n with `bits` bits. If e is None the first of 65537, 257, 17, 5, 3 that works is used.
        if bits < MIN_KEY_BITS:
            raise ValueError(f"The key must be at least {MIN_KEY_BITS} bits")

        if e is not None and (e < 3 or e % 2 == 0):
            raise ValueError("e must be odd and at least 3")

        # Split the bits between the two primes (p gets the extra one if bits is odd).
        # // is division that drops the remainder.
        p_bits = (bits + 1) // 2
        q_bits = bits // 2

        # The e values to try: just the one the caller gave, or the default list
        if e is not None:
            choices = [e]
        else:
            choices = DEFAULT_E_VALUES

        while True:
            p = self.generatePrime(p_bits)
            q = self.generatePrime(q_bits)

            if p == q:
                continue  # start the loop again with new primes

            # If p and q are close, Fermat's method factors n quickly, so skip such pairs
            if bits >= 256 and abs(p - q).bit_length() < bits // 2 - 100:
                continue

            phi = (p - 1) * (q - 1)

            # Use the first e that is smaller than phi and shares no factor with it
            for candidate in choices:
                if candidate < phi and calcGCD(candidate, phi) == 1:
                    d = findModInverse(candidate, phi)
                    self.setPrivateKey(p * q, candidate, d, p, q)
                    return

            # No e worked. If the caller's own e is simply too big, no primes will fix that.
            if e is not None and e >= phi:
                raise ValueError("e is too large for this key size")

    ###########################################################################
    # Showing and saving the key
    ###########################################################################
    def keyBits(self):
        if self.n:
            return self.n.bit_length()

        return 0

    def blockSize(self):
        # Bytes in one block of the key: the byte length of n.
        # Adding 7 before dividing by 8 rounds UP to a whole number of bytes
        # (for example 9 bits needs 2 bytes: (9 + 7) // 8 = 2).
        return (self.n.bit_length() + 7) // 8

    def maxPlainBytes(self, padding=True):
        # How many message bytes fit in one block
        if padding:
            # Padding uses at least 11 bytes of every block (00 02, 8 random bytes, 00)
            room = self.blockSize() - 11

            if room < 0:
                room = 0
            return room

        # Without padding the number must stay below n, so the top bit is left free
        return (self.n.bit_length() - 1) // 8

    def showKey(self, show_private=True):
        print(f"Key size: {self.keyBits()} bits")
        print(f"n = {self.n}")
        print(f"e = {self.e}")

        if show_private and self.hasPrivateKey():
            print(f"d = {self.d}")

            if self.hasPrimes():
                print(f"p = {self.p}")
                print(f"q = {self.q}")

    # In the next functions, `with open(...) as f:` opens the file and closes it
    # again automatically when the block ends. "w" means write, "r" means read.
    # In an f-string, {self.n:x} writes the number in hex (base 16).
    def savePublicKey(self, filename):
        with open(filename, "w") as f:
            f.write(f"n={self.n:x}\ne={self.e:x}\n")

    def savePrivateKey(self, filename):
        with open(filename, "w") as f:
            f.write(f"n={self.n:x}\ne={self.e:x}\nd={self.d:x}\n")

            if self.hasPrimes():
                f.write(f"p={self.p:x}\nq={self.q:x}\n")

    def loadKey(self, filename):
        # Reads a file written by savePublicKey or savePrivateKey (hex values, one per line).
        # Returns True if the file gave at least n and e.
        values = {}  # a dictionary: name -> number, like {"n": 3233, "e": 17}

        try:
            with open(filename, "r") as f:
                for line in f:
                    if "=" in line:
                        # Split the line at the FIRST "=": "n=ab12" -> ["n", "ab12"]
                        parts = line.split("=", 1)
                        name = parts[0].strip().lower()
                        value = int(parts[1].strip(), 16)  # the 16 means "read as hex"
                        values[name] = value

        except (OSError, ValueError):
            # OSError = the file could not be opened, ValueError = a value was not hex
            return False

        if "n" not in values or "e" not in values:
            return False

        if "d" in values:
            # .get("p") gives the value for "p", or None if the file had no "p" line
            self.setPrivateKey(values["n"], values["e"], values["d"], values.get("p"), values.get("q"))
        else:
            self.setPublicKey(values["n"], values["e"])

        return True

    ###########################################################################
    # Encrypting and decrypting numbers
    ###########################################################################
    def encryptInt(self, m):
        # c = m^e mod n. Returns None if m is not in 0 .. n - 1
        if not self.hasPublicKey():
            return None

        if m < 0 or m >= self.n:
            return None

        return self.modPow(m, self.e, self.n)

    def decryptInt(self, c, use_crt=True):
        # With p and q known, the Chinese remainder theorem does two smaller powers
        # instead of one big one. The answer is the same.
        if not self.hasPrivateKey():
            return None

        if c < 0 or c >= self.n:
            return None

        if use_crt and self.hasPrimes():
            # Work out the answer mod p and mod q separately (smaller, faster numbers)
            m1 = self.modPow(c % self.p, self.dp, self.p)
            m2 = self.modPow(c % self.q, self.dq, self.q)
            # Then combine the two answers into the one answer mod n = p * q
            h = (self.qinv * (m1 - m2)) % self.p

            return m2 + h * self.q

        # The plain way: m = c^d mod n
        return self.modPow(c, self.d, self.n)

    ###########################################################################
    # Encrypting and decrypting text
    ###########################################################################
    def encryptText(self, text, padding=True):
        # Returns the ciphertext as hex blocks separated by spaces, or None if the key is too small
        if not self.hasPublicKey():
            return None

        # message bytes per block
        size = self.maxPlainBytes(padding)

        if size < 1:
            return None

        # text -> bytes
        data = text.encode("utf-8")
        # bytes per block of ciphertext
        k = self.blockSize()
        blocks = []

        # Go through the data `size` bytes at a time. max(len(data), 1) makes
        # sure an empty message still gives one (empty) block.
        stop = len(data)

        if stop < 1:
            stop = 1
        for start in range(0, stop, size):
            # the next piece of the message
            chunk = data[start:start + size]

            if padding:
                # Build the block  00 02 (random bytes) 00 (data)  exactly k bytes long.
                pad_len = k - 3 - len(chunk)

                # The random bytes must not be 0 (a 0 marks the end of the padding).
                # randbelow(255) gives 0 to 254, so adding 1 gives 1 to 255.
                pad_list = []

                for _ in range(pad_len):
                    pad_list.append(secrets.randbelow(255) + 1)

                # list of numbers -> bytes
                pad = bytes(pad_list)

                chunk = b"\x00\x02" + pad + b"\x00" + chunk

            # The block's bytes read as one big number ("big" = biggest byte first)
            number = int.from_bytes(chunk, "big")
            c = self.encryptInt(number)

            # Write c in hex, padded with leading zeros to 2 digits per byte.
            # (2 * k digits in total, so every block has the same length.)
            format_spec = "0" + str(2 * k) + "x"   # for example "0128x"
            blocks.append(format(c, format_spec))

        # Join the blocks into one string with a space between each
        return " ".join(blocks)

    def decryptText(self, cipher_hex, padding=True, use_crt=True):
        # Returns the text, or None if the key, the blocks or the padding are not right
        if not self.hasPrivateKey():
            return None

        k = self.blockSize()
        data = b""

        # Read each space separated hex block as a number
        blocks = []

        try:
            # .split() cuts the string at the spaces
            for piece in cipher_hex.split():
                blocks.append(int(piece, 16))

        except ValueError:
            # one of the pieces was not valid hex
            return None

        for c in blocks:
            m = self.decryptInt(c, use_crt)

            if m is None:
                return None

            if padding:
                # Turn the number back into exactly k bytes
                chunk = m.to_bytes(k, "big")

                # The block must be 00 02 (at least 8 non-zero bytes) 00 (data)
                if chunk[0] != 0 or chunk[1] != 2:
                    return None

                # Find the first 0 byte at or after position 2 (it marks the end of
                # the padding). .find gives -1 if there is none. Positions 2 to 9
                # are the 8 required random bytes, so the 0 must be at position 10 or later.
                end = chunk.find(b"\x00", 2)
                if end < 10:
                    return None

                # Keep everything after that 0 byte: the message
                data = data + chunk[end + 1:]
            else:
                # No padding: the number is the message bytes. Work out how many
                # bytes are needed to hold it (rounding up to whole bytes).
                length = (m.bit_length() + 7) // 8
                data = data + m.to_bytes(length, "big")

        # bytes -> text. Bytes that are not valid text become a "?" symbol.
        return data.decode("utf-8", errors="replace")

    ###########################################################################
    # Attack: factor n
    ###########################################################################
    def breakPublicKey(self, method=1):
        # Needs only n and e. Factors n with the chosen method (see factor in cryptomath),
        # then finds d the same way the owner would. Returns (p, q) if it worked, otherwise None.
        if not self.hasPublicKey():
            return None

        try:
            # a factor of n (one of the two primes)
            p = factor(self.n, method)

        except ValueError:
            return None

        if p is None:
            return None

        # the other prime
        q = self.n // p
        phi = (p - 1) * (q - 1)

        if calcGCD(self.e, phi) != 1:
            return None

        # Now we know phi(n), so work out d exactly like the key's owner did
        self.d = findModInverse(self.e, phi)

        # Store the smaller prime first
        if p < q:
            self.p = p
            self.q = q
        else:
            self.p = q
            self.q = p

        self.makeCRTValues()

        return self.p, self.q

    ###########################################################################
    # Self test
    ###########################################################################
    def verify(self):
        # The small example that is used in many textbooks: p = 61, q = 53, e = 17, m = 65
        check = RSA()
        check.setKeyFromPrimes(61, 53, 17)
        c = check.encryptInt(65)
        m = check.decryptInt(c)

        # The known right answers: n = 3233, d = 2753, 65 encrypts to 2790, and back to 65
        ok_small = False

        if check.n == 3233 and check.d == 2753 and c == 2790 and m == 65:
            ok_small = True

        if ok_small:
            small_status = "OK"
        else:
            small_status = "WRONG"

        print(f"p = 61, q = 53, e = 17: n = {check.n}, d = {check.d}, 65 -> {c} -> {m} {small_status}")

        # A new 512 bit key: a round trip both ways, and the Chinese remainder theorem against the plain power
        check.generateKeys(512)
        message = "RSA works for any text, even long ones that need more than one block."
        sample = 12345678901234567890123456789012345678901234567890

        # Decrypt the same ciphertext with the CRT way and the plain way:
        # both must give back the original number.
        encrypted_sample = check.encryptInt(sample)
        with_crt = check.decryptInt(encrypted_sample)
        without_crt = check.decryptInt(encrypted_sample, False)
        same = False

        if with_crt == sample and without_crt == sample:
            same = True

        # Encrypt then decrypt the message with padding, and without padding
        ok_padded = (check.decryptText(check.encryptText(message)) == message)
        ok_plain = (check.decryptText(check.encryptText(message, False), False) == message)

        if ok_padded:
            padded_status = "OK"
        else:
            padded_status = "WRONG"
        if ok_plain:
            plain_status = "OK"
        else:
            plain_status = "WRONG"
        if same:
            same_status = "OK"
        else:
            same_status = "WRONG"

        print(f"512 bit key: padded text {padded_status}, "
              f"textbook text {plain_status}, "
              f"CRT and plain power agree {same_status}")

        return ok_small and ok_padded and ok_plain and same