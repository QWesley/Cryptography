import unittest
from MyLibrary import *

class TestCipherProject(unittest.TestCase):
    def test_GCD_T1(self):
        res = calcGCD(48, 18)
        self.assertEqual(res, 6)

    def test_GCD_T2(self):
        res = calcGCD(56, 98)
        self.assertEqual(res, 14)

    def test_GCD_T3(self):
        res = calcGCD(17, 5)
        self.assertEqual(res, 1)

    def test_GCD_T4(self):
        res = calcGCD(100, 75)
        self.assertEqual(res, 25)

    def test_GCD_T5(self):
        res = calcGCD(12345678987654321, 100)
        self.assertEqual(res, 1)

    def test_ExtGCD_T1(self):
        gcd, x, y = extendedGCD(30, 20)

        self.assertEqual(gcd, 10)
        self.assertEqual(x, 1)
        self.assertEqual(y, -1)

    def test_ExtGCD_T2(self):
        gcd, x, y = extendedGCD(35, 15)

        self.assertEqual(gcd, 5)
        self.assertEqual(x, 1)
        self.assertEqual(y, -2)

    def test_ExtGCD_T3(self):
        gcd, x, y = extendedGCD(101, 10)

        self.assertEqual(gcd, 1)
        self.assertEqual(x, 1)
        self.assertEqual(y, -10)

    def test_ExtGCD_T4(self):
        gcd, x, y = extendedGCD(240, 46)

        self.assertEqual(gcd, 2)
        self.assertEqual(x, -9)
        self.assertEqual(y, 47)

    def test_ExtGCD_T5(self):
        gcd, x, y = extendedGCD(17, 13)

        self.assertEqual(gcd, 1)
        self.assertEqual(x, -3)
        self.assertEqual(y, 4)

if __name__ == '__main__':
    unittest.main()