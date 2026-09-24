import unittest
from Basic_Number_Theory.basix_number_theory import *

class TestCipherProject(unittest.TestCase):
    def test_GCD_Test_1(self):
        res = calcGCD(48, 18)
        self.assertEqual(res, 6)

    def test_GCD_Test_2(self):
        res = calcGCD(56, 98)
        self.assertEqual(res, 14)

    def test_GCD_Test_3(self):
        res = calcGCD(17, 5)
        self.assertEqual(res, 1)

    def test_GCD_Test_4(self):
        res = calcGCD(100, 75)
        self.assertEqual(res, 25)

    def test_GCD_Test_5(self):
        res = calcGCD(12345678987654321, 100)
        self.assertEqual(res, 1)

if __name__ == '__main__':
    unittest.main()