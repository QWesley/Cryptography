def calcGCD(a, b):
    if b >= 1:
        # print(f"{a} = {int(a / b)}({b}) + {a % b}")
        return calcGCD(b, a % b)
    else:
        # print(f"GCD: {a}")
        return a

def extendedGCD(a, n):
    print("finished Extended GCD")

def findModInverse(a, n):
    print("finish Mod Inverse")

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