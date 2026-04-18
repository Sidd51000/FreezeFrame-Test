import math
from collections import Counter

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy

def main(path: str):
    with open(path, "rb") as f:
        data = f.read()
    h = shannon_entropy(data)
    print(f"Shannon entropy (bits/byte): {h:.6f}")

if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("Usage: python entropy.py <file>")
        raise SystemExit(1)
    main(sys.argv[1])
