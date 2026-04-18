def chi_square_uniform_bytes(data: bytes) -> float:
    """
    Chi-square statistic vs. uniform distribution over 256 byte values.
    Higher values mean the distribution differs from uniform.
    """
    if not data:
        return 0.0
    expected = len(data) / 256.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    chi2 = 0.0
    for obs in counts:
        diff = obs - expected
        chi2 += (diff * diff) / expected
    return chi2

def main(path: str):
    with open(path, "rb") as f:
        data = f.read()
    chi2 = chi_square_uniform_bytes(data)
    print(f"Chi-square statistic: {chi2:.6f}")

if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("Usage: python chi_square.py <file>")
        raise SystemExit(1)
    main(sys.argv[1])
