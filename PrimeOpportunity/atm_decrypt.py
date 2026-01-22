from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import gmpy2
from math import isqrt

# ---------- Paste values from ATM output here ----------

N = int("PASTE_N_HERE")
e = 65537

encrypted_pin = b"PASTE_ENCRYPTED_PIN_BYTES_HERE"

# -----------------------------------------------------


def fermat_factor(n):
    a = gmpy2.isqrt(n)
    b2 = gmpy2.square(a) - n
    while not gmpy2.is_square(b2):
        a += 1
        b2 = gmpy2.square(a) - n
    p = a + gmpy2.isqrt(b2)
    q = a - gmpy2.isqrt(b2)
    return int(p), int(q)


def decrypt_pin(ciphertext: bytes, private_key):
    cipher = PKCS1_OAEP.new(private_key)
    plain = cipher.decrypt(ciphertext)
    return int(plain, base=16)


def main():
    print("[+] Factoring N...")
    p, q = fermat_factor(N)

    print("[+] p =", p)
    print("[+] q =", q)

    phi = gmpy2.lcm(p - 1, q - 1)
    d = int(gmpy2.invert(e, phi))

    private_key = RSA.construct((N, e, d, p, q), consistency_check=True)

    print("[+] Decrypting PIN...")
    pin = decrypt_pin(encrypted_pin, private_key)

    print(f"[+] ATM PIN RECOVERED: {pin}")


if __name__ == "__main__":
    main()
