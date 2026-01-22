from math import prod

def modinv(a, m):
    # Extended Euclidean Algorithm
    def egcd(a, b):
        if b == 0:
            return a, 1, 0
        g, x1, y1 = egcd(b, a % b)
        return g, y1, x1 - (a // b) * y1

    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("No modular inverse")
    return x % m

# Known RSA parameters
p = int("173752340092030034679974205092624585670503027143666979140926396316925966745762701217795208766939416575171100908557713037815803143414918037886983054186371666136173292273633038510624224375452939673108392931585317959449637197307335946939254037842429167262701364118485739780978139683447658744881828499830820683111")
q = int("173752340092030034679974205092624585670503027143666979140926396316925966745762701217795208766939416575171100908557713037815803143414918037886983054186371666136173292273633038510624224375452939673108392931585317959449637197307335946939254037842429167262701364118485739780978139683447658744881828499830820683083")
e = 65537

cipher_bytes = (
b"X\xe7\xe3J\xde\x1a[9\xf2\xb4c\x1c:t}\xd7\x86y\xe8\x08U\xbcRr\x98\x92<\x1ei\x80\x9a\xba2\x88\xa70\\^\xbc\xd4jGgI<\xcf\xb0Q\xbc\x16\xb53\x94\x81,3\xb3\xad\xc7\x9e\xc3\xd0\x14+\xd2\x9ba{\xc8\xee\x18!\x9d\xea\xc4S3@kJ\xdb\x00\x82\xa2_\x1cc\xcby\xda\xa5%\xbbK!\x1e*>\xb18\xc12\xcb\x8eu#\xabi\xc0\xe4\x08\xa6\x94#\xd7\xbb@\x1d\x06\x8c#\x9d.\x11\x87f\xc3\xe1\xa2\xe2\xfa\x14\x9b\xd6\x87:Vs\xb6-\x05\xeb<\xa2h\xd0\xbatL\xb6\xeaq\xbc\xd8'hJ\xea\xbdhIki\n\xfb>\x99b\x9c\x87\xfeQ\x8a\xd3X\x81\xd9\x85>AB\x84\r\x1c\xacgv\xf6\x19Ae\xec\xa0\x86\x90\x96H>1\x02\xb0\x8d\xd5dio\x96H=|\xe0\xba4\xab\xd3\xaa\xbc\xc4d{\xae\x04s\xc9\x17R \xa5AR7\x86\xf1\x95\xbf\xa4\xa31\x06\x17[\xdb\xd1\x1f5F\x91\x9b\x9b'\xee;\xa0@g\xaa"
)

# Convert ciphertext to integer
c = int.from_bytes(cipher_bytes, "big")

# Compute modulus and private exponent
n = p * q
phi = (p - 1) * (q - 1)
d = modinv(e, phi)

# RSA decryption
m = pow(c, d, n)

# Convert decrypted integer to bytes
k = (n.bit_length() + 7) // 8  # byte length of modulus
plaintext = m.to_bytes(k, "big")

# Remove PKCS#1 v1.5 padding if present
if plaintext[0] == 0 and plaintext[1] == 2:
    sep_index = plaintext.find(b'\x00', 2)
    if sep_index > 0:
        plaintext = plaintext[sep_index + 1:]

print("Decrypted message:", plaintext)
