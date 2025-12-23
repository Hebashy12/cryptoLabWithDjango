# Import the 'secrets' module to generate cryptographically secure random numbers
import secrets

def generate_otp_key(length): 
     return bytearray(secrets.randbits(8) for _ in range(length))

def otp_encrypt(plaintext, key):
     if isinstance(plaintext, str):
          plaintext = plaintext.encode('utf-8')

     if len(key) < len(plaintext):
          raise ValueError("OTP key must be at least as long as the plaintext")

     ciphertext = bytearray()

     for i in range(len(plaintext)):
          ciphertext.append(plaintext[i] ^ key[i])

     return ciphertext


# --------------------------------------------------------------------------------
def otp_decrypt(ciphertext, key):
     if len(key) < len(ciphertext):
          raise ValueError("OTP key must be at least as long as the ciphertext")

     plaintext = bytearray()

     for i in range(len(ciphertext)):
          plaintext.append(ciphertext[i] ^ key[i])

     return plaintext

# --------------------------------------------------------------------------------
text = "My Name is Ali"
text_bytes = text.encode('utf-8')

key = generate_otp_key(20)
print(f"Key: {list(key)}")

print("-" * 100)

cipher_text = otp_encrypt(text, key)
print(f"Encrypted Text (decimal): {list(cipher_text)}")
print("Encrypted Text (hex):", cipher_text.hex())

print("-" * 100)

plain_text = otp_decrypt(cipher_text, key)
print(f"Decrypted Text (decimal): {list(plain_text)}")
print("Decrypted Text (hex):", plain_text.hex())
print("Decrypted Text (string):", plain_text.decode('utf-8'))




