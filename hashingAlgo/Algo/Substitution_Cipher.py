import string

ALPHABET = string.ascii_uppercase
# Example substitution table (A→Q, B→W, C→E, D→R, ...)
sub_table = dict(zip(ALPHABET, "QWERTYUIOPASDFGHJKLZXCVBNM"))

# ------------------- ENCRYPTION FUNCTION -------------------
def substitution_encrypt(plaintext, sub_table):
     """Encrypts plaintext using a substitution cipher.
     sub_table is a dictionary mapping each letter in ALPHABET to its substitute.
     """
     plaintext = plaintext.upper()
     ciphertext = ""

     for char in plaintext:
          if char in sub_table:
               ciphertext += sub_table[char]
          else:
               ciphertext += char
     return ciphertext

# ------------------- DECRYPTION FUNCTION -------------------
def substitution_decrypt(ciphertext, sub_table):
     """Decrypts ciphertext using the inverse substitution table."""
     inv_table = {v: k for k, v in sub_table.items()}
     plaintext = ""

     for char in ciphertext:
          if char in inv_table:
               plaintext += inv_table[char]
          else:
               plaintext += char
     return plaintext

# ------------------- TESTING THE CAESAR CIPHER -------------------
message = "HELLO WORLD"
encrypted = substitution_encrypt(message, sub_table)
decrypted = substitution_decrypt(encrypted, sub_table)

print("Substitution Table:", sub_table)
print("Plaintext:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)
