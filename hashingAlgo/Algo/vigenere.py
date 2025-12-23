def generate_key(msg, key):
     msg = msg.upper()
     key = key.upper()
     key = list(key)

     if len(msg) == len(key):
          return key
     else:
          # KEY = 3
          # HELLOWORLD  = 10
          # 10 - 3 = 7
          # 0 -> 6
          # KEYKEYKEYK
          for i in range(len(msg) - len(key)):
               key.append(key[i % len(key)])
     return "".join(key)


def encrypt_vigenere(msg, key):
     msg = msg.upper()
     key = generate_key(msg,key)
     encrypt_text = []

     for i in range(len(msg)):
          char = msg[i]
          if char.isupper():
               # A = 65
               # (ord(char)-65) + (ord(key[i]) - 65) = ord(char) + ord(key[i]) - 2*65
               # 0..25 (A=0, B=1, ...)
               encrypted_char = chr(((ord(char) - 65) + (ord(key[i]) - 65)) % 26 + 65)
               encrypt_text.append(encrypted_char)
          else:
               encrypt_text.append(char)
     return "".join(encrypt_text)

def decrypt_vigenere(cipher, key):
     cipher = cipher.upper()
     key = generate_key(cipher,key)
     decrypt_text = []

     for i in range(len(cipher)):
          char = cipher[i]
          if char.isupper():
               # A = 65 = ord('A')

               # Cipher 'C' (67)
               # Key 'E' (69)
               # 67 - 69 = -2
               # -2 + 26 = 24 -> "Y"  
               decrypted_char = chr((ord(char) - ord(key[i]) + 26) % 26 + 65)
               decrypt_text.append(decrypted_char)
          else:
               decrypt_text.append(char)
     return "".join(decrypt_text)


plaintext = "Thank You And"
keyword = "COVER"

cipher = encrypt_vigenere(plaintext, keyword)
decrypted = decrypt_vigenere(cipher, keyword)

print("Plaintext : ", plaintext)
print("Keyword   : ", keyword)
print("Ciphertext: ", cipher)
print("Decrypted : ", decrypted)