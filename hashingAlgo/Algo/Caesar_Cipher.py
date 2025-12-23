import string

ALPHABET = string.ascii_uppercase


# ------------------- ENCRYPTION FUNCTION -------------------
def caesar_encrypt(plaintext, shift):
    plaintext = plaintext.upper()
    ciphertext = ""

    for char in plaintext:
        if char in ALPHABET:
            # Find the position (index) of the current letter
            index = ALPHABET.index(char)
            # Shift the position by the given amount (wrap around using modulo 26)
            shifted_index = (index + shift) % 26
            # Append the encrypted letter to the ciphertext
            ciphertext += ALPHABET[shifted_index]
        else:
            ciphertext += char

    return ciphertext


# ------------------- DECRYPTION FUNCTION -------------------
def caesar_decrypt(ciphertext, shift):
    return caesar_encrypt(ciphertext, -shift)


# ------------------- TESTING THE CAESAR CIPHER -------------------
# shift = int(input("Enter shift value (e.g., 3): "))
# message = "HELLO WORLD"
# encrypted = caesar_encrypt(message, shift)
# decrypted = caesar_decrypt(encrypted, shift)

# print("\nShift:", shift)
# print("Plaintext:", message)
# print("Encrypted:", encrypted)
# print("Decrypted:", decrypted)
