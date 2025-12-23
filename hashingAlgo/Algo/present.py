# def simple_present_encrypt(plaintext, key):
#     cipher = ""
#     for i in range(len(plaintext)):
#         cipher += chr((ord(plaintext[i]) + ord(key[i % len(key)])) % 256)
#     return cipher


# def simple_present_decrypt(ciphertext, key):
#     plain = ""
#     for i in range(len(ciphertext)):
#         plain += chr((ord(ciphertext[i]) - ord(key[i % len(key)])) % 256)
#     return plain


def simple_present_encrypt_numeric(plaintext, key):
    """Encrypt and return numeric values (0-255) as a list"""
    cipher_nums = []
    for i in range(len(plaintext)):
        cipher_nums.append((ord(plaintext[i]) + ord(key[i % len(key)])) % 256)
    return cipher_nums  # returns list of numbers


def simple_present_decrypt_numeric(cipher_nums, key):
    """Decrypt numeric values back to plaintext"""
    plain = ""
    for i in range(len(cipher_nums)):
        plain += chr((cipher_nums[i] - ord(key[i % len(key)])) % 256)
    return plain
