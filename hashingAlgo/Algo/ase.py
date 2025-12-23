def simple_aes_encrypt(plaintext, key):
    result = ""
    for i in range(len(plaintext)):
        k = ord(key[i % len(key)])
        result += chr((ord(plaintext[i]) ^ k) + 2)
    return result


def simple_aes_decrypt(ciphertext, key):
    result = ""
    for i in range(len(ciphertext)):
        k = ord(key[i % len(key)])
        result += chr((ord(ciphertext[i]) - 2) ^ k)
    return result
