import struct
import binascii

# DES constants
INITIAL_PERMUTATION = [
    58,
    50,
    42,
    34,
    26,
    18,
    10,
    2,
    60,
    52,
    44,
    36,
    28,
    20,
    12,
    4,
    62,
    54,
    46,
    38,
    30,
    22,
    14,
    6,
    64,
    56,
    48,
    40,
    32,
    24,
    16,
    8,
    57,
    49,
    41,
    33,
    25,
    17,
    9,
    1,
    59,
    51,
    43,
    35,
    27,
    19,
    11,
    3,
    61,
    53,
    45,
    37,
    29,
    21,
    13,
    5,
    63,
    55,
    47,
    39,
    31,
    23,
    15,
    7,
]

FINAL_PERMUTATION = [
    40,
    8,
    48,
    16,
    56,
    24,
    64,
    32,
    39,
    7,
    47,
    15,
    55,
    23,
    63,
    31,
    38,
    6,
    46,
    14,
    54,
    22,
    62,
    30,
    37,
    5,
    45,
    13,
    53,
    21,
    61,
    29,
    36,
    4,
    44,
    12,
    52,
    20,
    60,
    28,
    35,
    3,
    43,
    11,
    51,
    19,
    59,
    27,
    34,
    2,
    42,
    10,
    50,
    18,
    58,
    26,
    33,
    1,
    41,
    9,
    49,
    17,
    57,
    25,
]

EXPANSION_TABLE = [
    32,
    1,
    2,
    3,
    4,
    5,
    4,
    5,
    6,
    7,
    8,
    9,
    8,
    9,
    10,
    11,
    12,
    13,
    12,
    13,
    14,
    15,
    16,
    17,
    16,
    17,
    18,
    19,
    20,
    21,
    20,
    21,
    22,
    23,
    24,
    25,
    24,
    25,
    26,
    27,
    28,
    29,
    28,
    29,
    30,
    31,
    32,
    1,
]

S_BOXES = [
    # S1
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    # S2
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    # S3
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    # S4
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    # S5
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    # S6
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    # S7
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    # S8
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]

P_BOX = [
    16,
    7,
    20,
    21,
    29,
    12,
    28,
    17,
    1,
    15,
    23,
    26,
    5,
    18,
    31,
    10,
    2,
    8,
    24,
    14,
    32,
    27,
    3,
    9,
    19,
    13,
    30,
    6,
    22,
    11,
    4,
    25,
]


def permute(block, table):
    """Permute bits according to the given table"""
    result = 0
    for i, pos in enumerate(table):
        if (block >> (64 - pos)) & 1:
            result |= 1 << (len(table) - 1 - i)
    return result


def expand(block):
    """Expand 32-bit block to 48-bit using expansion table"""
    result = 0
    for i, pos in enumerate(EXPANSION_TABLE):
        if (block >> (32 - pos)) & 1:
            result |= 1 << (47 - i)
    return result


def s_box_substitution(block):
    """Apply S-box substitution to 48-bit block"""
    result = 0
    for i in range(8):
        # Extract 6 bits for this S-box
        bits = (block >> (42 - i * 6)) & 0x3F
        row = ((bits & 0x20) >> 4) | (bits & 0x01)
        col = (bits >> 1) & 0x0F
        s_val = S_BOXES[i][row][col]
        result = (result << 4) | s_val
    return result


def p_box_permutation(block):
    """Apply P-box permutation to 32-bit block"""
    result = 0
    for i, pos in enumerate(P_BOX):
        if (block >> (32 - pos)) & 1:
            result |= 1 << (31 - i)
    return result


def generate_subkeys(key):
    """Generate 16 subkeys from 64-bit key"""
    # PC-1 permutation (56-bit)
    pc1 = [
        57,
        49,
        41,
        33,
        25,
        17,
        9,
        1,
        58,
        50,
        42,
        34,
        26,
        18,
        10,
        2,
        59,
        51,
        43,
        35,
        27,
        19,
        11,
        3,
        60,
        52,
        44,
        36,
        63,
        55,
        47,
        39,
        31,
        23,
        15,
        7,
        62,
        54,
        46,
        38,
        30,
        22,
        14,
        6,
        61,
        53,
        45,
        37,
        29,
        21,
        13,
        5,
        28,
        20,
        12,
        4,
    ]

    # PC-2 permutation (48-bit)
    pc2 = [
        14,
        17,
        11,
        24,
        1,
        5,
        3,
        28,
        15,
        6,
        21,
        10,
        23,
        19,
        12,
        4,
        26,
        8,
        16,
        7,
        27,
        20,
        13,
        2,
        41,
        52,
        31,
        37,
        47,
        55,
        30,
        40,
        51,
        45,
        33,
        48,
        44,
        49,
        39,
        56,
        34,
        53,
        46,
        42,
        50,
        36,
        29,
        32,
    ]

    # Left rotation schedule
    rotations = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

    # Apply PC-1
    key_perm = 0
    for i, pos in enumerate(pc1):
        if (key >> (64 - pos)) & 1:
            key_perm |= 1 << (55 - i)

    # Split into left and right halves
    left = (key_perm >> 28) & 0x0FFFFFFF
    right = key_perm & 0x0FFFFFFF

    subkeys = []
    for round_num in range(16):
        # Rotate left and right halves
        left = (
            (left << rotations[round_num]) | (left >> (28 - rotations[round_num]))
        ) & 0x0FFFFFFF
        right = (
            (right << rotations[round_num]) | (right >> (28 - rotations[round_num]))
        ) & 0x0FFFFFFF

        # Combine halves
        combined = (left << 28) | right

        # Apply PC-2
        subkey = 0
        for i, pos in enumerate(pc2):
            if (combined >> (56 - pos)) & 1:
                subkey |= 1 << (47 - i)
        subkeys.append(subkey)

    return subkeys


def des_round(left, right, subkey):
    """One round of DES"""
    # Expand right half
    expanded = expand(right)

    # XOR with subkey
    xored = expanded ^ subkey

    # S-box substitution
    substituted = s_box_substitution(xored)

    # P-box permutation
    permuted = p_box_permutation(substituted)

    # XOR with left half
    new_right = left ^ permuted

    return right, new_right


def pad_text(text):
    """Pad text to be multiple of 8 bytes (64 bits)"""
    padding_len = 8 - (len(text) % 8)
    padding = chr(padding_len) * padding_len
    return text + padding


def unpad_text(text):
    """Remove padding from text"""
    padding_len = ord(text[-1])
    return text[:-padding_len]


def text_to_blocks(text):
    """Convert text to 64-bit blocks"""
    blocks = []
    for i in range(0, len(text), 8):
        block = text[i : i + 8]
        if len(block) < 8:
            block = block.ljust(8, "\0")
        blocks.append(struct.unpack(">Q", block.encode())[0])
    return blocks


def blocks_to_text(blocks):
    """Convert 64-bit blocks to text"""
    text = ""
    for block in blocks:
        text += struct.pack(">Q", block).decode().replace("\0", "")
    return text


def simple_des_encrypt(plaintext, key):
    """
    Encrypt plaintext using DES
    plaintext: string (any length)
    key: string (8 characters for 64-bit key)
    returns: hex string of ciphertext
    """
    # Ensure key is 8 bytes
    if len(key) != 8:
        raise ValueError("DES key must be exactly 8 characters")

    # Convert key to 64-bit integer
    key_bytes = key.encode()
    if len(key_bytes) > 8:
        key_bytes = key_bytes[:8]
    elif len(key_bytes) < 8:
        key_bytes = key_bytes.ljust(8, b"\0")
    key_int = struct.unpack(">Q", key_bytes)[0]

    # Pad plaintext
    padded_text = pad_text(plaintext)

    # Convert to blocks
    blocks = text_to_blocks(padded_text)

    # Generate subkeys
    subkeys = generate_subkeys(key_int)

    # Encrypt each block
    encrypted_blocks = []
    for block in blocks:
        # Initial permutation
        block = permute(block, INITIAL_PERMUTATION)

        # Split into left and right halves
        left = block >> 32
        right = block & 0xFFFFFFFF

        # 16 rounds
        for i in range(16):
            left, right = des_round(left, right, subkeys[i])

        # Final swap and combine
        final_block = (right << 32) | left

        # Final permutation
        final_block = permute(final_block, FINAL_PERMUTATION)
        encrypted_blocks.append(final_block)

    # Convert blocks to hex string
    cipher_hex = "".join(f"{block:016x}" for block in encrypted_blocks)
    return cipher_hex


def simple_des_decrypt(ciphertext, key):
    """
    Decrypt ciphertext using DES
    ciphertext: hex string
    key: string (8 characters for 64-bit key)
    returns: decrypted plaintext
    """
    # Ensure key is 8 bytes
    if len(key) != 8:
        raise ValueError("DES key must be exactly 8 characters")

    # Convert key to 64-bit integer
    key_bytes = key.encode()
    if len(key_bytes) > 8:
        key_bytes = key_bytes[:8]
    elif len(key_bytes) < 8:
        key_bytes = key_bytes.ljust(8, b"\0")
    key_int = struct.unpack(">Q", key_bytes)[0]

    # Convert hex string to blocks
    if len(ciphertext) % 16 != 0:
        raise ValueError("Invalid ciphertext length")

    encrypted_blocks = []
    for i in range(0, len(ciphertext), 16):
        block_hex = ciphertext[i : i + 16]
        encrypted_blocks.append(int(block_hex, 16))

    # Generate subkeys in reverse order for decryption
    subkeys = generate_subkeys(key_int)
    subkeys = subkeys[::-1]  # Reverse for decryption

    # Decrypt each block
    decrypted_blocks = []
    for block in encrypted_blocks:
        # Initial permutation
        block = permute(block, INITIAL_PERMUTATION)

        # Split into left and right halves
        left = block >> 32
        right = block & 0xFFFFFFFF

        # 16 rounds (with reversed subkeys)
        for i in range(16):
            left, right = des_round(left, right, subkeys[i])

        # Final swap and combine
        final_block = (right << 32) | left

        # Final permutation
        final_block = permute(final_block, FINAL_PERMUTATION)
        decrypted_blocks.append(final_block)

    # Convert blocks to text
    decrypted_text = blocks_to_text(decrypted_blocks)

    # Remove padding
    plaintext = unpad_text(decrypted_text)
    return plaintext


# Alternative simpler version (if you want to keep the simple XOR but fix it)
def simple_des_encrypt_simple(plaintext, key):
    """
    Simple DES-like encryption using XOR with key expansion
    Maintains same signature as original
    """
    ciphertext = ""
    # Ensure key is at least 8 characters
    key = key.ljust(8, "0")[:8]

    # Simple key expansion to match text length
    expanded_key = ""
    while len(expanded_key) < len(plaintext):
        expanded_key += key

    for i in range(len(plaintext)):
        ciphertext += chr(ord(plaintext[i]) ^ ord(expanded_key[i]))

    # Return as hex for consistency with other algorithms
    return ciphertext.encode().hex()


def simple_des_decrypt_simple(ciphertext, key):
    """
    Simple DES-like decryption using XOR
    ciphertext: hex string
    """
    # Convert hex to bytes to string
    cipher_bytes = bytes.fromhex(ciphertext)
    cipher_str = cipher_bytes.decode("latin-1")

    # Ensure key is at least 8 characters
    key = key.ljust(8, "0")[:8]

    # Simple key expansion
    expanded_key = ""
    while len(expanded_key) < len(cipher_str):
        expanded_key += key

    plaintext = ""
    for i in range(len(cipher_str)):
        plaintext += chr(ord(cipher_str[i]) ^ ord(expanded_key[i]))

    return plaintext


# Main function to maintain original signature
def process_des(text, key, action="encrypt"):
    """
    Process DES encryption/decryption
    text: plaintext or ciphertext (hex for decryption)
    key: 8-character key
    action: 'encrypt' or 'decrypt'
    """
    if action == "encrypt":
        return simple_des_encrypt(text, key)
    elif action == "decrypt":
        return simple_des_decrypt(text, key)
    else:
        raise ValueError("Action must be 'encrypt' or 'decrypt'")


# Test function
# if __name__ == "__main__":
#     # Test with the functions
#     plaintext = "Hello DES"
#     key = "8bytekey"

#     print(f"Plaintext: {plaintext}")
#     print(f"Key: {key}")

#     # Encrypt
#     ciphertext = simple_des_encrypt(plaintext, key)
#     print(f"Ciphertext (hex): {ciphertext}")

#     # Decrypt
#     decrypted = simple_des_decrypt(ciphertext, key)
#     print(f"Decrypted: {decrypted}")

#     print(f"Match: {plaintext == decrypted}")
