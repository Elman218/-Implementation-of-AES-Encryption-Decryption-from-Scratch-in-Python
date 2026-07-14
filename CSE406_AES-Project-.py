# ---------------------------------------------------------------------------
# AES-128 (Advanced Encryption Standard) implementation from scratch, no libraries
# Educational implementation showing key expansion, state matrix, and all four
# round transformations (SubBytes, ShiftRows, MixColumns, AddRoundKey) explicitly,
# in the same illustrative style as the DES ECB-mode script it accompanies.
# ---------------------------------------------------------------------------

# --- Key and plaintext setup ---
plaintext = "HELLOHOWAREYOU"   # any length; PKCS7 padding handles the rest
key_text  = "ELMAN"            # AES-128 needs a 16-byte key, so short keys are padded below

# Pad/truncate the key to exactly 16 bytes (128 bits). Here we right-pad with
# 0x00 bytes since "ELMAN" is shorter than 16 characters.
key_bytes = key_text.encode("utf-8").ljust(16, b"\x00")[:16]
key_hex = key_bytes.hex().upper()
plaintext_bytes = plaintext.encode("utf-8")

# --- Lookup tables ---
# Standard AES S-box (forward substitution table)
s_box = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

# Standard AES inverse S-box (used only during decryption)
inv_s_box = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
]

# Round constants (Rcon), one 4-byte word per round, used in key expansion
rcon_table = [
    [0x00,0x00,0x00,0x00],
    [0x01,0x00,0x00,0x00],[0x02,0x00,0x00,0x00],[0x04,0x00,0x00,0x00],[0x08,0x00,0x00,0x00],
    [0x10,0x00,0x00,0x00],[0x20,0x00,0x00,0x00],[0x40,0x00,0x00,0x00],[0x80,0x00,0x00,0x00],
    [0x1B,0x00,0x00,0x00],[0x36,0x00,0x00,0x00],
]


# --- Galois Field GF(2^8) multiplication ---
# Ordinary multiplication would overflow past 8 bits, so every partial product
# that overflows is reduced modulo the AES irreducible polynomial 0x11B
# (x^8 + x^4 + x^3 + x + 1), represented here by XOR-ing with 0x1B.
def gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi_bit_set = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit_set:
            a ^= 0x1B
        b >>= 1
    return p


# --- State structure conversions ---
# AES treats each 16-byte block as a 4x4 grid ("state"), filled column by column.
def bytes_to_state(b):
    state = [[0] * 4 for _ in range(4)]
    for i in range(16):
        state[i % 4][i // 4] = b[i]
    return state


def state_to_bytes(state):
    b = []
    for col in range(4):
        for row in range(4):
            b.append(state[row][col])
    return bytes(b)


# --- Key schedule expansion ---
# AES-128 needs 11 round keys (44 words of 4 bytes) derived from the single
# 16-byte user key via RotWord -> SubWord -> XOR with Rcon every 4th word.
def key_expansion(key):
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]

    for i in range(4, 44):
        temp = words[i - 1][:]
        if i % 4 == 0:
            # RotWord: cyclic left shift by one byte
            temp = temp[1:] + temp[:1]
            # SubWord: substitute each byte through the S-box
            temp = [s_box[b] for b in temp]
            # XOR with the round constant for this word group
            rc = rcon_table[i // 4]
            temp = [temp[j] ^ rc[j] for j in range(4)]
        word = [words[i - 4][j] ^ temp[j] for j in range(4)]
        words.append(word)

    flat_bytes = [b for w in words for b in w]
    round_keys = [bytes(flat_bytes[i:i + 16]) for i in range(0, len(flat_bytes), 16)]
    return round_keys


# --- Round transformations ---
def add_round_key(state, round_key):
    rk_state = bytes_to_state(round_key)
    for r in range(4):
        for c in range(4):
            state[r][c] ^= rk_state[r][c]


def sub_bytes(state, box):
    for r in range(4):
        for c in range(4):
            state[r][c] = box[state[r][c]]


def shift_rows(state):
    # Row r is cyclically shifted left by r positions
    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]


def inv_shift_rows(state):
    # Undo ShiftRows by shifting right instead of left
    state[1] = state[1][-1:] + state[1][:-1]
    state[2] = state[2][-2:] + state[2][:-2]
    state[3] = state[3][-3:] + state[3][:-3]


def mix_columns(state, inverse=False):
    for c in range(4):
        col = [state[0][c], state[1][c], state[2][c], state[3][c]]
        if not inverse:
            # Multiply each column against the standard AES MDS matrix
            state[0][c] = gf_mul(col[0], 2) ^ gf_mul(col[1], 3) ^ col[2] ^ col[3]
            state[1][c] = col[0] ^ gf_mul(col[1], 2) ^ gf_mul(col[2], 3) ^ col[3]
            state[2][c] = col[0] ^ col[1] ^ gf_mul(col[2], 2) ^ gf_mul(col[3], 3)
            state[3][c] = gf_mul(col[0], 3) ^ col[1] ^ col[2] ^ gf_mul(col[3], 2)
        else:
            # Multiply each column against the inverse MDS matrix
            state[0][c] = gf_mul(col[0], 14) ^ gf_mul(col[1], 11) ^ gf_mul(col[2], 13) ^ gf_mul(col[3], 9)
            state[1][c] = gf_mul(col[0], 9) ^ gf_mul(col[1], 14) ^ gf_mul(col[2], 11) ^ gf_mul(col[3], 13)
            state[2][c] = gf_mul(col[0], 13) ^ gf_mul(col[1], 9) ^ gf_mul(col[2], 14) ^ gf_mul(col[3], 11)
            state[3][c] = gf_mul(col[0], 11) ^ gf_mul(col[1], 13) ^ gf_mul(col[2], 9) ^ gf_mul(col[3], 14)


# --- Single-block encryption / decryption (with round-by-round tracing) ---
def aes_encrypt_block(block, round_keys, trace=False):
    state = bytes_to_state(block)
    add_round_key(state, round_keys[0])
    if trace:
        print(f"After initial AddRoundKey: {state_to_bytes(state).hex().upper()}")

    for i in range(1, 10):
        sub_bytes(state, s_box)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[i])
        if trace:
            print(f"Round {i:2d}: state = {state_to_bytes(state).hex().upper()}  (RoundKey {round_keys[i].hex().upper()})")

    # Final round: no MixColumns
    sub_bytes(state, s_box)
    shift_rows(state)
    add_round_key(state, round_keys[10])
    if trace:
        print(f"Round 10: state = {state_to_bytes(state).hex().upper()}  (RoundKey {round_keys[10].hex().upper()})")

    return state_to_bytes(state)


def aes_decrypt_block(block, round_keys, trace=False):
    state = bytes_to_state(block)
    add_round_key(state, round_keys[10])
    if trace:
        print(f"Decrypt after initial AddRoundKey: {state_to_bytes(state).hex().upper()}")

    for i in range(9, 0, -1):
        inv_shift_rows(state)
        sub_bytes(state, inv_s_box)
        add_round_key(state, round_keys[i])
        mix_columns(state, inverse=True)
        if trace:
            print(f"Round {10 - i:2d} (decrypt): state = {state_to_bytes(state).hex().upper()}  (RoundKey {round_keys[i].hex().upper()})")

    # Final round: no InvMixColumns
    inv_shift_rows(state)
    sub_bytes(state, inv_s_box)
    add_round_key(state, round_keys[0])
    if trace:
        print(f"Round 10 (decrypt): state = {state_to_bytes(state).hex().upper()}  (RoundKey {round_keys[0].hex().upper()})")

    return state_to_bytes(state)


# --- PKCS#7 padding, so arbitrary-length messages work with the 16-byte block cipher ---
def pad_pkcs7(data):
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len]) * pad_len


def unpad_pkcs7(data):
    pad_len = data[-1]
    return data[:-pad_len]


# --- Top-level multi-block wrappers (ECB mode, matching the DES script's mode) ---
def aes_128_encrypt(plaintext_bytes, key, trace=False):
    if len(key) != 16:
        raise ValueError("Key must be exactly 16 bytes (128 bits) long.")
    padded_data = pad_pkcs7(plaintext_bytes)
    round_keys = key_expansion(key)

    ciphertext = b""
    for i in range(0, len(padded_data), 16):
        if trace:
            print(f"\n--- Encrypting block {i // 16 + 1} ---")
        ciphertext += aes_encrypt_block(padded_data[i:i + 16], round_keys, trace)
    return ciphertext


def aes_128_decrypt(ciphertext, key, trace=False):
    if len(key) != 16:
        raise ValueError("Key must be exactly 16 bytes (128 bits) long.")
    if len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext length must be a multiple of 16.")
    round_keys = key_expansion(key)

    padded_plaintext = b""
    for i in range(0, len(ciphertext), 16):
        if trace:
            print(f"\n--- Decrypting block {i // 16 + 1} ---")
        padded_plaintext += aes_decrypt_block(ciphertext[i:i + 16], round_keys, trace)
    return unpad_pkcs7(padded_plaintext)


# --- Demonstration ---
if __name__ == "__main__":
    print("Original Message:", plaintext)
    print("Key (hex):", key_hex)

    encrypted_bytes = aes_128_encrypt(plaintext_bytes, key_bytes, trace=True)
    print("\nCiphertext (hex):", encrypted_bytes.hex().upper())

    decrypted_bytes = aes_128_decrypt(encrypted_bytes, key_bytes, trace=True)
    print("\nDecrypted plaintext (hex):", decrypted_bytes.hex().upper())
    print("Decrypted Message:", decrypted_bytes.decode("utf-8"))

    assert decrypted_bytes == plaintext_bytes, "Round-trip failed!"
    print("\nRound-trip check passed: decrypted text matches original plaintext.")
