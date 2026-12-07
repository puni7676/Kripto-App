import os
import json
import time
import base64
import hashlib
import string
import hmac
from pathlib import Path

import bcrypt
import numpy as np
from PIL import Image

from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

from cryptography.fernet import Fernet


# =====================================================
# 1. PASSWORD HASHING - BCRYPT
# =====================================================

def hash_password(password: str) -> str:
    """Hash password menggunakan bcrypt."""
    return bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    ).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    """Verifikasi password."""
    try:
        return bcrypt.checkpw(
            password.encode("utf-8"),
            hashed.encode("utf-8")
        )
    except (ValueError, TypeError):
        return False

# ============== 2. CLASSICAL ENCRYPTION ==============

def caesar_encrypt(text: str, shift: int = 7) -> str:
    """Caesar cipher encryption."""
    result = []

    for char in text:
        if 'A' <= char <= 'Z':
            result.append(
                chr((ord(char) - ord('A') + shift) % 26 + ord('A'))
            )
        elif 'a' <= char <= 'z':
            result.append(
                chr((ord(char) - ord('a') + shift) % 26 + ord('a'))
            )
        else:
            result.append(char)

    return ''.join(result)


def caesar_decrypt(text: str, shift: int = 7) -> str:
    """Caesar cipher decryption."""
    return caesar_encrypt(text, -shift)


# ============== 3. PRIVATE VIGENERE KEY ==============

def normalize_vigenere_key(key: str) -> str:
    """
    Validasi kunci pribadi Vigenere.
    Kunci harus 4-64 huruf A-Z.
    """

    if not isinstance(key, str):
        raise ValueError("Kunci Vigenere tidak valid.")

    key = key.strip()

    if not (4 <= len(key) <= 64):
        raise ValueError(
            "Kunci Vigenere harus terdiri dari 4-64 huruf."
        )

    if not key.isascii() or not key.isalpha():
        raise ValueError(
            "Kunci hanya boleh menggunakan huruf A-Z tanpa angka atau spasi."
        )

    return key.upper()


def vigenere_encrypt(text: str, key: str = "KRIPTOGRAFI") -> str:
    """Vigenere encryption dengan kunci pribadi."""

    key = normalize_vigenere_key(key)

    result = []
    key_index = 0

    for char in text:

        if 'A' <= char <= 'Z':
            base = ord('A')
        elif 'a' <= char <= 'z':
            base = ord('a')
        else:
            result.append(char)
            continue

        shift = ord(key[key_index % len(key)]) - ord('A')

        result.append(
            chr((ord(char) - base + shift) % 26 + base)
        )

        key_index += 1

    return ''.join(result)


def vigenere_decrypt(text: str, key: str = "KRIPTOGRAFI") -> str:
    """Vigenere decryption dengan kunci pribadi."""

    key = normalize_vigenere_key(key)

    result = []
    key_index = 0

    for char in text:

        if 'A' <= char <= 'Z':
            base = ord('A')
        elif 'a' <= char <= 'z':
            base = ord('a')
        else:
            result.append(char)
            continue

        shift = ord(key[key_index % len(key)]) - ord('A')

        result.append(
            chr((ord(char) - base - shift) % 26 + base)
        )

        key_index += 1

    return ''.join(result)



# =====================================================
# 4. VIGENERE KEY AUTHENTICATION
# =====================================================

def create_vigenere_tag(encrypted_data: dict, vigenere_key: str) -> str:
    """Membuat HMAC untuk memverifikasi kunci Vigenere."""

    key_material = hashlib.sha256(
        ("KRIPTOAPP-VIGENERE-AUTH|" + vigenere_key).encode("utf-8")
    ).digest()

    message = (
        encrypted_data["encrypted"] + "|" +
        encrypted_data["iv"] + "|" +
        encrypted_data["key"]
    ).encode("utf-8")

    return hmac.new(
        key_material,
        message,
        hashlib.sha256
    ).hexdigest()


# =====================================================
# 5. AES-256-CBC ENCRYPTION
# =====================================================

def aes_encrypt(plaintext: str, key: bytes = None) -> dict:
    """Enkripsi menggunakan AES-256-CBC."""

    if key is None:
        key = get_random_bytes(32)

    if len(key) != 32:
        raise ValueError("Kunci AES harus 256-bit.")

    iv = get_random_bytes(16)

    cipher = AES.new(key, AES.MODE_CBC, iv)

    padded_data = pad(
        plaintext.encode("utf-8"),
        AES.block_size
    )

    ciphertext = cipher.encrypt(padded_data)

    return {
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "iv": base64.b64encode(iv).decode("utf-8"),
        "key": base64.b64encode(key).decode("utf-8")
    }


def aes_decrypt(ciphertext_b64: str, key_b64: str, iv_b64: str) -> str:
    """Dekripsi menggunakan AES-256-CBC."""

    ciphertext = base64.b64decode(ciphertext_b64, validate=True)
    key = base64.b64decode(key_b64, validate=True)
    iv = base64.b64decode(iv_b64, validate=True)

    if len(key) != 32:
        raise ValueError("Kunci AES tidak valid.")

    if len(iv) != 16:
        raise ValueError("IV AES tidak valid.")

    cipher = AES.new(key, AES.MODE_CBC, iv)

    decrypted = cipher.decrypt(ciphertext)

    plaintext = unpad(
        decrypted,
        AES.block_size
    )

    return plaintext.decode("utf-8")


# =====================================================
# 6. SUPER ENCRYPTION
# Caesar -> Private Vigenere -> AES-256-CBC
# =====================================================

def super_encrypt(plaintext: str, vigenere_key: str) -> dict:
    """Enkripsi pesan dengan kunci Vigenere pribadi."""

    vigenere_key = normalize_vigenere_key(vigenere_key)

    # Tahap 1: Caesar Cipher
    step1 = caesar_encrypt(plaintext)

    # Tahap 2: Vigenere dengan kunci pribadi
    step2 = vigenere_encrypt(step1, vigenere_key)

    # Tahap 3: AES-256-CBC
    step3 = aes_encrypt(step2)

    encrypted_data = {
        "version": 2,
        "encrypted": step3["ciphertext"],
        "iv": step3["iv"],
        "key": step3["key"],
        "method": "Caesar -> Private Vigenere -> AES-256-CBC"
    }

    # Verifikasi kunci pribadi tanpa menyimpan kunci asli
    encrypted_data["vigenere_tag"] = create_vigenere_tag(
        encrypted_data,
        vigenere_key
    )

    return encrypted_data


def super_decrypt(encrypted_data: dict, vigenere_key: str = None) -> str:
    """Dekripsi pesan dengan kunci Vigenere pribadi."""

    if encrypted_data.get("version") == 2:

        vigenere_key = normalize_vigenere_key(vigenere_key)

        # Verifikasi kunci Vigenere
        expected_tag = create_vigenere_tag(
            encrypted_data,
            vigenere_key
        )

        received_tag = encrypted_data.get("vigenere_tag", "")

        if not hmac.compare_digest(expected_tag, received_tag):
            raise ValueError(
                "Kunci Vigenere salah atau data pesan telah diubah."
            )

    else:
        # Kompatibilitas dengan pesan versi lama
        vigenere_key = normalize_vigenere_key(
            vigenere_key or "KRIPTOGRAFI"
        )

    # Tahap 1: AES-256-CBC
    step1 = aes_decrypt(
        encrypted_data["encrypted"],
        encrypted_data["key"],
        encrypted_data["iv"]
    )

    # Tahap 2: Vigenere
    step2 = vigenere_decrypt(
        step1,
        vigenere_key
    )

    # Tahap 3: Caesar
    step3 = caesar_decrypt(step2)

    return step3

# =====================================================
# 6. FILE ENCRYPTION
# ChaCha20-Poly1305
# =====================================================

def encrypt_file(file_data: bytes) -> dict:

    key = get_random_bytes(32)

    nonce = get_random_bytes(12)

    cipher = ChaCha20_Poly1305.new(
        key=key,
        nonce=nonce
    )

    ciphertext, tag = cipher.encrypt_and_digest(
        file_data
    )

    return {
        "ciphertext": ciphertext,
        "nonce": nonce,
        "tag": tag,
        "key": key
    }


def decrypt_file(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes,
    tag: bytes
) -> bytes:

    cipher = ChaCha20_Poly1305.new(
        key=key,
        nonce=nonce
    )

    return cipher.decrypt_and_verify(
        ciphertext,
        tag
    )


# =====================================================
# 7. FERNET DATABASE ENCRYPTION
# =====================================================

_fernet_key = None


def get_fernet():

    global _fernet_key

    if _fernet_key is None:

        key_file = os.path.join(
            os.path.dirname(__file__),
            "fernet.key"
        )

        if os.path.exists(key_file):

            with open(key_file, "rb") as f:
                _fernet_key = f.read()

        else:

            _fernet_key = Fernet.generate_key()

            with open(key_file, "wb") as f:
                f.write(_fernet_key)

    return Fernet(_fernet_key)


def db_encrypt(data: str) -> str:

    f = get_fernet()

    return f.encrypt(
        data.encode("utf-8")
    ).decode("utf-8")


def db_decrypt(encrypted_data: str) -> str:

    f = get_fernet()

    return f.decrypt(
        encrypted_data.encode("utf-8")
    ).decode("utf-8")


# =====================================================
# 8. STEGANOGRAPHY - LSB
# =====================================================

def encode_image(
    image_path: str,
    message: str,
    output_path: str
) -> bool:

    img = Image.open(image_path).convert("RGB")

    pixels = np.array(img)

    payload = (
        message.encode("utf-8") + b"###END###"
    )

    binary_message = ''.join(
        format(byte, "08b")
        for byte in payload
    )

    if len(binary_message) > pixels.size:
        return False

    flat = pixels.flatten()

    for i, bit in enumerate(binary_message):

        flat[i] = (
            (int(flat[i]) & 0xFE) | int(bit)
        )

    encoded = flat.reshape(pixels.shape)

    result = Image.fromarray(
        encoded.astype("uint8")
    )

    result.save(
        output_path,
        format="PNG"
    )

    return True


def decode_image(image_path: str) -> str:

    img = Image.open(image_path).convert("RGB")

    pixels = np.array(img)

    flat = pixels.flatten()

    output = bytearray()

    current_byte = 0
    bit_count = 0

    marker = b"###END###"

    for value in flat:

        current_byte = (
            (current_byte << 1) |
            (int(value) & 1)
        )

        bit_count += 1

        if bit_count == 8:

            output.append(current_byte)

            if output.endswith(marker):

                message = output[:-len(marker)]

                return message.decode("utf-8")

            current_byte = 0
            bit_count = 0

    raise ValueError(
        "Pesan tersembunyi tidak ditemukan."
    )


# =====================================================
# 9. STEGANOGRAPHY COMPATIBILITY
# hide() dan reveal() untuk routes/stego.py
# =====================================================

def hide(image_source, message):

    if hasattr(image_source, "seek"):
        image_source.seek(0)

    img = Image.open(image_source).convert("RGB")

    pixels = np.array(img)

    if isinstance(message, str):
        message = message.encode("utf-8")
    else:
        message = bytes(message)

    payload = (
        len(message).to_bytes(4, "big") +
        message
    )

    binary_message = ''.join(
        format(byte, "08b")
        for byte in payload
    )

    if len(binary_message) > pixels.size:
        raise ValueError(
            "Pesan terlalu besar untuk kapasitas gambar."
        )

    flat = pixels.flatten()

    for i, bit in enumerate(binary_message):

        flat[i] = (
            (int(flat[i]) & 0xFE) | int(bit)
        )

    encoded = flat.reshape(pixels.shape)

    return Image.fromarray(
        encoded.astype("uint8")
    )


def reveal(image_source) -> bytes:

    if hasattr(image_source, "seek"):
        image_source.seek(0)

    img = Image.open(image_source).convert("RGB")

    flat = np.array(img).flatten()

    def read_bytes(start, count):

        result = bytearray()

        for byte_index in range(start, start + count):

            value = 0

            for bit_index in range(8):

                position = byte_index * 8 + bit_index

                if position >= len(flat):
                    raise ValueError(
                        "Data steganografi tidak lengkap."
                    )

                value = (
                    (value << 1) |
                    (int(flat[position]) & 1)
                )

            result.append(value)

        return bytes(result)

    length = int.from_bytes(
        read_bytes(0, 4),
        "big"
    )

    max_bytes = len(flat) // 8

    if length + 4 > max_bytes:
        raise ValueError(
            "Panjang pesan steganografi tidak valid."
        )

    return read_bytes(4, length)


# =====================================================
# 10. BLOCKCHAIN
# =====================================================

class Block:

    def __init__(
        self,
        index,
        data,
        previous_hash,
        timestamp=None
    ):

        self.index = index

        self.timestamp = (
            timestamp if timestamp is not None
            else time.time()
        )

        self.data = data

        self.previous_hash = previous_hash

        self.nonce = 0

        self.hash = self.calculate_hash()


    def calculate_hash(self):

        block_string = json.dumps(
            {
                "index": self.index,
                "timestamp": self.timestamp,
                "data": self.data,
                "previous_hash": self.previous_hash,
                "nonce": self.nonce
            },
            sort_keys=True
        )

        return hashlib.sha256(
            block_string.encode("utf-8")
        ).hexdigest()


    def mine_block(self, difficulty=2):

        target = "0" * difficulty

        while not self.hash.startswith(target):

            self.nonce += 1

            self.hash = self.calculate_hash()

        return self.hash


class Blockchain:

    def __init__(self):

        self.chain = []

        self.difficulty = 2


    def create_genesis_block(self):

        genesis = Block(
            0,
            "Genesis Block",
            "0"
        )

        genesis.mine_block(
            self.difficulty
        )

        return genesis


    def get_latest_block(self):

        if not self.chain:
            return None

        return self.chain[-1]


    def add_block(self, data):

        latest = self.get_latest_block()

        if latest is None:

            genesis = self.create_genesis_block()

            self.chain.append(genesis)

            latest = genesis

        new_block = Block(
            len(self.chain),
            data,
            latest.hash
        )

        new_block.mine_block(
            self.difficulty
        )

        self.chain.append(new_block)

        return new_block

    def validate_chain(self):
        """Memeriksa integritas setiap blok dalam blockchain."""

        if not self.chain:
            return False, "Blockchain masih kosong."

        for i, current in enumerate(self.chain):

            # Periksa kesesuaian hash
            if current.hash != current.calculate_hash():
                return False, f"Hash Blok {i} tidak sesuai."

            # Periksa Proof of Work
            target = "0" * self.difficulty

            if not current.hash.startswith(target):
                return False, f"Proof of Work Blok {i} tidak valid."

            # Periksa hubungan dengan blok sebelumnya
            if i > 0:
                previous = self.chain[i - 1]

                if current.previous_hash != previous.hash:
                    return False, (
                        f"Previous Hash Blok {i} "
                        "tidak cocok dengan blok sebelumnya."
                    )

        return True, "Seluruh blockchain valid."


    def is_chain_valid(self):
        valid, message = self.validate_chain()
        return valid



# =====================================================
# 11. SHA-256 DIGEST
# =====================================================

def sha256_digest(data: bytes) -> str:

    return hashlib.sha256(data).hexdigest()


def digest(data: bytes) -> str:

    return sha256_digest(data)


# =====================================================
# 12. USB DONGLE
# =====================================================


# ============== USB DONGLE FUNCTIONS ==============

def get_dongle_status() -> dict:
    """
    Memeriksa dongle hanya pada USB removable drive Windows.
    Tidak menerima token dari folder aplikasi atau hard disk.
    """
    import ctypes
    import string
    from config import Config

    if os.name != "nt":
        return {
            "active": False,
            "drive": None,
            "message": "Dongle hanya didukung pada Windows."
        }

    for drive in string.ascii_uppercase:
        root = f"{drive}:\\"

        try:
            # DRIVE_REMOVABLE = 2
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(root)

            if drive_type != 2:
                continue

            token_path = os.path.join(
                root,
                Config.DONGLE_TOKEN
            )

            if not os.path.isfile(token_path):
                continue

            with open(
                token_path,
                "r",
                encoding="utf-8-sig"
            ) as token_file:
                content = token_file.read().strip()

            if content == Config.DONGLE_CONTENT:
                return {
                    "active": True,
                    "drive": f"{drive}:",
                    "message": f"Dongle USB terdeteksi di {drive}:"
                }

        except (PermissionError, OSError, UnicodeError):
            continue

    return {
        "active": False,
        "drive": None,
        "message": "Dongle USB tidak ditemukan atau token tidak valid."
    }


def check_dongle() -> bool:
    """Memastikan USB dongle terpasang."""
    return get_dongle_status()["active"]


def create_dongle_file(path: str = None) -> str:
    """
    Membuat token untuk pengaturan/testing.
    File lokal aplikasi tidak dianggap sebagai dongle.
    """
    from config import Config

    if path is None:
        path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            Config.DONGLE_TOKEN
        )

    with open(path, "w", encoding="utf-8") as f:
        f.write(Config.DONGLE_CONTENT)

    return path
