import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import base64


class AES256Encryption:
    def __init__(self):
        self.block_size = AES.block_size

    def generate_key(self):
        return os.urandom(32)

    def generate_iv(self):
        return os.urandom(16)

    def encrypt(self, data: bytes, key: bytes) -> tuple:
        iv = self.generate_iv()
        cipher = AES.new(key, AES.MODE_CBC, iv)
        encrypted_data = cipher.encrypt(pad(data, self.block_size))
        return encrypted_data, iv

    def decrypt(self, encrypted_data: bytes, key: bytes, iv: bytes) -> bytes:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted_data = unpad(cipher.decrypt(encrypted_data), self.block_size)
        return decrypted_data

    def encrypt_string(self, plaintext: str, key: bytes) -> dict:
        data = plaintext.encode('utf-8')
        encrypted_data, iv = self.encrypt(data, key)
        return {
            'ciphertext': base64.b64encode(encrypted_data).decode('utf-8'),
            'iv': base64.b64encode(iv).decode('utf-8')
        }

    def decrypt_string(self, ciphertext: str, key: bytes, iv: str) -> str:
        encrypted_data = base64.b64decode(ciphertext)
        iv_bytes = base64.b64decode(iv)
        decrypted_data = self.decrypt(encrypted_data, key, iv_bytes)
        return decrypted_data.decode('utf-8')

    def compute_hash(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def verify_integrity(self, data: bytes, expected_hash: str) -> bool:
        computed_hash = self.compute_hash(data)
        return computed_hash == expected_hash


encryption_engine = AES256Encryption()
