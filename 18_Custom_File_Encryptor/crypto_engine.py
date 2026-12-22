"""
Project 18: Custom File Encryptor & Secure Storage Vault 
Author: Alpa Meherkar
Description: Core cryptographic engine using AES-256-GCM and PBKDF2 key derivation.
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Drives a secure 256-bit encryption key from a user password and salt using PBKDF2.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,       # 32 bytes = 266 bits key length
        salt=salt,
        iterations=100_000, # high iteration count to resist brute force attacks
    )
    return kdf.derive(password.encode('utf-8'))

def encrypt_data(plaintext: bytes, password: str) -> tuple:
    """
    Encrypts plaintext bytes using AES-256-GCM.
    Returns a tuple of (ciphertext, salt, nonce).
    """
    #1 generating a unique 16-byte random salt for key derivation
    salt = os.urandom(16)

    #2 deriving the 256-bit key from the password + salt
    key = derive_key(password, salt)

    #3 initializing AES-GCM cipher
    aesgcm = AESGCM(key)

    #4 generating a unique 12-byte nonce (Number Used Once) required for GCM mode
    nonce = os.urandom(12)

    #5 encrypting data (returns ciphertext bundled with its integrity auth tag)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)

    return ciphertext, salt, nonce

def decrypt_data(ciphertext: bytes, password: str, salt: bytes, nonce: bytes) -> bytes:
    """
    Decrypts ciphertext bytes using AES-256_GCM and provided password, salt, and nonce.
    Raises an exception if the password is wrong or the file has been tampered with.
    """
    #1 re-deriving the exact same 256-bit key using provided password and salt
    key = derive_key(password, salt)

    #2 initializing AES-GCM cipher
    aesgcm = AESGCM(key)

    #3 decrypting and verifying integrity simultaneously 
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)

    return plaintext