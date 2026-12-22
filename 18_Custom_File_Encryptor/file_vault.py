"""
Project 18: Custom File Encryptor & Secure Storage Vault 
Author: Alpa Meherkar
Description: CLI utility to securely encrypt and decrypt files using AES-GCM engine.
"""

import argparse
import os
from crypto_engine import encrypt_data, decrypt_data

def encrypt_file(file_path: str, password: str):
    """
    Encrypts a local file and saves it with .vault extention.
    File Structure: [ 16-byte Salt ] + [ 12-byte Nonce ] + [ Ciphertext & Auth Tag ]
    """

    if not os.path.exists(file_path):
        print(f"[!] Error: Target file '{file_path} does not exist.")
        return

    # reading original file in binary mode
    with open(file_path, "rb") as f:
        plaintext = f.read()

    print(f"[-] Encrypting '{file_path} using AES-256-GCM...")

    # encrypting bytes using engine
    ciphertext, salt, nonce = encrypt_data(plaintext, password)

    # defining output vault file path
    vault_path = file_path + ".vault"

    # writing salt, nonce, and ciphertext sequentially into the vault file
    with open(vault_path, "wb") as f:
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)

    print(f"[+] Success! Encrypted vault created at: {vault_path}\n")

def decrypt_file(vault_path: str, password: str):
    """
    Unlocks .vault file, verifies integrity, and restores the original plaintext file
    """
    if not os.path.exists(vault_path):
        print(f"[!] Error: Vault file '{vault_path} does not exist.")
        return

    with open(vault_path, "rb") as f:
        file_data= f.read()

    # extracting data based on fixed byte sizes
    salt = file_data[:16]       # first 16 bytes
    nonce = file_data[16:28]    # next 12 bytes (16 to 28) 
    ciphertext = file_data[28:] # remaining bytes

    print(f"[-] Unlocking vault '{vault_path}'...") 

    try:
        # decrypting and verifying integrity simultaneously
        plaintext = decrypt_data(ciphertext, password, salt, nonce)

        # determining original file name (strip .vault extention if present)
        if vault_path.endswith(".vault"):
            original_path = vault_path[:-6]
        else:
            original_path = vault_path + ".decrypted"

        # writing recovered plaintext back to the disk
        with open(original_path, "wb") as f:
            f.write(plaintext)

        print(f"[+] Success! Vault unlocked. Original file restored: {original_path}\n")

    except Exception as e:
        print(f"[!] Decryption Failed! Invalid password or file tampering detected. ({e})\n")

def main():
    parser = argparse.ArgumentParser(description="Custom File Encryptor & Secure Storage Vault")
    parser.add_argument("action", choices=["encrypt", "decrypt"], help="Choose whether to encrypt or decrypt a file")
    parser.add_argument("file", help="Path to the file you want to process")
    parser.add_argument("-p", "--password", required=True, help="Secret password for encryption/decryption")

    args = parser.parse_args()

    if args.action == "encrypt":
        encrypt_file(args.file, args.password)
    elif args.action == "decrypt":
        decrypt_file(args.file, args.password)

if __name__ == "__main__":
    main()