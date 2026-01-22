from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Util.number import *
import gmpy2
from sympy import *
import os
import random
import sys
import time
import math
from math import isqrt


# -------- PART 1: RSA Key Generation and Challenge-Response System -------- #
def generate_rsa_keypair(bits):
    """Generate RSA key pair."""
    prime_bits = bits
    p = getPrime(bits)
    q = nextprime(p)
    n = p * q
    e = 65537
    lcm = gmpy2.lcm(p - 1, q - 1)
    # do not cheat and print this out
    d = gmpy2.invert(e, lcm)
    print(f"Here is our Bank's Public Key (N): {n}, (e): {e}")
    private_key = RSA.construct((int(n), e, int(d), int(p), int(q)), True).exportKey()
    public_key = RSA.construct((int(n), e, int(d)), True).exportKey()
    print(f"N isqrt: {isqrt(n)}")
    p2 = n / q
    print(p2)
    p_before = prevprime(n)
    p_after = nextprime(n)

    print("Previous prime:", p_before)
    print("Next prime:    ", p_after)



    return private_key, public_key




def load_private_key(private_key):
    return RSA.import_key(private_key)

def load_public_key(public_key):
    return RSA.import_key(public_key)

def atm_send_challenge():
    return os.urandom(16)

def card_encrypt_challenge(challenge, private_key):
    hash_value = SHA256.new(challenge)
    signature = pkcs1_15.new(private_key).sign(hash_value)
    return signature

def atm_verify_response(encrypted_response, challenge, public_key):
    hash_value = SHA256.new(challenge)
    try:
        pkcs1_15.new(public_key).verify(hash_value, encrypted_response)
        print("Card Verified Successfully!")
        return True
    except (ValueError, TypeError):
        print("Verification Failed!")
        return False

# -------- PART 2: ATM PIN Encryption System -------- #

def encrypt_pin(pin, public_key):
    cipher = PKCS1_OAEP.new(public_key)
    encrypted_pin = cipher.encrypt(pin.encode('utf-8'))
    return encrypted_pin

def decrypt_pin(ciphertext: bytes, private_key):
    cipher = PKCS1_OAEP.new(private_key)
    plain = cipher.decrypt(ciphertext)
    return int(plain, base=16)

# -------- PART 3: Menu-Driven ATM Functionality -------- #
class ATM:
    def __init__(self, balance=1000):
        self.balance = balance

    def check_balance(self):
        print(f"Your current balance is: ${self.balance:.2f}")

    def withdraw_money(self, pin_verified):
        if not pin_verified:
            print("You need to verify your PIN to withdraw money.")
            return
        amount = float(input("Enter the amount to withdraw: "))
        if amount > self.balance:
            print("Insufficient funds!")
        else:
            self.balance -= amount
            print(f"${amount:.2f} withdrawn successfully.")

    def deposit_money(self, pin_verified):
        if not pin_verified:
            print("You need to verify your PIN to deposit money.")
            return
        amount = float(input("Enter the amount to deposit: "))
        self.balance += amount
        print(f"${amount:.2f} deposited successfully.")


    def buy_flag(self, pin_verified):
        if not pin_verified:
            print("You need to verify your PIN to buy the flag.")
            return
        if self.balance >= 100000:
            """Read and display the flag from the 'flag.txt' file."""
            try:
                print("Congratulations! You have enough money to buy the flag! flag{if I had one}")
            except FileNotFoundError:
                print("Flag file not found.")
            os._exit(0)
        else:
            print("You don't have enough money to buy the flag. Your current balance is too low.")

    def atm_menu(self, pin_verified):
        while True:
            print("\nATM Menu:")
            print("1. Check Balance (No PIN required)")
            print("2. Withdraw Money (PIN required)")
            print("3. Deposit Money (PIN required)")
            print("4. Buy Flag for $100,000 (PIN required)")
            print("5. Exit")
            choice = input("Enter your choice (1-5): ")

            if choice == '1':
                self.check_balance()
            elif choice == '2':
                self.withdraw_money(pin_verified)
            elif choice == '3':
                self.deposit_money(pin_verified)
            elif choice == '4':
                self.buy_flag(pin_verified)
            elif choice == '5':
                print("Thank you for using the ATM. Goodbye!")
                break
            else:
                print("Invalid choice. Please try again.")

# -------- PART 4: PIN Verification and Lock System -------- #

def verify_pin(loaded_private_key, correct_pin, encrypted_pin):
    max_attempts = 3
    attempts = 0
    while attempts < max_attempts:
        decrypted_pin = decrypt_pin(encrypted_pin, loaded_private_key)
        user_pin = int(input("Enter your PIN: "))        
        if user_pin == decrypted_pin:
            print("PIN verified successfully!")
            return True
        else:
            attempts += 1
            print(f"Incorrect PIN. {max_attempts - attempts} attempts remaining.")

        if attempts == max_attempts:
            print("Too many incorrect attempts. ATM is locked.")
            destroy()
            return False

# -------- Main ATM Process: Combine Authentication, PIN, and Menu -------- #

def main():

    private_key, public_key = generate_rsa_keypair(1024)
    loaded_private_key = load_private_key(private_key)
    loaded_public_key = load_public_key(public_key)
    challenge = atm_send_challenge()
    encrypted_response = card_encrypt_challenge(challenge, loaded_private_key)
    if atm_verify_response(encrypted_response, challenge, loaded_public_key):

        correct_pin = hex(random.randint(1000, 9999))
        encrypted_pin = encrypt_pin(correct_pin, loaded_public_key)
        print(f"Encrypted PIN for your Secure Card: {encrypted_pin}")

        atm_machine = ATM(balance=100000)
        pin_verified = False
        
        while True:
            print("\nBefore withdrawing, depositing, or buying a flag, you must verify your PIN.")
            action = input("Do you want to verify your PIN now? (yes/no): ").lower()

            if action == 'yes':
                pin_verified = verify_pin(loaded_private_key, correct_pin, encrypted_pin)
                if pin_verified:
                    print("Bank PIN verified. Proceeding to the ATM menu.")
                    atm_machine.atm_menu(pin_verified)
                    break
                else:
                    print("ATM locked due to too issue.")
                    break
            elif action == 'no':
                print("You can still view the balance without PIN verification.")
                atm_machine.check_balance()
                destroy()
            else:
                print("Invalid option. Please choose 'yes' or 'no'.")

    else:
        print("Card verification failed. Cannot proceed with ATM operations.")


if __name__ == "__main__":
    main()
