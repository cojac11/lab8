import socket
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import os
import time

key = b'40c3d0a2b15d8e6f13a2435c75a9842c'

def send_data_to_server():
    while True:
        try:
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.connect(('172.20.0.2', 9001))

            message = "Connection Successful"

            iv = os.urandom(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            encrypted_data = iv + cipher.encrypt(pad(message.encode(), AES.block_size))

            client_socket.send(encrypted_data)
            client_socket.close()

            time.sleep(5)

        except Exception as e:
            print(f"An error occurred: {e}")
            time.sleep(5)

if __name__ == "__main__":
    send_data_to_server()
