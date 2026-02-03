import socket
import getpass
import hashlib
import pyotp
import time

host = "localhost"
port = 1234
secret = "MVWWS3DJNVQW433W" 

# Simulate clock desynchronization
TIME_OFFSET = 100

def connect_to_server():
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect((host, port))
    return client

# Password Hashing
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()
    
def main():

    while True:
        username = input("Enter username(e to exit): ")

        if username.lower() == "e":
            print("Goodbye!")
            break

        password = getpass.getpass("Enter password: ")
        password_hash = hash_password(password)

        try:
            # Connect to server
            client = connect_to_server()

            # Send username and password
            credentials = f"{username}:{password_hash}"
            client.send(credentials.encode())

            # Receive response
            response = client.recv(1024).decode()
            status, message = response.split(":", 1)

            # Display server response
            if status == "OTP_REQUIRED":
                print(f"\nServer: {message}")

                # Generate OTP locally using shared secret
                totp = pyotp.TOTP(secret)
                # Use offset time to simulate clock desync
                otp_code = totp.at(time.time() + TIME_OFFSET)
                print(f"Generated OTP: {otp_code} (offset: {TIME_OFFSET}s)")
                otp_input = input("\nEnter OTP: ")
                # Send the locally generated OTP to server for verification
                client.send(otp_input.encode())

                # Receive final response
                response = client.recv(1024).decode()
                status, message = response.split(":", 1)
                print(f"\nServer: {message}")

                if status == "AUTH_SUCCESS":
                    print("\nAuthentication Successful!")
                else:
                    print("\nAuthentication Failed!")
            else:
                print(f"\nServer: {message}")
                print("\nAuthentication Failed")

            client.close()

        except ConnectionRefusedError:
            print("\nError: Cannot connect to server.")
        except Exception as e:
            print(f"\nError: {e}")

if __name__ == "__main__":
    main()
