import socket
import hashlib
import pyotp

host = "localhost"
port = 1234
users = {}
secret = "MVWWS3DJNVQW433W"

# Failed attempt tracking
failed_attempts = {}  # {username: count}
MAX_ATTEMPTS = 3

# Password Hashing
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

# Generate a test user
def register_user(username, password):
    users[username] = {
        "password_hash": hash_password(password),
    }
    print(f"Registered user: {username}")

    # Generate provisioning URI
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=username, issuer_name="Emil")
    print(f"Provisioning URI: {provisioning_uri}")

    return secret

# Password verification
def verify_password(username, password_hash):
    if username not in users:
        return False
    return users[username]["password_hash"] == password_hash

# Verify time-based OTP
def verify_otp(username, otp_code):
    if username not in users:
        return False
    totp = pyotp.TOTP(secret)
    return totp.verify(otp_code)

def main():
    # Create a test user
    register_user("test", "1234")
    print("Test user credentials: test / 1234")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((host, port))
    server.listen(1)
    print("The server is ready to receive on port", port)

    while True:
        conn, addr = server.accept()
        print(f"\nConnection from {addr}")

        try:
            # Receive username and password
            data = conn.recv(1024).decode()
            username, password_hash = data.split(":")

            # Check if account is locked
            if failed_attempts.get(username, 0) >= MAX_ATTEMPTS:
                conn.send("AUTH_FAILED:Account locked due to too many failed attempts".encode())
                print(f"User {username} is locked out")
                conn.close()
                continue

            # Verify password hash
            if not verify_password(username, password_hash):
                failed_attempts[username] = failed_attempts.get(username, 0) + 1
                attempts = failed_attempts[username]
                print(f"Failed attempt {attempts}/{MAX_ATTEMPTS} for user {username}")
                if attempts >= MAX_ATTEMPTS:
                    conn.send("AUTH_FAILED:Account locked due to too many failed attempts".encode())
                else:
                    conn.send(f"AUTH_FAILED:Invalid username or password ({MAX_ATTEMPTS - attempts} attempts remaining)".encode())
                conn.close()
                continue

            # Password verified, request OTP from client
            conn.send("OTP_REQUIRED:Please enter your OTP".encode())

            # Receive OTP from client
            client_otp = conn.recv(1024).decode()

            # Verify OTP
            if verify_otp(username, client_otp):
                failed_attempts[username] = 0
                conn.send("AUTH_SUCCESS:Login successful!".encode())
                print(f"User {username} authenticated successfully")
            else:
                failed_attempts[username] = failed_attempts.get(username, 0) + 1
                attempts = failed_attempts[username]
                print(f"Failed OTP attempt {attempts}/{MAX_ATTEMPTS} for user {username}")
                if attempts >= MAX_ATTEMPTS:
                    conn.send("AUTH_FAILED:Account locked due to too many failed attempts".encode())
                else:
                    conn.send(f"AUTH_FAILED:Invalid or expired OTP ({MAX_ATTEMPTS - attempts} attempts remaining)".encode())

        except Exception as e:
            print(f"Error: {e}")
            conn.send(f"ERROR:{e}".encode())
        finally:
            conn.close()

if __name__ == "__main__":
    main()
