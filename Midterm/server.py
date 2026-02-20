# Minimal implementation of SRDS server authentication
import socket
import hashlib
import pyotp
import time

# Define host and port
HOST = 'localhost'
PORT = 12345

# Message size limit
MAX_SIZE = 100

# Failed attempt tracking
failed_attempts = {}  # {username: count}
MAX_ATTEMPTS = 3

# Stored user data (for demonstration purposes)
USERS = {"emil": hashlib.sha256(b"pass").hexdigest()}
SECRET = "MVWWS3DJNVQW433W" # Shared secret for TOTP

# Helper function to send messages with newline termination
def send_message(conn, message):
  conn.send((message + "\n").encode())

# Parse key value pairs
def parse_kv_pairs(payload):
  pairs = payload.split("|")
  data = {}
  for pair in pairs:
    if "=" in pair:
      key, value = pair.split("=", 1)
      data[key.strip()] = value.strip()
  return data

# Generate random nonce hashing current time (for demonstration, cryptographically secure generation should be used in production)
def generate_nonce():
  return hashlib.sha256(str(time.time()).encode()).hexdigest()

# Handle single client connection
def handle_client(conn, addr):
  # Initialize client session state
  authenticated = False
  username = ""
  nonce = ""
  stage = "INIT" # Tracks authentication stage: INIT -> CHALLENGE -> OTP_REQUIRED -> AUTHENTICATED

  buffer = ""

  while True:
    data = conn.recv(1024)
    if not data:
      print(f"[INFO] Client {addr} disconnected")
      return
    buffer += data.decode()

    while "\n" in buffer:
      line, buffer = buffer.split("\n", 1)
      line = line.rstrip("\r")

      if line == "":
        print(f"[ERROR] Empty message from {addr}")
        send_message(conn, "ERROR|Empty message")
        continue

      if len(line) > MAX_SIZE:
        print(f"[ERROR] Message too long from {addr}")
        send_message(conn, f"ERROR|Message too long (max {MAX_SIZE})")
        continue

      if "|" not in line:
        print(f"[ERROR] Invalid command format from {addr}: {line}")
        send_message(conn, "ERROR|Invalid command format")
        continue

      cmd, payload = line.split("|", 1)
      cmd = cmd.strip().upper()
      payload = payload.strip()

      if not authenticated and cmd != "HELLO" and stage == "INIT":
        print(f"[ERROR] Client {addr} sent {cmd} before HELLO")
        send_message(conn, "ERROR|Must send HELLO first")
        continue

      if cmd == "HELLO" and stage == "INIT":
        # Parse the payload
        kv = parse_kv_pairs(payload)
        username = kv.get("user", "")
        if not username or username not in USERS:
          failed_attempts[username] = failed_attempts.get(username, 0) + 1
          send_message(conn, "ERROR|Unknown") # Don't tell if the user exists
          continue
        if failed_attempts.get(username, 0) >= MAX_ATTEMPTS:
          send_message(conn, "ERROR|Account locked")
          continue
        nonce = generate_nonce()
        send_message(conn, f"CHLNG|nonce={nonce}")
        stage = "CHALLENGED"

      elif cmd == "AUTH":
        if stage != "CHALLENGED" or not username or not nonce:
          send_message(conn, "ERROR|Bad state")
          continue
        if failed_attempts.get(username, 0) >= MAX_ATTEMPTS:
          send_message(conn, "ERROR|Account locked")
          continue
        kv = parse_kv_pairs(payload)
        resp = kv.get("resp", "")
        if not resp:
          send_message(conn, "ERROR|Missing response")
          continue

        # Challenge-respoinse verification
        expected = hashlib.sha256((USERS[username] + nonce).encode()).hexdigest()
        if resp != expected:
          failed_attempts[username] = failed_attempts.get(username, 0) + 1
          if failed_attempts[username] >= MAX_ATTEMPTS:
            send_message(conn, "ERROR|Too many attempts, account locked")
          else:
            send_message(conn, "ERROR|Unknown")
          continue

        stage = "OTP_REQUIRED"
        send_message(conn, "OTP|")

      # Verify OTP code
      elif cmd == "OTP":
        if stage != "OTP_REQUIRED" or not username:
          send_message(conn, "ERROR|Bad state")
          continue
        if failed_attempts.get(username, 0) >= MAX_ATTEMPTS:
          send_message(conn, "ERROR|Account locked")
          continue
        kv = parse_kv_pairs(payload)
        code = kv.get("code", "")
        if not code:
          send_message(conn, "ERROR|Missing OTP code")
          continue

        totp = pyotp.TOTP(SECRET)

        if not totp.verify(code):
          send_message(conn, "ERROR|Wrong OTP code")
          continue

        authenticated = True
        stage = "AUTHENTICATED"
        send_message(conn, "OK|")

      elif cmd == "CMD":
        # Only allow commands if authenticated
        if not authenticated:
          send_message(conn, "ERROR|Not authenticated")
          continue
        # Handle Recon and Detection modules commands (only for display, not implementation)
        kv = parse_kv_pairs(payload)
        target = kv.get("target", "")
        module = kv.get("module", "")
        send_message(conn, "RESULT|status=OK")
        continue

      elif cmd == "EXIT":
        send_message(conn, "OK|Bye!")
        return
      else:
        send_message(conn, "ERROR|Unknown ")

def main():
  # Open socket connection
  server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  server.bind((HOST, PORT))
  server.listen(10)
  print("The server is ready to receive on port", PORT)

  # Handle one client at a time to meet the constraints of limited libraries. Use threading to process multiple clients at once.
  while True:
    conn, addr = server.accept()
    print(f"\nConnection from {addr}")
    try:
      handle_client(conn, addr)
    except Exception as e:
      print(f"Error: {e}")
      send_message(conn, f"ERROR|{e}")
    finally:
      conn.close()


if __name__ == "__main__":
  main()