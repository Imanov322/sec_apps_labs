import socket

serverPort = 12345
MAX_SIZE = 100

# Helper function to send messages with newline termination
def send_message(connectionSocket, message):
    connectionSocket.send((message + "\n").encode())

def main():
    serverSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    serverSocket.bind(('', serverPort))
    serverSocket.listen(1)
    print("The server is ready to receive on port", serverPort)

    connectionSocket, addr = serverSocket.accept()
    print(f"[LOG] Connection established from {addr}")

    # Record client state
    hello = False 
    username = ""
    buffer = ""

    while True:
        data = connectionSocket.recv(1024).decode()
        if not data:
            print(f"[ERROR] Client {addr} disconnected unexpectedly")
            break
        
        buffer += data
        # Save all data in the buffer and split by newlines
        while "\n" in buffer:
            line, buffer = buffer.split("\n", 1)
            line = line.rstrip("\r")

            if line == "":
                print(f"[ERROR] Empty message from {addr}")
                send_message(connectionSocket, "ERROR|Empty message")
                continue

            if len(line) > MAX_SIZE:
                print(f"[ERROR] Message too long from {addr}")
                send_message(connectionSocket, f"ERROR|Message too long (max {MAX_SIZE})")
                continue

            if "|" not in line:
                print(f"[ERROR] Invalid command format from {addr}: {line}")
                send_message(connectionSocket, "ERROR|Invalid command format")
                continue

            cmd, payload = line.split("|", 1)
            cmd = cmd.strip().upper()
            payload = payload.strip()

            if not hello and cmd != "HELLO":
                print(f"[ERROR] Client {addr} sent {cmd} before HELLO")
                send_message(connectionSocket, "ERROR|Must send HELLO first")
                continue

            if cmd == "HELLO":
                if payload == "":
                    print(f"[ERROR] HELLO without username from {addr}")
                    send_message(connectionSocket, "ERROR|Username required")
                    continue

                hello = True
                username = payload
                print(f"[LOG] User '{username}' authenticated from {addr}")
                send_message(connectionSocket, f"OK|Hello {username}")
            elif cmd == "MSG":
                if payload == "":
                    print(f"[ERROR] Empty MSG from {username}")
                    send_message(connectionSocket, "ERROR|MSG requires text")
                    continue
                print(f"[LOG] {username}: {payload}")
                send_message(connectionSocket, f"OK|{username}: {payload}")

            elif cmd == "EXIT":
                print(f"[LOG] User '{username}' disconnecting from {addr}")
                send_message(connectionSocket, "OK|Goodbye")
                connectionSocket.close()
                serverSocket.close()
                print(f"[LOG] Connection closed: {addr}")
                return

            else:
                print(f"[ERROR] Unknown command from {username}: {cmd}")
                send_message(connectionSocket, f"ERROR|Unknown command {cmd}")

    connectionSocket.close()
    serverSocket.close()

if __name__ == "__main__":
    main()