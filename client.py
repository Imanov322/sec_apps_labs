import socket

serverName = 'localhost'
serverPort = 12345

# Helper function to send messages with newline termination
def send_message(socket, message):
    socket.send((message + "\n").encode())

def main():
    username = input("Username: ")
    clientSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    clientSocket.connect((serverName, serverPort))
    print("Connected to server.")

    send_message(clientSocket, f"HELLO|{username}")
    response = clientSocket.recv(1024).decode().strip()
    if not response:
        print("No response from server.")
        clientSocket.close()
        return
    print("From Server:", response)
    while True:
        message = input("Enter message (or EXIT to quit): ")
        if message.upper() == "EXIT":
            send_message(clientSocket, "EXIT|")
            response = clientSocket.recv(1024).decode().strip()
            print("From Server:", response)
            clientSocket.close()
            return
        send_message(clientSocket, f"MSG|{message}")
        response = clientSocket.recv(1024).decode().strip()
        if not response:
            print("Server disconnected unexpectedly.")
            clientSocket.close()
            return
        print("From Server:", response)
if __name__ == "__main__":
    main()