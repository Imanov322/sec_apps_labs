import socket

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
print("Socket successfully created")

port = 80
host = 'www.example.com'

s.connect((host, port))
print("Socket successfully connected to www.example.com on port 80")
request = "GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n"
s.sendall(request.encode())
print(s.recv(4096).decode())