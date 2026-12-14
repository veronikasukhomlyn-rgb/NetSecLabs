import socket

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

sock.connect(('localhost', 9001))

print("Connected to server")
print("Enter commands")

buffer = b""

while True:
    command = input("Command: ")

    if command == "EXIT":
        break

    sock.sendall((command + '\n').encode('ascii'))

    while b'\n' not in buffer:
        message = sock.recv(1024)

        if not message:
            break

        buffer += message

    if b'\n' not in buffer:
        break

    response, buffer = buffer.split(b'\n', 1)

    print("Server:", response.decode('ascii'))

sock.close()
