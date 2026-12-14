
import socket
import threading

data = {}
lock = threading.Lock()

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

server.bind(('0.0.0.0', 9001))
server.listen()

print("Server started on port 9001")


def handle_client(client):

    buffer = ""

    while True:
        message = client.recv(1024)

        if not message:
            break

        buffer += message.decode('ascii')

        while '\n' in buffer:
            command, buffer = buffer.split('\n', 1)

            if command.endswith('\r'):
                command = command[:-1]

            if not all(32 <= ord(c) <= 126 for c in command):
                response = "ERR\n"

            elif command == "PING":
                response = "PONG\n"

            elif command.startswith("ECHO "):
                response = command[5:] + "\n"

            elif command.startswith("SET "):
                parts = command[4:].split(' ', 1)

                if len(parts) < 2 or not parts[0] or not parts[1]:
                    response = "ERR\n"
                else:
                    key = parts[0]
                    value = parts[1]

                    with lock:
                        data[key] = value

                    response = "OK\n"

            elif command.startswith("GET "):
                key = command[4:]

                if not key or ' ' in key:
                    response = "ERR\n"
                else:
                    with lock:
                        if key in data:
                            response = data[key] + "\n"
                        else:
                            response = "NOT_FOUND\n"

            else:
                response = "ERR\n"

            client.sendall(response.encode('ascii'))

    client.close()


while True:
    client, address = server.accept()

    print("Client connected:", address)

    thread = threading.Thread(
        target=handle_client,
        args=(client,)
    )

    thread.start()
