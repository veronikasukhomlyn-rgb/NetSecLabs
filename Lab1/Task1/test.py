import socket

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect(('localhost', 9001))

# Send several commands together
sock.sendall(b'PING\nECHO Hello\nSET city Rome\nGET city\n')

file = sock.makefile('r')

for i in range(4):
    print(file.readline().strip())

sock.close()
