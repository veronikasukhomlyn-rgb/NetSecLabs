import socket
import time

sock = socket.socket()
sock.connect(('localhost', 9001))

sock.sendall(b'PI')
time.sleep(0.5)
sock.sendall(b'NG\n')

print(sock.makefile('r').readline().strip())

sock.close()