"""Reference Keccak-f[1600] (FIPS 202) and a sponge built on it, checked against hashlib.
Written for the plutus-keccak-builtin proposal. Apache-2.0."""
import hashlib
RC=[0x1,0x8082,0x800000000000808a,0x8000000080008000,0x808b,0x80000001,0x8000000080008081,0x8000000000008009,0x8a,0x88,0x80008009,0x8000000a,0x8000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x800a,0x800000008000000a,0x8000000080008081,0x8000000000008080,0x80000001,0x8000000080008008]
ROT=[[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
M=(1<<64)-1
def rl(v,r): return ((v<<r)|(v>>(64-r)))&M if r else v
def kf(b):
    assert len(b)==200
    A=[[int.from_bytes(b[8*(x+5*y):8*(x+5*y)+8],'little') for y in range(5)] for x in range(5)]
    for rc in RC:
        C=[A[x][0]^A[x][1]^A[x][2]^A[x][3]^A[x][4] for x in range(5)]
        D=[C[(x-1)%5]^rl(C[(x+1)%5],1) for x in range(5)]
        A=[[A[x][y]^D[x] for y in range(5)] for x in range(5)]
        B=[[0]*5 for _ in range(5)]
        for x in range(5):
            for y in range(5): B[y][(2*x+3*y)%5]=rl(A[x][y],ROT[x][y])
        A=[[B[x][y]^((~B[(x+1)%5][y])&B[(x+2)%5][y]) for y in range(5)] for x in range(5)]
        A[0][0]^=rc
    return b''.join(A[i%5][i//5].to_bytes(8,'little') for i in range(25))
def sponge(m,rate,suf,n):
    p=bytearray(m+bytes([suf])); 
    while len(p)%rate: p.append(0)
    p[-1]|=0x80; s=bytes(200)
    for i in range(0,len(p),rate):
        s=bytes(a^b for a,b in zip(s,p[i:i+rate]+bytes(200-rate))); s=kf(s)
    out=b''
    while len(out)<n: out+=s[:rate]; s=kf(s)
    return out[:n]

if __name__ == "__main__":
    import os
    for L in [0, 1, 135, 136, 137, 167, 168, 169, 500, 2000]:
        m = os.urandom(L)
        assert sponge(m, 136, 0x06, 32) == hashlib.sha3_256(m).digest()
        assert sponge(m, 136, 0x1f, 300) == hashlib.shake_256(m).digest(300)
        assert sponge(m, 168, 0x1f, 500) == hashlib.shake_128(m).digest(500)
    z = kf(bytes(200))
    assert z[:8] == bytes.fromhex("e7dde140798f25f1")  # first lane 0xF1258F7940E1DDE7
    print("all checks pass")
    print("keccak_f1600(zero) =", z.hex())
    print("keccak_f1600(keccak_f1600(zero)) =", kf(z).hex())
