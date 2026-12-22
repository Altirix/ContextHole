import hashlib, sys
challenge=sys.argv[1]; bits=int(sys.argv[2])
def lead_zero_bits(h):
    n=0
    for b in h:
        if b==0: n+=8
        else:
            for i in range(7,-1,-1):
                if b>>i&1==0: n+=1
                else: return n
            return n
    return n
i=0
while True:
    nonce=format(i,'x')
    h=hashlib.sha256((challenge+":"+nonce).encode()).digest()
    if lead_zero_bits(h)>=bits:
        print(nonce); break
    i+=1
