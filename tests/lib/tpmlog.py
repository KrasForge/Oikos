import re,sys
b=[];out=[];boot=0
def flush(h):
    global boot
    d=bytes.fromhex(''.join(h))
    if len(d)<14: return
    code=int.from_bytes(d[6:10],'big')
    if code==0x144: boot+=1; print('== startup',boot,d.hex())
    elif code in(0x182,0x13c):
        pcr=int.from_bytes(d[10:14],'big')
        if pcr==7: print('boot',boot,'PCR7',hex(code),d[14+4+9:].hex()[:200])
cur=None
for l in open(sys.argv[1],errors='replace'):
    if 'SWTPM_IO_Read' in l: cur=[];continue
    if cur is not None:
        m=re.match(r'^\s*((?:[0-9A-Fa-f]{2}\s+)+)$',l)
        if m: cur+=m.group(1).split()
        else:
            try: flush(cur)
            except Exception as e: print(e)
            cur=None
