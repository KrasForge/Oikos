import hashlib, json, pathlib, re, sys, time
from datetime import datetime
root = pathlib.Path(sys.argv[1]); bases = []
for base in sorted((root/'pitr').glob('20*')):
    if not (base/'PITR_BASE_COMPLETE').exists(): continue          # still being written on Netcup
    want = (base/'SHA256SUMS').read_text().split()[0]
    with open(base/'postgres-base.tar', 'rb') as f: got = hashlib.file_digest(f, 'sha256').hexdigest()
    if want != got: sys.exit(f'checksum mismatch in base backup {base.name}')
    bases.append(base)
if not bases: sys.exit('no complete base backup in the mirror')
segs = sorted(p for p in (root/'wal').iterdir() if re.fullmatch(r'[0-9A-F]{24}', p.name))
if not segs: sys.exit('no WAL in the mirror')
bad = [p.name for p in segs if p.stat().st_size != 16 << 20]
if bad: sys.exit(f'incomplete WAL segments: {bad[:3]}')
num = lambda p: (int(p.name[8:16], 16) << 8) + int(p.name[16:], 16)
if len({p.name[:8] for p in segs}) == 1 and num(segs[-1]) - num(segs[0]) + 1 != len(segs): sys.exit('gap in the WAL sequence')
started = datetime.fromisoformat((bases[0]/'PITR_BASE_STARTED_AT').read_text().strip().replace('Z', '+00:00')).timestamp()
if segs[0].stat().st_mtime > started + 7200: sys.exit('WAL does not reach back to the oldest base backup')
age = (time.time() - segs[-1].stat().st_mtime) / 3600
if age > 6: sys.exit(f'newest WAL segment is {age:.0f} h old')
print(json.dumps({'bases': [b.name for b in bases], 'segments': len(segs), 'newest': segs[-1].name}))
