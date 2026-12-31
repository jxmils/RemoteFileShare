from pathlib import Path
import subprocess as sp
import socket, sys, tempfile, os

exe = Path(sys.argv[1]).resolve()
pair = Path(__file__).resolve().parent / 'pair.sh'
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for name in ('keys', 'other'):
        sp.run(['sh', pair, root/name], check=True)
    source, dest = root/'src', root/'dst'
    source.mkdir()
    (source/'empty').touch()
    (source/'skip').touch()
    (source/'link').symlink_to(root/'keys')
    for i in range(270):
        (source/str(i)).write_text(str(i))
    f = source/'nested'/'café.txt'
    f.parent.mkdir()
    f.write_bytes(b'old')
    big = source/'large'
    with big.open('wb') as out:
        block = os.urandom(1024*1024)
        for _ in range(128):
            out.write(block)
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        address = ['127.0.0.1',str(s.getsockname()[1])]
    server = sp.Popen([exe,'serve',*address,source,root/'keys/mac','skip'], stdout=sp.PIPE)
    def pull(key='keys', success=True):
        r = sp.run([exe,'pull',*address,dest,root/key/'windows'],capture_output=True,text=True,timeout=30)
        print(r.stdout, r.stderr)
        assert (r.returncode==0)==success
        return r.stdout
    try:
        assert server.stdout.readline().startswith(b'Serving')
        pull('other',False)
        assert not dest.exists()
        pull()
        cur = dest/'current'
        assert len(list(cur.iterdir()))==273 and (cur/'empty').stat().st_size==0
        assert not (cur/'skip').exists() and not (cur/'link').exists()
        assert '0 copied, 273 unchanged, 0 bytes' in pull()
        big.unlink()
        f.write_bytes(b'new')
        assert '1 copied, 271 unchanged, 3 bytes' in pull()
        assert (cur/'large').stat().st_size==128*1024*1024
        assert (cur/f.relative_to(source)).read_bytes()==b'new'
        assert next((dest/'versions').rglob('*.txt')).read_bytes()==b'old'
        (cur/'redirect').symlink_to(root)
        (source/'redirect').mkdir()
        (source/'redirect/test').touch()
        pull(success=False)
        assert not (root/'test').exists()
    finally:
        server.terminate()
        server.wait()
