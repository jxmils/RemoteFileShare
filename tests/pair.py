"""Pair disposable devices over loopback, exercise code limits and replace the pin."""
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile

exe = Path(sys.argv[1]).resolve()
def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        return s.getsockname()[1]

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    source = root/'source'
    source.mkdir()
    (source/'data').write_bytes(b'file contents')
    server = root/'server'
    server.mkdir()
    client = root/'client'
    ip = '127.0.0.1'
    n = port()-1
    addr = [ip,str(n)]
    def offer():
        proc = sp.Popen([exe,'offer',*addr,server],stdout=sp.PIPE,text=True)
        for line in proc.stdout:
            m = re.search(r'pairing code: (\d{6})',line)
            if m:
                return proc, m[1]
        raise RuntimeError('No pairing code')

    def invoke(command,code='',success=True):
        p = sp.run([exe,*command],input=code+'\n',capture_output=True,text=True,timeout=12)
        if (p.returncode == 0) != success:
            raise RuntimeError(p.stdout + p.stderr)

    def join(code,who=client,ok=True):
        invoke(['join',*addr,who],code,ok)

    p, secret = offer()
    wrong = f'{(int(secret)+1)%1000000:06d}'
    for _ in range(5):
        join(wrong,ok=False)
    assert p.wait(timeout=4)!=0
    assert not (server/'peer.pem').exists() and not (client/'peer.pem').exists()
    if sys.platform=='win32':
        addr=[ip,str(port()-1)]  # Use a fresh exclusive listener after the lockout.
    p, secret = offer()
    join(secret)
    assert p.wait(timeout=4)==0
    assert (server/'cert.pem').read_bytes()==(client/'peer.pem').read_bytes()
    assert (server/'peer.pem').read_bytes()==(client/'cert.pem').read_bytes()
    assert (server/'key.pem').read_bytes()!=(client/'key.pem').read_bytes()
    join(secret,root/'unpaired',False)

    if sys.platform=="win32":
        # Windows runs the identical client handshake with a loopback offer.
        # The source filesystem implementation is Unix-only.
        sys.exit(0)

    listener = sp.Popen([exe,'serve',*addr,source,server],stdout=sp.PIPE)
    try:
        assert listener.stdout.readline().startswith(b'Serving')
        invoke(['pull',*addr,root/'dest',client])
        assert (root/'dest/current/data').read_bytes()==b'file contents'
        next_client = root/'new-device'
        p, secret = offer()
        join(secret,next_client)
        assert p.wait(timeout=4)==0
        invoke(['pull',*addr,root/'denied',client],success=False)
        assert not (root/'denied').exists()
        invoke(['pull',*addr,root/'other-dest',next_client])
        assert (root/'other-dest/current/data').read_bytes()==b'file contents'
    finally:
        listener.terminate()
        listener.wait()
