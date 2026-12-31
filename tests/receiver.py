"""Exercise the native receiver against a deliberately interrupted TLS stream."""
import os, hashlib, socket, ssl, struct, subprocess, sys, tempfile
from pathlib import Path

exe = Path(sys.argv[1]).resolve()
pair = Path(__file__).resolve().parent / 'pair.sh'
with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
    root = Path(tmp)
    subprocess.run([os.getenv('RFS_BASH','bash'),pair.as_posix(),'keys'],cwd=root,check=True)
    mac = root/'keys/mac'
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(mac/'cert.pem',mac/'key.pem')
    ctx.load_verify_locations(mac/'peer.pem')
    ctx.verify_mode = ssl.CERT_REQUIRED
    listener.bind(('127.0.0.1',0))
    listener.listen()
    listener.settimeout(10)
    data = b'x' * (2**21)
    target = root/'backup/current/file'
    def word(n):
        return struct.pack('!Q',n)
    for mode in ('interrupt','resume','corrupt','replace','traversal'):
        p = subprocess.Popen([exe,'pull','127.0.0.1',str(listener.getsockname()[1]),
                              root/'backup',root/'keys/windows'])
        with ctx.wrap_socket(listener.accept()[0], server_side=True) as conn:
            conn.settimeout(10)
            version = word(0x52465301)
            assert conn.recv(8)==version
            name = b'../../escape' if mode=='traversal' else b'file'
            conn.sendall(version+word(1)+word(len(name))+name+word(len(data))+hashlib.sha256(data).digest())
            if mode!='traversal':
                start = 2**20 if mode=='resume' else 0
                assert conn.recv(8)==word(start)
                if mode=='interrupt':
                    conn.sendall(data[:2**20])
                elif mode=='corrupt':
                    conn.sendall(b'z'*len(data))
                else:
                    conn.sendall(data[start:]+word(0))
                    assert conn.recv(8)==version
        assert (p.wait(timeout=10)==0)==(mode in ('resume','replace'))
        if mode=='interrupt':
            assert not target.exists()
        elif mode=='resume':
            assert target.read_bytes()==data
            data = b'y'*len(data)
        elif mode=='corrupt':
            assert target.read_bytes()==b'x'*len(data)
        elif mode=='replace':
            assert target.read_bytes()==data
            assert next((root/'backup/versions').rglob('file')).read_bytes()==b'x'*len(data)
        assert not (root/'escape').exists()
