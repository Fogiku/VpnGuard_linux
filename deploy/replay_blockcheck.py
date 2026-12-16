"""Integration check for the original script. Requires the disposable CI netns."""
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def replay():
    if os.readlink('/proc/self/ns/net') == sys.argv[1] or os.readlink('/proc/self/ns/mnt') == sys.argv[2]:
        raise RuntimeError("expected private namespaces")
    if set(os.listdir('/sys/class/net')) != {'lo'} and len(json.loads(subprocess.check_output(['ip','-j','link']))) != 1:
        raise RuntimeError("only a loopback interface is permitted")
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        key, cert = root / 'key', root / 'cert'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=discord.com', '-addext', 'subjectAltName=DNS:discord.com,DNS:www.youtube.com',
                        '-keyout', key, '-out', cert], check=True, capture_output=True)
        hosts = root / 'hosts'
        hosts.write_text('127.0.0.1 localhost www.youtube.com discord.com\n')
        for source, target in [(hosts, '/etc/hosts'), (cert, '/etc/ssl/certs/ca-certificates.crt')]:
            subprocess.run(['mount', '--bind', source, target], check=True)

        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response(204)
                self.end_headers()

            do_GET = do_HEAD

        with ThreadingHTTPServer(('127.0.0.1', 443), Handler) as server:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            job = dict(parent=sys.argv[1], mnt=sys.argv[2], blockcheck=True, video='jNQXAC9IVRw',
                       methods={'--payload=tls_client_hello --lua-desync=multisplit:pos=midsld':'multisplit'})
            worker = Path(__file__).with_name('reserve_pool_probe.py').read_text()
            result = subprocess.run(['unshare', '--pid', '--fork', '--kill-child=KILL', '--mount-proc',
                                     '--', 'python3', '-I', '-c', worker], input=json.dumps(job),
                                    text=True, stdout=subprocess.PIPE, check=True, timeout=100)
            report = json.loads(result.stdout)
            print(report)
            if not report.get('Measured') or report.get('Passed') or len(report.get('Direct', [])) < 2:
                raise RuntimeError('missing direct TLS controls in upstream SUMMARY')


if __name__ == '__main__':
    replay()
