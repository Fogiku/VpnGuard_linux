"""Provide a disposable WAN test path when a dedicated routed lab is not configured."""
import hashlib
import json
from pathlib import Path
import os
import select
import subprocess
import sys

# Executed in a fresh network namespace, inside the supervisor's private mount namespace.
BOOT = r'''
import ipaddress, json, os, subprocess, sys, tempfile
from pathlib import Path
print("ready", flush=True)
job=json.load(sys.stdin)
with tempfile.TemporaryDirectory() as tmp:
    dns=Path(tmp)/'resolv.conf'
    dns.touch()
    subprocess.run(['mount','--bind',str(dns),'/etc/resolv.conf'],check=True)
    script=Path(tmp)/'lease'
    script.write_text("""#!/bin/sh
set -eu
case "$1" in
bound|renew)
 ip addr add "$ip/${mask:-24}" dev "$interface"
 set -- $router
 ip route add default via "$1" dev "$interface"
 for ns in $dns; do printf 'nameserver %s\\n' "$ns"; done > /etc/resolv.conf
 ;;
esac
""")
    script.chmod(0o700)
    for dev in ('lo','reserve0'):
        subprocess.run(['ip','link','set',dev,'up'],check=True)
    subprocess.run(['udhcpc','-n','-q','-i','reserve0','-t','3','-T','3','-s',str(script)],check=True,timeout=20,stdout=sys.stderr)
    if job.get('dns'):
        dns.write_text('nameserver ' + str(ipaddress.IPv4Address(job['dns'])) + '\n')
    Path('/proc/sys/net/netfilter/nf_conntrack_acct').write_text('1\n')
    subprocess.run(['unshare','--pid','--fork','--kill-child=KILL','--mount-proc','--','python3','-I','-c',job.pop('worker')],input=json.dumps(job),text=True,check=True)
'''


def run(job):
    if os.getpid() != 1 or os.readlink('/proc/self/ns/net') != job['parent']:
        raise ValueError('не удалось изолировать процессы испытания')
    # BOOT remains in its new namespace until we have placed the macvlan there.
    with subprocess.Popen(['unshare','--net','--','python3','-I','-c',BOOT],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          text=True) as child:
        try:
            if not select.select([child.stdout],[],[],5)[0] or child.stdout.readline().strip() != 'ready':
                raise ValueError('не удалось создать испытательную сеть')
            if os.readlink(f'/proc/{child.pid}/ns/net') == job['parent']:
                raise ValueError('требуется отдельная сеть')
            identity = Path('/etc/machine-id').read_bytes() + job['wan'].encode()
            mac = '02:' + hashlib.sha256(identity).digest()[:5].hex(':')
            subprocess.run(['ip','link','add','link',job['wan'],'name','reserve0',
                            'address',mac,'netns',str(child.pid),'type','macvlan','mode','bridge'],
                           check=True,stderr=subprocess.DEVNULL)
            output,_=child.communicate(json.dumps(job),timeout=570)
            if child.returncode:
                raise ValueError('Испытательный WAN не готов: проверьте udhcpc и отдельную аренду DHCP или настройте сеть vpnguard-reserve')
            return json.loads(output)
        finally:
            if child.poll() is None:
                child.kill()


try:
    print(json.dumps(run(json.load(sys.stdin))))
except (ValueError,OSError,subprocess.SubprocessError) as exc:
    print(json.dumps(dict(Passed=False,Measured=False,Detail=str(exc) if isinstance(exc,ValueError)
                          else 'Не удалось создать временный интерфейс испытательного WAN')))
