"""Trusted, explicit dependency acquisition; no candidate URL or proxy.

Use mature curl TLS/HTTP handling. A pinned IP prevents DNS rebinding and a
pinned digest establishes the intended bytes. This is not a general web proxy.
"""
import hashlib
import ipaddress
import re
import shutil
import subprocess
from urllib.parse import urlsplit
from contracts import res
from .harness_contract import require_digest,require_int

def plan(url,ip,digest,max_bytes,seconds):
    require_digest(digest)
    require_int(max_bytes,"download bytes",1,32*1024*1024)
    require_int(seconds,"download deadline",1,120)
    if not isinstance(url,str) or len(url)>2048 or any(ord(c)<33 or ord(c)>126 for c in url):
        raise res.ContractError("Invalid approved URL")
    u=urlsplit(url)
    if u.scheme!="https" or not u.hostname or u.netloc!=u.hostname or u.query or u.fragment or not u.path or not re.fullmatch(r"[a-z0-9.-]+",u.hostname):
        raise res.ContractError("Only exact HTTPS hostname and path; no credentials, query or alternate port")
    try:
        addr=ipaddress.ip_address(ip)
    except ValueError as exc:
        raise res.ContractError("Invalid approved IP") from exc
    if addr.version!=4 or not addr.is_global or addr.is_multicast or addr.is_reserved:
        raise res.ContractError("Only approved public IPv4 addresses")
    return ["--disable","--silent","--show-error","--fail","--proto","=https","--proto-redir","=https",
            "--max-redirs","0","--noproxy","*","--resolve",f"{u.hostname}:443:{addr}",
            "--connect-timeout",str(min(10,seconds)),"--max-time",str(seconds),
            "--max-filesize",str(max_bytes),"--globoff","--output","-","--url",url]

def fetch(url,ip,digest,max_bytes,seconds):
    args=plan(url,ip,digest,max_bytes,seconds)
    exe=shutil.which("curl",path="/usr/bin:/usr/local/bin:/bin")
    if not exe:
        raise res.ContractError("Trusted curl unavailable")
    p=subprocess.run([exe,*args],env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LANG":"C"},
                     stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=seconds+1)
    if p.returncode or len(p.stdout)>max_bytes:
        raise res.ContractError("Approved dependency fetch failed or exceeded limits")
    if "sha256:"+hashlib.sha256(p.stdout).hexdigest()!=digest:
        raise res.ContractError("Dependency content digest mismatch")
    return p.stdout
