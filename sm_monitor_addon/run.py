import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

OPTIONS_PATH = "/data/options.json"
SSL_CTX = ssl._create_unverified_context()


def load_options():
    if os.path.isfile(OPTIONS_PATH):
        with open(OPTIONS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def check_tcp(host, port, timeout=2.5):
    clean = str(host or "").replace("http://", "").replace("https://", "").split("/")[0].split(":")[0].strip()
    if not clean:
        return False
    try:
        with socket.create_connection((clean, int(port or 80)), timeout=timeout):
            return True
    except Exception:
        return False


def _build_digest_header(method, uri, user, pw, www_auth):
    params = {}
    for k, v1, v2 in re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', www_auth):
        params[k.lower()] = v1 or v2
    realm = params.get("realm", "")
    nonce = params.get("nonce", "")
    qop_raw = params.get("qop", "")
    opaque = params.get("opaque", "")
    ha1 = hashlib.md5(f"{user}:{realm}:{pw}".encode("utf-8")).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode("utf-8")).hexdigest()
    qop = "auth" if "auth" in [q.strip().lower() for q in qop_raw.split(",") if q.strip()] else ""
    if qop:
        nc = "00000001"
        cnonce = secrets.token_hex(8)
        resp_hash = hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode("utf-8")).hexdigest()
        parts = [f'username="{user}"', f'realm="{realm}"', f'nonce="{nonce}"', f'uri="{uri}"', f"qop={qop}", f"nc={nc}", f'cnonce="{cnonce}"', f'response="{resp_hash}"']
    else:
        resp_hash = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode("utf-8")).hexdigest()
        parts = [f'username="{user}"', f'realm="{realm}"', f'nonce="{nonce}"', f'uri="{uri}"', f'response="{resp_hash}"']
    if opaque:
        parts.append(f'opaque="{opaque}"')
    return "Digest " + ", ".join(parts)


def _fetch_local_snapshot(target, user, pw, timeout=5.0):
    parsed = urllib.parse.urlparse(target)
    uri = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    if not uri:
        uri = "/"
    hdrs = {"User-Agent": "Mozilla/5.0", "Accept": "image/*,*/*;q=0.8", "Connection": "close"}
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=SSL_CTX))
    try:
        with opener.open(urllib.request.Request(target, headers=hdrs), timeout=timeout) as resp:
            ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            return ctype, resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as he:
        if he.code != 401 or not user:
            raise
        www_auth = he.headers.get("WWW-Authenticate", "")
        if "digest" in www_auth.lower():
            auth_val = _build_digest_header("GET", uri, user, pw, www_auth)
        else:
            auth_val = "Basic " + base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
        req2 = urllib.request.Request(target, headers={**hdrs, "Authorization": auth_val})
        with opener.open(req2, timeout=timeout) as resp2:
            ctype = (resp2.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            return ctype, resp2.read(2 * 1024 * 1024)


def _fetch_rtsp_snapshot(ip, user, pw, channel=1):
    if not shutil.which("ffmpeg"):
        return b""
    clean_ip = str(ip or "").strip().replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    if not clean_ip:
        return b""
    auth = ""
    if user:
        u_q = urllib.parse.quote(user, safe="")
        p_q = urllib.parse.quote(pw or "", safe="")
        auth = f"{u_q}:{p_q}@"
    rtsp_urls = [
        f"rtsp://{auth}{clean_ip}:554/cam/realmonitor?channel={channel}&subtype=1",
        f"rtsp://{auth}{clean_ip}:554/cam/realmonitor?channel={channel}&subtype=0",
        f"rtsp://{auth}{clean_ip}:554/Streaming/Channels/{channel}02",
    ]
    for rurl in rtsp_urls:
        try:
            proc = subprocess.run(
                ["ffmpeg", "-y", "-rtsp_transport", "tcp", "-i", rurl, "-frames:v", "1", "-q:v", "4", "-f", "image2", "pipe:1"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=7,
            )
            if proc.returncode == 0 and proc.stdout and len(proc.stdout) > 500:
                return proc.stdout
        except Exception:
            continue
    return b""


def process_snap_job(job, base_url, token):
    job_id = job.get("job_id")
    url = (job.get("snapshot_url") or "").strip()
    ip = (job.get("ip") or "").strip()
    port = str(job.get("porta") or "80").strip()
    user = (job.get("usuario") or "").strip()
    pw = (job.get("senha") or "").strip()
    ch = int(job.get("channel") or 1)
    http_port = "80" if port in ("37777", "554", "8000", "34567") else port

    if url:
        if "channel=" in url:
            url = re.sub(r"channel=\d+", f"channel={ch}", url)
        elif re.search(r"/channels/\d+01/", url):
            url = re.sub(r"/channels/\d+01/", f"/channels/{ch}01/", url)
        candidates = [url]
    else:
        candidates = [
            f"http://{ip}:{http_port}/cgi-bin/snapshot.cgi?channel={ch}",
            f"http://{ip}:{http_port}/ISAPI/Streaming/channels/{ch}01/picture",
        ]
        if ch == 1:
            candidates.extend([f"http://{ip}:{http_port}/cgi-bin/snapshot.cgi", f"http://{ip}:{http_port}/snapshot.jpg"])

    payload = {"job_id": job_id, "error": "Sem resposta do equipamento na rede local."}
    for target in candidates:
        if not target.startswith("http"):
            continue
        for attempt in range(2):
            try:
                ctype, raw = _fetch_local_snapshot(target, user, pw, timeout=5.0)
                if ctype.startswith("image/") and raw:
                    b64 = base64.b64encode(raw).decode("ascii")
                    payload = {"job_id": job_id, "image_data": f"data:{ctype};base64,{b64}", "url": target}
                    break
            except Exception as ex:
                payload = {"job_id": job_id, "error": str(ex)}
                if attempt == 0:
                    time.sleep(0.3)
        if payload.get("image_data"):
            break

    if not payload.get("image_data") and ip:
        rtsp_raw = _fetch_rtsp_snapshot(ip, user, pw, ch)
        if rtsp_raw:
            b64 = base64.b64encode(rtsp_raw).decode("ascii")
            payload = {"job_id": job_id, "image_data": f"data:image/jpeg;base64,{b64}", "url": f"rtsp://{ip}:554/ch{ch}"}

    try:
        req = urllib.request.Request(
            f"{base_url}/api/agent/snapshot-result",
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "X-Agent-Token": token},
        )
        urllib.request.urlopen(req, timeout=8, context=SSL_CTX).close()
    except Exception as ex:
        print(f"Erro ao enviar snapshot {job_id}: {ex}", flush=True)


def snapshot_poll_loop():
    while True:
        opts = load_options()
        base_url = str(opts.get("server_url") or "").rstrip("/")
        token = str(opts.get("agent_token") or "").strip()
        if not base_url or not token:
            time.sleep(5)
            continue
        try:
            req = urllib.request.Request(f"{base_url}/api/agent/poll", headers={"X-Agent-Token": token})
            with urllib.request.urlopen(req, timeout=22, context=SSL_CTX) as resp:
                jobs = json.loads(resp.read().decode("utf-8")).get("jobs", [])
                for job in jobs:
                    process_snap_job(job, base_url, token)
        except Exception:
            time.sleep(3)


def main():
    print("Iniciando S.M. Tecnologia Monitor Add-on v1.2.0...", flush=True)
    threading.Thread(target=snapshot_poll_loop, daemon=True).start()
    while True:
        opts = load_options()
        base_url = str(opts.get("server_url") or "").rstrip("/")
        token = str(opts.get("agent_token") or "").strip()
        interval = max(15, int(opts.get("interval_seconds") or 60))

        if not base_url or not token:
            print("Aguardando configurar server_url e agent_token nas Opções do Add-on...", flush=True)
            time.sleep(15)
            continue

        try:
            req_t = urllib.request.Request(
                f"{base_url}/api/agent/targets",
                headers={"X-Agent-Token": token},
            )
            with urllib.request.urlopen(req_t, timeout=10, context=SSL_CTX) as r:
                targets = json.loads(r.read().decode("utf-8")).get("targets", [])

            results = [
                {"id": t["id"], "host": t["host"], "online": check_tcp(t["host"], t["port"])}
                for t in targets
            ]
            req_r = urllib.request.Request(
                f"{base_url}/api/agent/report",
                data=json.dumps({"equipment": results}).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "X-Agent-Token": token},
            )
            with urllib.request.urlopen(req_r, timeout=10, context=SSL_CTX) as resp:
                print(f"Reportado {len(results)} equipamento(s) -> HTTP {resp.status}", flush=True)
        except Exception as ex:
            print(f"Erro ao sincronizar: {ex}", flush=True)

        time.sleep(interval)


if __name__ == "__main__":
    main()
