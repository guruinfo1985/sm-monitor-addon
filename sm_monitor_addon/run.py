import json
import os
import socket
import ssl
import time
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


def main():
    print("Iniciando S.M. Tecnologia Monitor Add-on...", flush=True)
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
