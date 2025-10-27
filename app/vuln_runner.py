import requests
from typing import List, Dict, Any
from app.params_extractor import get_params
from app.sqli_tester import SQLI_PAYLOADS, _detect

import json
import os

#FINDINGS_FILE = os.path.join(os.path.dirname(__file__), "findings.json") 
FINDINGS_FILE = "/app/findings.json"

# ---------- helpers ----------
def _default_for_type(t: str) -> Any:
    defaults = {"string": "", "number": 1, "integer": 1, "boolean": True}
    return defaults.get(t, 1)


def _build_body(params: List[Dict], respect_type: bool, string_payload: str) -> Dict[str, Any]:
    body = {}
    for p in params:
        if p["in"] != "body":
            continue
        if respect_type:
            body[p["name"]] = string_payload if p["type"] == "string" else _default_for_type(p["type"])
        else:
            if p["type"] in ("number", "integer"):
                body[p["name"]] = f"1{string_payload}"
            else:
                body[p["name"]] = string_payload
    return body


def _try_request(base_url: str, token: str, path: str, method: str,
                 query: Dict[str, Any], body: Dict[str, Any]) -> tuple[bool, int]:
    """Devuelve (vulnerable: bool, status_code: int)"""
    hdr = {"Authorization": f"Bearer {token}"}
    path_sin_barra = path[1:]
    try:
        if method.upper() == "GET":
            r = requests.get(f"{base_url}{path_sin_barra}", headers=hdr, params=query, timeout=10)
        else:
            r = requests.request(method, f"{base_url}{path_sin_barra}", headers=hdr, params=query, json=body, timeout=10)
        print(f"{base_url}{path_sin_barra}    [<-] {r.status_code}")
        # vulnerable si: 200-250 o 500
        vulnerable = 200 <= r.status_code <= 250 or r.status_code == 500
        return vulnerable, r.status_code
    except Exception as e:
        print(f"    [!] Request falló: {e}")
        return False, 0


# ---------- scanner ----------
def scan_vulnerabilities(base_url: str, token: str,  rutadocs: str) -> List[Dict[str, Any]]:
    print("[+] Obteniendo listado de servicios...")
    from app.swagger_explorer import get_services
    services = get_services(base_url)
    print(f"[+] Se encontraron {len(services)} endpoints")

    findings = []
    for svc in services:
        path, method = svc["path"], svc["method"]
        print(f"\n[*] Analizando {method} {path}")
        try:
            params = get_params(base_url, path, method, rutadocs)
        except Exception as e:
            print(f"    [-] No se pudieron extraer parámetros: {e}")
            continue
        if not params:
            print("    [-] Sin parámetros")
            continue
        print(f"    [+] Parámetros encontrados: {[p['name'] for p in params]}")



        # Estrategia 1: respetar tipos (solo strings → SQLi)
        print("    [*] Estrategia 1: respetando tipos")
        body_respect = _build_body(params, respect_type=True, string_payload=SQLI_PAYLOADS[0])
        # si el body NO tiene strings -> no hay nada que inyectar
        if body_respect and all(isinstance(v, (int, float)) for v in body_respect.values()):
            print("    [-] Body 100 % numérico – se salta estrategia 1")
        else:
            for pl in SQLI_PAYLOADS:
                query = {}
                body = {}
                for p in params:
                    if p["in"] in ("query", "path"):
                        query[p["name"]] = pl if p["type"] == "string" else _default_for_type(p["type"])
                    elif p["in"] == "body":
                        body = _build_body(params, respect_type=True, string_payload=pl)
                vuln, code = _try_request(base_url, token, path, method, query, body)
                if vuln:
                    item = {
                        "path": path,
                        "method": method,
                        "parameter": p["name"],
                        "body": body,
                        "payload": pl,
                        "strategy": "respect_type",
                        "status_code": code
                    }
                    findings.append(item)
                    _save_finding(item)
                    print(f"    [VULN] SQLi (respetando tipo) payload: {pl}  -> status: {code}")
                    break
        # Estrategia 2: force string
        print("    [*] Estrategia 2: force string")
        for pl in SQLI_PAYLOADS:
            query = {}
            body = {}
            for p in params:
                if p["in"] in ("query", "path"):
                    if p["type"] in ("number", "integer"):
                        query[p["name"]] = f"1{pl}"
                    else:
                        query[p["name"]] = pl
                elif p["in"] == "body":
                    body = _build_body(params, respect_type=False, string_payload=pl)
            vuln, code = _try_request(base_url, token, path, method, query, body)
            if vuln:
                item = {
                    "path": path,
                    "method": method,
                    "parameter": p["name"],
                    "body": body,
                    "payload": pl,
                    "strategy": "force_string",
                    "status_code": code
                }
                findings.append(item)
                _save_finding(item) 
                print(f"    [VULN] SQLi (force string) payload: {pl}  -> status: {code}")
                break

    print(f"\n[+] Escaneo finalizado. Hallazgos: {len(findings)}")
    return findings

def _save_finding(obj: Dict[str, Any]) -> None:
    """Añade el hallazgo al fichero findings.json (crea o actualiza)."""
    print('***fichero: ', FINDINGS_FILE)
    try:
        if os.path.exists(FINDINGS_FILE):
            with open(FINDINGS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        else:
            data = []
        data.append(obj)
        with open(FINDINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"    [!] No se pudo escribir findings.json: {e}")