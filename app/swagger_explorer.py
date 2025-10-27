import requests
from typing import List, Dict, Tuple, Optional

# ordenadas por probabilidad en NestJS cuando la UI está en /api
CANDIDATES = (
    "api-json",
    "docs-json",
    "swagger.json",
    "swagger/doc-json",
    "doc",
    "json",
    "v3/api-docs",
    "docs",
    "api/docs",
    "~docs",
    "api/swagger.yml"
)


def _find_spec(base: str) -> Tuple[Optional[Dict], Optional[str]]:
    """Devuelve (spec_dict, url_utilizada) o (None, None) si no hay caso."""
    if not base.endswith("/"):
        base += "/"
    for cand in CANDIDATES:
        try:
            url = base + cand
            r = requests.get(url, timeout=8)
            if r.status_code == 200 and r.headers.get("content-type", "").startswith("application/json"):
                return r.json(), url
        except Exception:
            continue
    return None, None


def get_services(swagger_url: str) -> List[Dict[str, str]]:
    spec, used = _find_spec(swagger_url)
    if spec is None:
        raise RuntimeError(
            f"No se encontró OpenAPI JSON. Probad estas rutas: {', '.join(CANDIDATES)}"
        )
    if "paths" not in spec:
        raise RuntimeError(
            f"La respuesta NO es un OpenAPI válido (falta 'paths'). "
            f"URL probada: {used}  Respuesta: {str(spec)[:200]}..."
        )
    services = []
    for path, methods in spec["paths"].items():
        for method in methods.keys():
            services.append({"path": path, "method": method.upper()})
    return services


def diagnose(base: str) -> Dict[str, any]:
    """Para el endpoint /guess: devuelve qué rutas respondieron."""
    if not base.endswith("/"):
        base += "/"
    report = {}
    for cand in CANDIDATES:
        url = base + cand
        try:
            r = requests.get(url, timeout=5)
            report[cand] = {
                "status": r.status_code,
                "content-type": r.headers.get("content-type", ""),
                "json": r.status_code == 200 and r.headers.get("content-type", "").startswith("application/json"),
            }
        except Exception as e:
            report[cand] = {"error": str(e)}
    return report