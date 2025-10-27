import requests
from typing import List, Dict


def get_params(base_url: str, service_path: str, method: str, rutadocs: str) -> List[Dict]:
    if not base_url.endswith("/"):
        base_url += "/"
    #spec_url = f"{base_url}api-json"
    spec_url = f"{base_url}{rutadocs}"
    #spec_url = f"{base_url}docs-json"
    print("Obteniendo parametros de...: ",spec_url)
    try:
        spec = requests.get(spec_url, timeout=8).json()
    except Exception as e:
        raise RuntimeError(f"No se pudo obtener el spec: {e}")

    path_spec = spec.get("paths", {}).get(service_path, {}).get(method.lower())
    if not path_spec:
        raise RuntimeError("Endpoint no encontrado en el spec")

    params = []
    # ----------- query / path / header -----------
    for p in path_spec.get("parameters", []):
        schema = p.get("schema", {})
        params.append({
            "name": p["name"],
            "in": p["in"],
            "type": schema.get("type", "unknown")
        })

    # ----------- body (diagnóstico real) -----------
    rb = path_spec.get("requestBody")
    if rb:
        content = rb.get("content", {})
        first = next(iter(content.values()), {})  # application/json
        schema = first.get("schema", {})
        # mostramos la estructura real
        if "properties" in schema:
            for name, prop in schema["properties"].items():
                params.append({
                    "name": name,
                    "in": "body",
                    "type": prop.get("type", "unknown")
                })
        elif "$ref" in schema:
            # apunta a components/schemas
            ref = schema["$ref"].split("/")[-1]
            ref_schema = spec.get("components", {}).get("schemas", {}).get(ref, {})
            for name, prop in ref_schema.get("properties", {}).items():
                params.append({
                    "name": name,
                    "in": "body",
                    "type": prop.get("type", "unknown")
                })
        else:
            # fallback: devolvemos el schema tal cual para inspección
            params.append({
                "name": "body",
                "in": "body",
                "type": str(schema)  # veremos qué hay
            })
    return params