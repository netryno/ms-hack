from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, HttpUrl
from typing import List, Dict, Any, Optional
from app.swagger_explorer import get_services, diagnose
from app.sqli_tester import test_service
from app.params_extractor import get_params
from app.vuln_runner import scan_vulnerabilities


app = FastAPI(title="API Auditor", version="1.0.0")

class ScanIn(BaseModel):
    base_url: HttpUrl
    token: str

class ServiceOut(BaseModel):
    path: str
    method: str

class VulnOut(BaseModel):
    path: str
    method: str
    parameter: str | None = None   # <-- acepta null
    body: Optional[Dict[str, Any]] = None   # <-- nuevo
    payload: str
    strategy: str
    status_code: int

class ParamsIn(BaseModel):
    base_url: HttpUrl
    token: str          # aunque no lo usemos, lo dejamos para futuras versiones
    service_path: str
    method: str         # GET, POST, etc.

class ParamOut(BaseModel):
    name: str
    _in: str  # "in" es palabra reservada en Python
    type: str

    class Config:
        fields = {"_in": "in"}  # devolveremos "in" en el JSON

# ---------- endpoints ----------
@app.post("/services", response_model=List[ServiceOut])
def list_services(payload: ScanIn):
    try:
        return get_services(str(payload.base_url))
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
'''
@app.post("/vulnerabilities", response_model=List[VulnOut])
def scan_vulns(payload: ScanIn):
    try:
        services = get_services(str(payload.base_url))
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    all_vulns = []
    for svc in services:
        all_vulns.extend(test_service(str(payload.base_url), payload.token, svc))
    return all_vulns
'''

@app.post("/guess")
def guess_spec(payload: ScanIn):
    """Te dice qué rutas probó y cómo respondieron."""
    return diagnose(str(payload.base_url))


@app.post("/params", response_model=List[ParamOut])
def params(payload: ParamsIn):
    try:
        result = diagnose(str(payload.base_url))
        first_match = next((key for key, value in result.items() if value.get("json") == True), "")
        print("Primera ruta con JSON: ", first_match)
        data = get_params(str(payload.base_url), payload.service_path, payload.method.upper(), first_match)
        return [ParamOut(name=p["name"], _in=p["in"], type=p["type"]) for p in data]
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/vulnerabilities", response_model=List[VulnOut])
def vulnerabilities(payload: ScanIn):
    try:
        result = diagnose(str(payload.base_url))
        first_match = next((key for key, value in result.items() if value.get("json") == True), "")
        return scan_vulnerabilities(str(payload.base_url), payload.token, first_match)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))