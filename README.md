# InternalDesk API — Seguridad en Aplicaciones (`tarea_final_lab_seguridad_sa`)

Laboratorio de auditoría, remediación y automatización DevSecOps sobre **InternalDesk API** (`app_final_sa`), una API REST desarrollada en **Python 3.12** con **FastAPI**, **SQLite** y **PyJWT** para gestión interna de tickets de soporte en entorno controlado.

> [!NOTE]
> Todas las cuentas, contraseñas y datos sembrados en `app_final_sa/database.py` son ficticios y de uso exclusivo en laboratorio local aislado.

---

## Estructura del Repositorio

- `app_final_sa/` — Aplicación FastAPI (`main.py`, `auth.py`, `database.py`).
- `tests/` — Suite automatizada de seguridad (`test_security.py`, 7 pruebas en `pytest`).
- `seguridad/` — Regla personalizada SAST en Semgrep (`semgrep_rules.yml`) y casos de prueba (`semgrep_rules.py`).
- `politica/` — Política Rego para OPA (`security.rego`) y entradas de prueba (`input_allow.json`, `input_deny.json`, `deploy_config.json`).
- `infra/` — Definiciones IaC en Terraform para comparación (`infra/insegura/main.tf` e `infra/segura/main.tf`).
- `.github/workflows/security-pipeline.yml` — Pipeline DevSecOps en GitHub Actions (6 jobs: `security-tests`, `sast-semgrep`, `sca-and-sbom`, `policy-opa`, `container-trivy`, `dast-zap`).
- `Dockerfile` y `.dockerignore` — Empaquetado de contenedor con usuario no privilegiado (`appuser`).
- `requirements.txt` y `requirements-lock.txt` — Dependencias directas y entorno congelado (24 paquetes).
- `evidencia/` — Reportes y capturas reproducibles de las ejecuciones **antes** (`01d0bba`) y **después** (`f4db39f`).

---

## Instalación y Ejecución Local

### 1. Crear entorno virtual e instalar dependencias congeladas

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements-lock.txt
```

*(En Linux/macOS: `source .venv/bin/activate`.)*

### 2. Levantar la API localmente

```powershell
uvicorn app_final_sa.main:app --host 127.0.0.1 --port 8000
```

- Documentación interactiva: `http://127.0.0.1:8000/docs`
- Healthcheck: `GET http://127.0.0.1:8000/health`

Cuentas ficticias sembradas automáticamente en `internaldesk.db` (`app_final_sa/database.py`):

| Usuario | Contraseña | Rol |
|---|---|---|
| `Sofia` | `SofiaPass2026?` | `user` |
| `Steve` | `StevePass2026?` | `user` |
| `admin` | `AdminPass2026?` | `admin` |

---

## Reproducción de Controles de Seguridad

### 1. Pruebas automatizadas de seguridad (`pytest`)

```powershell
pytest -v
```

Ejecuta los 7 casos de `tests/test_security.py` contra una base SQLite temporal aislada (`INTERNALDESK_DB`): acceso legítimo a recurso propio, denegación BOLA/IDOR (`403`), rechazo de JWT ausente/inválido (`401`), validación de entrada (`422`), restricción de rol en `/admin/audit-summary`, búsqueda legítima y bloqueo de SQL Injection.

### 2. Análisis estático SAST (`Semgrep`)

```bash
# Validar regla personalizada (# ruleid vs # ok)
semgrep --test --config seguridad/semgrep_rules.yml seguridad/semgrep_rules.py

# Escanear la aplicación (bloquea en severidad ERROR)
semgrep scan --config seguridad/semgrep_rules.yml --config p/python --metrics=off --severity ERROR --error app_final_sa
```

### 3. SCA y generación de SBOM (`pip-audit` y `cyclonedx-py`)

```bash
pip install pip-audit cyclonedx-bom
pip-audit -r requirements-lock.txt --format json --output pip_audit_ci.json
cyclonedx-py requirements requirements-lock.txt --of JSON -o sbom_ci.json
```

### 4. Política como código (`OPA / Rego`)

```bash
# Casos demostrativos (permitido vs denegado)
opa eval -d politica/security.rego -i politica/input_allow.json "data.internaldesk.security.deny"
opa eval -d politica/security.rego -i politica/input_deny.json "data.internaldesk.security.deny"

# Evaluación bloqueante de configuración activa
opa eval --fail-defined -d politica/security.rego -i politica/deploy_config.json "data.internaldesk.security.deny[_]"
```

### 5. Infraestructura como código (`Checkov`)

```bash
checkov -d infra/insegura --framework terraform
checkov -d infra/segura --framework terraform
```

### 6. Contenedorización y escaneo de imagen (`Docker` + `Trivy`)

```bash
docker build -t internaldesk-api:lab .
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image --severity CRITICAL,HIGH,MEDIUM,LOW --exit-code 0 internaldesk-api:lab
```

### 7. Pruebas dinámicas pasivas (`OWASP ZAP Baseline`)

Con la API levantada en `http://127.0.0.1:8000`:

```bash
docker run --rm --network host -v "$(pwd)/zap_out:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://127.0.0.1:8000/docs -r zap_report.html -J zap_report.json -w zap_report.md -I
```

---

## Trazabilidad de Commits de Referencia

- **`01d0bba`** — Versión inicial con defectos controlados (BOLA/IDOR, SQLi, `deploy_config.json` inseguro); bloqueada por Gates 1, 2 y 3 en GitHub Actions (`evidencia/antes/`).
- **`f4db39f`** — Remediación de BOLA/IDOR (`row["owner_id"] != current_user["id"]`), parametrización SQL con escape de comodines `LIKE` (`ESCAPE '\'`) y endurecimiento de `politica/deploy_config.json`; 6/6 jobs aprobados en CI (`evidencia/despues/`).
