# NetBaseline Auditor

[![CI Tests](https://github.com/Erikgmzc/net-baseline-auditor/actions/workflows/tests.yml/badge.svg)](https://github.com/Erikgmzc/net-baseline-auditor/actions/workflows/tests.yml)

Herramienta defensiva de auditoría de puertos TCP y detección de cambios para redes informáticas y OT autorizadas.

NetBaseline Auditor analiza una dirección IP o una subred limitada, identifica puertos abiertos y compara el resultado con un baseline JSON anterior para detectar:

- hosts nuevos;
- hosts que dejan de aparecer;
- puertos recién abiertos;
- puertos cerrados respecto al baseline.

Solo utiliza funciones de red TCP y la librería estándar de Python. No realiza explotación, autenticación ni modificación de servicios.

> **Uso autorizado:** utiliza esta herramienta únicamente sobre sistemas propios o con autorización expresa del responsable de la red.

## Características

- Escaneo TCP concurrente.
- Dirección IP individual o subred CIDR.
- Perfiles IT, OT y combinado.
- Lista manual de puertos.
- Captura limitada de banners.
- Exportación a JSON, CSV y Markdown.
- Comparación automática con un baseline.
- Clasificación básica de severidad.
- Código de salida compatible con automatización.
- Sin dependencias externas de ejecución.

## Requisitos

- Python 3.10 o superior.
- Windows, Linux o macOS.
- Permiso para conectarse a los equipos y puertos auditados.

## Instalación

Desde la raíz del proyecto:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install -e ".[dev]"
```

Con el entorno activo, el comando instalado será `net-audit`.

En Linux o macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e ".[dev]"
```

## Uso rápido

Mostrar la ayuda:

```powershell
net-audit --help
```

Escanear una única dirección con el perfil combinado:

```powershell
net-audit 127.0.0.1
```

Escanear el perfil OT:

```powershell
net-audit 192.168.10.0/28 --profile ot
```

Comprobar puertos concretos:

```powershell
net-audit 192.168.10.10 --ports 22,80,443,502,8000 --timeout 0.8
```

## Perfiles disponibles

| Perfil | Puertos principales |
| --- | --- |
| `it` | 22, 53, 80, 139, 443, 445, 3306, 3389, 5432, 8000, 8080 |
| `ot` | 22, 23, 80, 102, 443, 502, 1883, 4840, 20000, 44818 |
| `all` | Unión de los perfiles IT y OT. Es el valor predeterminado |

`--ports` tiene prioridad sobre `--profile`. La lista debe contener puertos separados por comas y dentro del rango 1-65535.

## Crear y comparar un baseline

El primer escaneo puede guardarse como baseline JSON:

```powershell
net-audit 127.0.0.1 --profile all --output baselines/lab.json
```

Después, el mismo objetivo puede auditarse y compararse:

```powershell
net-audit 127.0.0.1 --profile all --baseline baselines/lab.json
```

El resultado también puede guardarse junto con el resultado de la comparación:

```powershell
net-audit 192.168.10.0/28 --profile ot --baseline baselines/lab.json --output reports/current.json
```

## Exportar informes

JSON:

```powershell
net-audit 127.0.0.1 --output baselines/lab.json
```

CSV:

```powershell
net-audit 127.0.0.1 --csv reports/audit.csv
```

Markdown:

```powershell
net-audit 127.0.0.1 --md reports/audit.md
```

Los formatos pueden combinarse:

```powershell
net-audit 127.0.0.1 --baseline baselines/lab.json --output reports/audit.json --csv reports/audit.csv --md reports/audit.md
```

Los archivos CSV usan `;` como separador y UTF-8 con BOM para facilitar su apertura en Excel. Los informes Markdown incluyen una tabla de servicios y, si se proporciona baseline, una tabla de desviaciones.

## Resultados y códigos de salida

| Código | Significado |
| --- | --- |
| `0` | Escaneo completado sin desviaciones |
| `1` | Se encontraron desviaciones respecto al baseline |
| `2` | Error de configuración, validación o archivo no encontrado |

El código `1` permite utilizar el programa en scripts, CI/CD o tareas programadas para detectar drift.

## Estructura del proyecto

```text
.
├── baselines/                  # Archivos JSON de referencia
├── docs/screenshots/           # Capturas de uso y resultados
├── reports/                    # Informes y exportaciones generadas
├── src/auditor/
│   ├── cli.py                  # Argumentos y flujo de la CLI
│   ├── diff.py                 # Comparación con baseline
│   ├── profiles.py             # Perfiles y validación de puertos
│   ├── reporter.py             # Exportadores CSV y Markdown
│   └── scanner.py              # Escaneo TCP concurrente
├── tests/
│   └── test_auditor.py         # Pruebas unitarias
├── pyproject.toml
└── README.md
```

## Ejecución de pruebas

```powershell
pytest
```

Las pruebas cubren perfiles y puertos personalizados, límites de rangos, detección de drift y exportación de CSV/Markdown.

## Seguridad y límites

- Los rangos CIDR están limitados a 1024 direcciones.
- Para subredes, solo se muestran los hosts que tienen al menos un puerto abierto.
- El banner recibido se limita a 128 bytes y 80 caracteres.
- Los puertos de mayor riesgo pueden aparecer como `high` en la comparación con baseline.
- El escaneo debe realizarse con ventanas temporales y niveles de concurrencia adecuados a los equipos de producción.
- Se recomienda crear el baseline durante una ventana de mantenimiento o con el inventario conocido de servicios.

## Ejemplo visual

![Ayuda del comando](docs/screenshots/helpcommand.png)

![Baseline del laboratorio](docs/screenshots/baselinelab.png)

## Licencia

A definir por el propietario del proyecto.