# 🛡️ Security SAST Agent

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/LLM-Powered-purple?style=for-the-badge&logo=openai&logoColor=white" alt="LLM">
  <img src="https://img.shields.io/badge/OWASP-Top%2010-red?style=for-the-badge" alt="OWASP">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
</p>

<p align="center">
  <strong>🔍 Static Application Security Testing (SAST) powered by AI</strong>
</p>

<p align="center">
  <em>Detecta vulnerabilidades de seguridad en código C#, ASP.NET, .NET Core, JavaScript y Razor</em>
</p>

<p align="center">
  <a href="https://agents.boyscout.dev">
    <img src="https://img.shields.io/badge/🤖_agents.boyscout.dev-AI_Agents_Collection-orange?style=for-the-badge" alt="agents.boyscout.dev">
  </a>
</p>

---

## ⚡ Quick Start

```bash
# Clonar e instalar
git clone https://github.com/your-repo/agentSAST.git
cd agentSAST
pip install -r requirements.txt

# Ejecutar (modo interactivo)
python main.py

# O modo CLI rápido
python main.py --path /tu/proyecto --no-llm
```

---

## 🎯 ¿Qué detecta?

<table>
<tr>
<td width="50%">

### 🔐 Secrets & Configuration
- Passwords hardcodeados
- API keys y tokens embebidos
- Connection strings con credenciales
- AWS/Azure/GCP credentials
- JWT secrets expuestos
- SSL validation deshabilitada
- CORS misconfiguration

</td>
<td width="50%">

### 🔓 Authentication & Authorization
- Controllers sin `[Authorize]`
- JWT sin validación de expiración
- Algoritmo JWT 'none' aceptado
- IDOR (Insecure Direct Object Reference)
- `[AllowAnonymous]` en endpoints sensibles
- Bypass de verificación de roles

</td>
</tr>
<tr>
<td width="50%">

### 💉 Injection & Input Validation
- **SQL Injection** (concatenación, string.Format)
- **XSS** (Html.Raw, innerHTML, eval)
- **Command Injection** (Process.Start, exec)
- **Path Traversal** (file operations)
- **XXE** (XML External Entity)
- **Unsafe Deserialization** (BinaryFormatter)
- **LDAP Injection**

</td>
<td width="50%">

### 🔑 Cryptographic Misuse
- MD5/SHA1 para passwords
- DES/3DES (algoritmos obsoletos)
- Keys/IVs hardcodeados
- Modo ECB (inseguro)
- `System.Random` para tokens
- Falta de salt en hashing

</td>
</tr>
</table>

---

## 🚀 Modos de Uso

### 1️⃣ Menú Interactivo (Recomendado)

```bash
python main.py
```

Te guía paso a paso:
1. Seleccionar directorio a analizar
2. Elegir proveedor LLM (Ollama/OpenAI/Anthropic/Ninguno)
3. Configurar extensiones y categorías
4. Ejecutar análisis

### 2️⃣ CLI Directo

```bash
# Solo scanner (rápido, más falsos positivos)
python main.py --path ./src --no-llm

# Con Ollama (local, gratis)
python main.py --path ./src --provider ollama --model ollama/deepcoder:14b

# Con OpenAI
python main.py --path ./src --provider openai --model gpt-4o

# Con Anthropic
python main.py --path ./src --provider anthropic --model claude-sonnet-4-20250514
```

### 3️⃣ Opciones CLI

| Flag | Descripción |
|------|-------------|
| `-p, --path` | Directorio a analizar |
| `-m, --model` | Modelo LLM a usar |
| `--provider` | `ollama`, `openai`, `anthropic` |
| `-o, --output` | Ruta del reporte de salida |
| `-e, --extensions` | Extensiones a escanear |
| `--no-llm` | Solo scanner, sin análisis LLM |
| `-i, --interactive` | Forzar menú interactivo |

---

## 📊 Ejemplo de Reporte

El agente genera un reporte Markdown completo:

```markdown
# Reporte de Auditoría de Seguridad (SAST)

## Resumen Ejecutivo

| Severidad | Cantidad |
|-----------|----------|
| Critical  | 2        |
| High      | 5        |
| Medium    | 8        |

### Nivel de Riesgo: [CRITICO]
> Se requiere remediación INMEDIATA.
> Risk Score: 45

## Vulnerabilidades Encontradas

### [Critical] SQL Injection en UserController

- **Archivo:** `Controllers/UserController.cs`
- **Línea:** 45
- **CWE:** CWE-89

**Código vulnerable:**
var query = "SELECT * FROM Users WHERE id = " + userId;

**Escenario de explotación:**
Un atacante puede inyectar: ' OR '1'='1' --

**Solución:**
var query = "SELECT * FROM Users WHERE id = @id";
cmd.Parameters.AddWithValue("@id", userId);
```

---

## 🏗️ Arquitectura

```
agentSAST/
├── main.py          # 🎮 Entry point + menú interactivo
├── scanner.py       # 🔍 Motor de detección (50+ patrones)
├── analyzer.py      # 🧠 Integración con LLMs
├── reporter.py      # 📄 Generador de reportes
├── config.json      # ⚙️ Configuración persistente
└── requirements.txt # 📦 Dependencias
```

### Pipeline de Análisis

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│   SCANNER   │────▶│  ANALYZER   │────▶│  REPORTER   │
│  (Patrones) │     │    (LLM)    │     │ (Markdown)  │
└─────────────┘     └─────────────┘     └─────────────┘
     │                    │                    │
     ▼                    ▼                    ▼
  50+ regex          Confirma/descarta    Risk Score
  por archivo        falsos positivos     + Fixes
```

---

## 🤖 Proveedores LLM Soportados

| Provider | Modelo Recomendado | Notas |
|----------|-------------------|-------|
| **Ollama** | `deepcoder:14b` | Local, gratis, privado |
| **OpenAI** | `gpt-4o` | Mejor precisión |
| **Anthropic** | `claude-sonnet-4-20250514` | Excelente para código |

### Configurar Ollama (Local)

```bash
# Instalar Ollama
# https://ollama.com

# Descargar modelo
ollama pull deepcoder:14b

# Ejecutar agente
python main.py --provider ollama
```

---

## 📋 Severidades

| Nivel | Descripción | Acción |
|-------|-------------|--------|
| 🔴 **Critical** | Explotable con alto impacto (RCE, data breach) | Inmediata |
| 🟠 **High** | Explotable con impacto significativo | Urgente |
| 🟡 **Medium** | Explotable bajo condiciones específicas | Corto plazo |
| 🔵 **Low** | Issue menor o requiere acceso interno | Planificar |

---

## 🛠️ Extensiones Soportadas

- `.cs` - C#
- `.js` / `.ts` / `.tsx` - JavaScript / TypeScript
- `.cshtml` / `.razor` - Razor Views
- `.config` / `.json` / `.xml` - Configuración
- `.aspx` - ASP.NET Web Forms

---

## 📚 Referencias

- [OWASP Top 10 2021](https://owasp.org/Top10/)
- [CWE Top 25](https://cwe.mitre.org/top25/)
- [Microsoft Secure Coding Guidelines](https://docs.microsoft.com/en-us/dotnet/standard/security/)
- [OWASP .NET Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DotNet_Security_Cheat_Sheet.html)

---

## 🤝 Contribuir

¿Encontraste un falso positivo? ¿Quieres agregar más patrones?

1. Fork el repo
2. Crea tu branch (`git checkout -b feature/nuevo-patron`)
3. Commit tus cambios (`git commit -m 'Add: detector de X'`)
4. Push al branch (`git push origin feature/nuevo-patron`)
5. Abre un Pull Request

---

## 📄 Licencia

MIT License - Ver [LICENSE](LICENSE) para más detalles.

---

<p align="center">
  <strong>Parte de la colección de agentes de IA</strong>
</p>

<p align="center">
  <a href="https://agents.boyscout.dev">
    <img src="https://img.shields.io/badge/🤖_Más_agentes_en-agents.boyscout.dev-blue?style=for-the-badge" alt="agents.boyscout.dev">
  </a>
</p>

<p align="center">
  <sub>Made with ❤️ by the boyscout.dev team</sub>
</p>
