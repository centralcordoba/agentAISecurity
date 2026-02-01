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

---

## 🦙 Guía Completa: Instalar Ollama + DeepSeek (GRATIS)

Ollama te permite ejecutar modelos de IA **localmente en tu PC**, sin costo y con total privacidad. Tu código nunca sale de tu máquina.

### 1️⃣ Descargar Ollama

#### Windows

1. Ve a **https://ollama.com/download**
2. Click en **"Download for Windows"**
3. Ejecuta el instalador `OllamaSetup.exe`
4. Sigue el wizard (Next → Next → Install → Finish)

#### macOS

```bash
# Opción 1: Descarga directa
# Ve a https://ollama.com/download y descarga el .dmg

# Opción 2: Con Homebrew
brew install ollama
```

#### Linux

```bash
# Instalación con una línea
curl -fsSL https://ollama.com/install.sh | sh
```

---

### 2️⃣ Verificar la Instalación

Abre una **nueva terminal** (CMD, PowerShell, o Terminal) y ejecuta:

```bash
ollama --version
```

Deberías ver algo como:
```
ollama version 0.5.4
```

Si dice "command not found", reinicia tu terminal o PC.

---

### 3️⃣ Iniciar el Servicio Ollama

#### Windows
Ollama se inicia automáticamente. Busca el ícono 🦙 en la bandeja del sistema (esquina inferior derecha).

#### macOS / Linux
```bash
# Iniciar el servicio
ollama serve
```

> 💡 **Tip:** En Windows, Ollama corre como servicio en background. En Linux/Mac puedes dejarlo corriendo en una terminal separada.

#### Verificar que está corriendo

```bash
# Debe responder con la lista de modelos (vacía al inicio)
ollama list
```

Salida esperada:
```
NAME    ID    SIZE    MODIFIED
```

---

### 4️⃣ Descargar DeepSeek (Modelo Gratuito)

DeepSeek es un modelo de código abierto excelente para análisis de seguridad. Hay varias versiones:

#### Opción A: DeepSeek R1 (Mejor razonamiento - RECOMENDADO para seguridad)

```bash
# Excelente para detectar vulnerabilidades complejas
ollama pull deepseek-r1:14b
```

#### Opción B: DeepSeek Coder V2 (Especializado en código)

```bash
# 16GB de RAM recomendados
ollama pull deepseek-coder-v2:16b
```

#### Opción C: DeepSeek R1 Distill (Más ligero)

```bash
# Para PCs con menos recursos (8GB RAM)
ollama pull deepseek-r1:7b
```

#### Opción D: DeepCoder (Optimizado para código)

```bash
# Muy bueno para auditoría de seguridad
ollama pull deepcoder:14b
```

> ⏳ **La descarga puede tardar** dependiendo de tu conexión:
> - Modelos 7B: ~4GB, 5-10 minutos
> - Modelos 14B: ~8GB, 10-20 minutos
> - Modelos 16B: ~9GB, 15-25 minutos

---

### 5️⃣ Verificar el Modelo Descargado

```bash
ollama list
```

Salida esperada:
```
NAME                    ID              SIZE      MODIFIED
deepseek-r1:14b         abc123def456    8.9 GB    2 minutes ago
```

---

### 6️⃣ Probar el Modelo (Opcional)

Puedes chatear directamente con el modelo para verificar que funciona:

```bash
ollama run deepseek-r1:14b
```

Escribe una pregunta de prueba:
```
>>> ¿Es vulnerable este código a SQL injection? var q = "SELECT * FROM users WHERE id=" + id;
```

Para salir del chat: `Ctrl+D` o escribe `/bye`

---

### 7️⃣ Ejecutar el Agente con Ollama

Ahora puedes usar el agente de seguridad con tu modelo local:

```bash
# Usando el menú interactivo
python main.py

# O directamente por CLI
python main.py --path ./tu-proyecto --provider ollama --model ollama/deepseek-r1:14b
```

---

### 🔧 Troubleshooting

#### "Error: model not found"
```bash
# Verifica que el modelo está descargado
ollama list

# Si no aparece, descárgalo de nuevo
ollama pull deepseek-r1:14b
```

#### "Error: connection refused"
```bash
# Ollama no está corriendo. Inícialo:
ollama serve

# O en Windows, busca el ícono en la bandeja y click derecho → Start
```

#### "Error: out of memory"
```bash
# Tu modelo es muy grande para tu RAM. Usa uno más pequeño:
ollama pull deepseek-r1:7b
```

#### Verificar que Ollama responde
```bash
# Debe retornar una respuesta JSON
curl http://localhost:11434/api/tags
```

---

### 📊 Comparativa de Modelos para Análisis de Seguridad

| Modelo | Tamaño | RAM Mínima | Velocidad | Calidad | Uso Recomendado |
|--------|--------|------------|-----------|---------|-----------------|
| `deepcoder:1.5b` | 1GB | 4GB | ⚡⚡⚡⚡⚡ | ⭐⭐ | Testing rápido |
| `deepseek-r1:7b` | 4GB | 8GB | ⚡⚡⚡⚡ | ⭐⭐⭐ | PCs modestas |
| `deepcoder:14b` | 8GB | 16GB | ⚡⚡⚡ | ⭐⭐⭐⭐ | Balance ideal |
| `deepseek-r1:14b` | 9GB | 16GB | ⚡⚡⚡ | ⭐⭐⭐⭐⭐ | Mejor para seguridad |
| `deepseek-coder-v2:16b` | 9GB | 16GB | ⚡⚡ | ⭐⭐⭐⭐⭐ | Vulnerabilidades complejas |

---

### 💡 Tips para Mejor Rendimiento

1. **Cierra otras aplicaciones** que consuman RAM antes de correr el modelo
2. **GPU NVIDIA**: Ollama usa CUDA automáticamente si tienes una GPU compatible
3. **SSD recomendado**: Los modelos cargan más rápido desde SSD que HDD
4. **Primera ejecución lenta**: El modelo se carga en memoria la primera vez, luego es más rápido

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
