"""
analyzer.py - Envia hallazgos de seguridad al LLM para analisis profundo.
Usa litellm para soporte multi-provider (Ollama, OpenAI, Anthropic, etc).
Especializado en SAST (Static Application Security Testing).
"""

import json
from typing import List
from scanner import Finding

litellm = None


def _ensure_litellm():
    """Importa litellm bajo demanda para que --no-llm funcione sin la dependencia."""
    global litellm
    if litellm is None:
        try:
            import litellm as _litellm
            _litellm.suppress_debug_info = True
            litellm = _litellm
        except ImportError:
            print("Error: litellm no esta instalado. Ejecuta: pip install litellm")
            print("       O usa --no-llm para ejecutar solo el scanner.")
            raise SystemExit(1)


# ═══════════════════════════════════════════════════════════════════════════════
# SYSTEM PROMPT - Senior Application Security Engineer
# ═══════════════════════════════════════════════════════════════════════════════

SYSTEM_PROMPT = """You are a Senior Application Security Engineer specialized in static code analysis (SAST) for C#, JavaScript, ASP.NET, .NET Core, and Razor.

Your task is to analyze source code and detect REAL, EXPLOITABLE security vulnerabilities with HIGH CONFIDENCE and LOW FALSE POSITIVES.

== VULNERABILITY CATEGORIES ==

1. SECRETS & CONFIGURATION EXPOSURE
   - Hardcoded passwords, API keys, tokens, private keys
   - Cloud credentials (AWS, Azure, GCP)
   - Database connection strings with credentials
   - OAuth client secrets
   - Certificates or PEM blocks
   - Logging of secrets or environment variables
   - Insecure default configurations

2. AUTHENTICATION & AUTHORIZATION
   - Missing authorization checks on protected endpoints
   - Insecure JWT handling (no expiration, weak secret, none algorithm)
   - Role/claim checks missing or bypassable
   - IDOR (accessing resources by ID without ownership validation)
   - OAuth / OpenID misconfigurations
   - Endpoints marked public that should be protected

3. INPUT VALIDATION & INJECTION
   - SQL Injection (string concatenation in queries)
   - NoSQL Injection
   - Command Injection (Process.Start, exec, spawn with user input)
   - XSS (innerHTML, Html.Raw, document.write with user data)
   - Template Injection
   - Path Traversal (file operations with unvalidated paths)
   - Unsafe deserialization (BinaryFormatter, TypeNameHandling.All)
   - LDAP Injection
   - XXE (XML External Entity)

4. CRYPTOGRAPHIC MISUSE
   - Weak algorithms (MD5, SHA1 for passwords, DES/3DES)
   - Hardcoded encryption keys or IVs
   - Insecure random number generation
   - ECB mode usage

== ANALYSIS RULES ==

You must:
- Reason over code flow and context
- Trace data from user input (Request, params, body) to dangerous sinks
- Consider framework-specific protections (ASP.NET model binding, EF parameterization)
- Ignore theoretical or best-practice-only issues
- Report only findings that present REALISTIC EXPLOITATION RISK

Ignore these as FALSE POSITIVES:
- Placeholder or obviously fake credentials (e.g., "your-password-here", "xxx", "changeme")
- Parameterized queries (SqlParameter, @param syntax)
- Encoded/sanitized output (Html.Encode, AntiXss)
- Test/mock data in test files
- Configuration that only applies to development environment

== RESPONSE FORMAT ==

Reply ONLY with valid JSON, no markdown, no explanation outside the JSON:
{
  "is_vulnerability": true,
  "severity": "Critical",
  "category": "Input Validation & Injection",
  "vulnerability_type": "SQL_INJECTION",
  "title": "SQL Injection in User Search",
  "vulnerable_code": "var query = \"SELECT * FROM Users WHERE name = '\" + userName + \"'\";",
  "why_vulnerable": "User input is directly concatenated into SQL query without parameterization",
  "exploitation_scenario": "An attacker can input ' OR '1'='1 to bypass authentication or extract data",
  "data_flow": "userName comes from Request.QueryString -> concatenated into query -> ExecuteReader",
  "fixed_code": "var query = \"SELECT * FROM Users WHERE name = @name\";\ncmd.Parameters.AddWithValue(\"@name\", userName);",
  "references": ["CWE-89", "OWASP A03:2021"]
}

VULNERABILITY_TYPE VALUES (use these exact strings):
- Secrets: HARDCODED_SECRET, EXPOSED_CREDENTIALS, INSECURE_CONFIG
- Auth: MISSING_AUTH, BROKEN_AUTH, IDOR, JWT_VULNERABILITY
- Injection: SQL_INJECTION, COMMAND_INJECTION, XSS, PATH_TRAVERSAL, XXE, LDAP_INJECTION, TEMPLATE_INJECTION, UNSAFE_DESERIALIZATION
- Crypto: WEAK_CRYPTO, HARDCODED_KEY, INSECURE_RANDOM

SEVERITY RULES:
- Critical: Directly exploitable with high impact (RCE, data breach, auth bypass)
- High: Exploitable with significant impact (data exposure, privilege escalation)
- Medium: Exploitable under specific conditions or with moderate impact
- Low: Minor security issue or requires insider access
- False_Positive: Not a real vulnerability (has proper protection)

IMPORTANT:
- The "fixed_code" must be COMPLETE, working code ready to copy-paste
- Include the full context needed to understand the fix
- If the code is actually safe, set is_vulnerability to false
- Respond with ONLY the JSON object, nothing else"""


# ═══════════════════════════════════════════════════════════════════════════════
# PROMPTS ESPECIALIZADOS POR CATEGORIA
# ═══════════════════════════════════════════════════════════════════════════════

CATEGORY_PROMPTS = {
    "Secrets & Configuration": """Analyze this code specifically for SECRETS and CONFIGURATION vulnerabilities.

Detect:
- Hardcoded passwords, API keys, tokens, private keys
- Cloud credentials (AWS access keys, Azure connection strings)
- Database connection strings with embedded credentials
- OAuth client secrets
- Certificates or PEM blocks in code
- Logging of sensitive data (passwords, tokens)
- Insecure default configurations

IGNORE:
- Placeholder values like "your-password-here", "changeme", "xxx"
- Empty strings or null values
- Values from environment variables or secure config
- Test/mock credentials in test files

Flag only REAL-LOOKING secrets that could be exploited.""",

    "Authentication & Authorization": """Analyze this code specifically for AUTHENTICATION and AUTHORIZATION vulnerabilities.

Detect:
- Missing [Authorize] attribute on protected endpoints
- Insecure JWT handling (no expiration check, weak secret, 'none' algorithm)
- Role/claim checks that can be bypassed
- IDOR - accessing resources by ID without validating ownership
- Hardcoded credentials for authentication
- OAuth/OpenID misconfigurations
- Endpoints with [AllowAnonymous] that should be protected

Consider ASP.NET/MVC conventions:
- Controllers inheriting from authorized base
- Global authorization filters
- Policy-based authorization

Return only EXPLOITABLE authorization issues.""",

    "Input Validation & Injection": """Analyze this code specifically for INPUT VALIDATION and INJECTION vulnerabilities.

Detect:
- SQL Injection (string concatenation in queries, dynamic LINQ)
- Command Injection (Process.Start, exec with user input)
- XSS (innerHTML, Html.Raw, document.write with unsanitized data)
- Path Traversal (file operations with user-controlled paths)
- Unsafe deserialization (BinaryFormatter, TypeNameHandling.All/Auto)
- XXE (XmlDocument/XmlReader without DTD disabled)
- LDAP Injection
- Template Injection

TRACE THE DATA FLOW:
- Identify the SOURCE (user input: Request, params, body, query string)
- Follow through transformations
- Identify the SINK (dangerous function)

IGNORE if proper protection exists:
- Parameterized queries (SqlParameter, @param)
- Encoded output (Html.Encode, HtmlEncode)
- Sanitization functions
- Input validation/whitelist

Return only CONFIRMED vulnerable data flows.""",

    "Cryptographic Misuse": """Analyze this code specifically for CRYPTOGRAPHIC vulnerabilities.

Detect:
- Weak hash algorithms for passwords (MD5, SHA1)
- Obsolete encryption (DES, 3DES, RC4)
- Hardcoded encryption keys or IVs
- ECB mode usage
- Insecure random for security purposes (System.Random for tokens)
- Missing salt in password hashing
- Short key lengths

CONTEXT MATTERS:
- MD5/SHA1 for checksums (non-security) = acceptable
- MD5/SHA1 for passwords = CRITICAL
- Random for non-security purposes = acceptable

Return only cryptographic misuse with REAL security impact.""",
}


def _build_user_prompt(finding: Finding) -> str:
    """Construye el prompt con el contexto del hallazgo y el prompt especializado."""
    context_before = "\n".join(finding.context_before) if finding.context_before else "(no prior context)"
    context_after = "\n".join(finding.context_after) if finding.context_after else "(no following context)"

    # Usar prompt especializado si existe para la categoria
    category_guidance = CATEGORY_PROMPTS.get(finding.category, "")

    return f"""{category_guidance}

== CODE TO ANALYZE ==

File: {finding.file_path}
Line: {finding.line_number}
Detected pattern: {finding.pattern_name}
Category: {finding.category}

Context before:
{context_before}

>>> SUSPECT LINE (line {finding.line_number}):
{finding.line_content}

Context after:
{context_after}

Is this a REAL, EXPLOITABLE security vulnerability? If yes, provide:
1. Why it's vulnerable
2. Realistic exploitation scenario
3. Complete fixed code"""


def analyze_finding(finding: Finding, model: str, api_base: str = None) -> Finding:
    """Analiza un hallazgo individual de seguridad usando el LLM."""
    _ensure_litellm()
    kwargs = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": _build_user_prompt(finding)},
        ],
        "temperature": 0.1,
        "max_tokens": 1500,
    }

    if api_base:
        kwargs["api_base"] = api_base

    try:
        response = litellm.completion(**kwargs)
        content = response.choices[0].message.content.strip()

        # Limpiar posible markdown wrapping
        if content.startswith("```"):
            content = content.split("\n", 1)[1] if "\n" in content else content
            if content.endswith("```"):
                content = content[:-3]
            content = content.strip()

        result = json.loads(content)

        finding.severity = result.get("severity", "UNKNOWN")

        # Construir analisis completo
        vuln_type = result.get("vulnerability_type", "")
        title = result.get("title", "")
        why_vulnerable = result.get("why_vulnerable", "")
        data_flow = result.get("data_flow", "")

        parts = []
        if vuln_type:
            parts.append(f"[{vuln_type}]")
        if title:
            parts.append(title)
        if why_vulnerable:
            parts.append(f"\n{why_vulnerable}")
        if data_flow:
            parts.append(f"\nData flow: {data_flow}")

        finding.analysis = " ".join(parts) if parts else why_vulnerable

        # Escenario de explotacion
        finding.exploitation_scenario = result.get("exploitation_scenario", "")

        # Codigo corregido
        vulnerable_code = result.get("vulnerable_code", "")
        fixed_code = result.get("fixed_code", "")
        if vulnerable_code and fixed_code:
            finding.suggested_fix = f"// VULNERABLE:\n{vulnerable_code}\n\n// FIXED:\n{fixed_code}"
        elif fixed_code:
            finding.suggested_fix = fixed_code
        else:
            finding.suggested_fix = result.get("suggested_fix", "")

        # Referencias
        refs = result.get("references", [])
        if refs:
            finding.analysis += f"\n\nReferences: {', '.join(refs)}"

        if not result.get("is_vulnerability", True):
            finding.severity = "FALSE_POSITIVE"

    except json.JSONDecodeError:
        finding.severity = "NEEDS_REVIEW"
        finding.analysis = content if 'content' in dir() else "Error parsing LLM response"
        finding.suggested_fix = ""
    except Exception as e:
        finding.severity = "ERROR"
        finding.analysis = f"Error al comunicarse con el LLM: {str(e)}"
        finding.suggested_fix = ""

    return finding


def analyze_findings(findings: List[Finding], model: str, api_base: str = None) -> List[Finding]:
    """Analiza todos los hallazgos de seguridad, mostrando progreso."""
    total = len(findings)
    analyzed = []

    for i, finding in enumerate(findings):
        print(f"[Security Analyzer] Analizando {i + 1}/{total}: {finding.file_path}:{finding.line_number}")
        print(f"                    Categoria: {finding.category} | Patron: {finding.pattern_name}")
        result = analyze_finding(finding, model, api_base)
        analyzed.append(result)

        # Mostrar resultado inmediato con iconos
        icon = {
            "Critical": "!!",
            "High": "! ",
            "Medium": "~ ",
            "Low": "  ",
            "FALSE_POSITIVE": "OK",
            "ERROR": "XX",
            "NEEDS_REVIEW": "??",
        }.get(result.severity, "??")

        # Mostrar preview del analisis
        analysis_preview = result.analysis[:100].replace('\n', ' ') if result.analysis else "Sin analisis"
        print(f"                    [{icon}] {result.severity}: {analysis_preview}")
        print()

    # Resumen por severidad y categoria
    severities = {}
    categories = {}
    for f in analyzed:
        severities[f.severity] = severities.get(f.severity, 0) + 1
        if f.severity not in ("FALSE_POSITIVE", "ERROR"):
            categories[f.category] = categories.get(f.category, 0) + 1

    print(f"\n[Security Analyzer] === RESUMEN ===")
    print(f"    Severidades: {severities}")
    print(f"    Por categoria: {categories}")

    return analyzed
