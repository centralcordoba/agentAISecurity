"""
scanner.py - Escanea archivos de codigo buscando patrones de vulnerabilidades de seguridad.
SAST (Static Application Security Testing) para C#, JavaScript, ASP.NET, .NET Core, Razor.
"""

import os
import re
from dataclasses import dataclass, field
from typing import List, Tuple


@dataclass
class Finding:
    """Representa un hallazgo de seguridad potencial."""
    file_path: str
    line_number: int
    line_content: str
    pattern_name: str
    category: str
    context_before: List[str] = field(default_factory=list)
    context_after: List[str] = field(default_factory=list)
    severity: str = ""
    analysis: str = ""
    exploitation_scenario: str = ""
    suggested_fix: str = ""


# ═══════════════════════════════════════════════════════════════════════════════
# PATRONES DE SEGURIDAD POR CATEGORIA
# ═══════════════════════════════════════════════════════════════════════════════

PATTERNS = [
    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 1: SECRETS & CONFIGURATION EXPOSURE
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "hardcoded_password",
        "category": "Secrets & Configuration",
        "description": "Contrasena hardcodeada en el codigo",
        "regex": r'(?:password|passwd|pwd|secret|clave)\s*[=:]\s*["\'][^"\']{4,}["\']',
        "extensions": [".cs", ".js", ".ts", ".config", ".json", ".xml", ".cshtml"],
        "case_insensitive": True,
    },
    {
        "name": "hardcoded_api_key",
        "category": "Secrets & Configuration",
        "description": "API key o token hardcodeado",
        "regex": r'(?:api[_-]?key|apikey|api[_-]?secret|token|bearer|auth[_-]?token)\s*[=:]\s*["\'][A-Za-z0-9_\-\.]{16,}["\']',
        "extensions": [".cs", ".js", ".ts", ".config", ".json", ".xml", ".cshtml"],
        "case_insensitive": True,
    },
    {
        "name": "connection_string_credentials",
        "category": "Secrets & Configuration",
        "description": "Connection string con credenciales embebidas",
        "regex": r'(?:connection\s*string|connectionstring|Data Source)[^;]*(?:password|pwd|user id|uid)\s*=\s*[^;]+',
        "extensions": [".cs", ".config", ".json", ".xml"],
        "case_insensitive": True,
    },
    {
        "name": "aws_credentials",
        "category": "Secrets & Configuration",
        "description": "Credenciales de AWS hardcodeadas",
        "regex": r'(?:AKIA[0-9A-Z]{16}|aws[_-]?(?:access[_-]?key|secret)[_-]?(?:id|key)?\s*[=:]\s*["\'][A-Za-z0-9/+=]{20,}["\'])',
        "extensions": [".cs", ".js", ".ts", ".config", ".json", ".xml", ".env"],
        "case_insensitive": True,
    },
    {
        "name": "azure_credentials",
        "category": "Secrets & Configuration",
        "description": "Credenciales de Azure hardcodeadas",
        "regex": r'(?:AccountKey|SharedAccessSignature|DefaultEndpointsProtocol)[^;]*[A-Za-z0-9+/=]{40,}',
        "extensions": [".cs", ".config", ".json", ".xml"],
        "case_insensitive": True,
    },
    {
        "name": "private_key_block",
        "category": "Secrets & Configuration",
        "description": "Llave privada embebida en codigo",
        "regex": r'-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----',
        "extensions": [".cs", ".js", ".ts", ".config", ".json", ".pem", ".key"],
        "case_insensitive": False,
    },
    {
        "name": "jwt_secret_hardcoded",
        "category": "Secrets & Configuration",
        "description": "JWT secret hardcodeado",
        "regex": r'(?:jwt[_-]?secret|signing[_-]?key|issuer[_-]?signing[_-]?key)\s*[=:]\s*["\'][^"\']{8,}["\']',
        "extensions": [".cs", ".js", ".ts", ".json", ".config"],
        "case_insensitive": True,
    },
    {
        "name": "oauth_client_secret",
        "category": "Secrets & Configuration",
        "description": "OAuth client secret hardcodeado",
        "regex": r'(?:client[_-]?secret|app[_-]?secret)\s*[=:]\s*["\'][A-Za-z0-9_\-]{16,}["\']',
        "extensions": [".cs", ".js", ".ts", ".json", ".config"],
        "case_insensitive": True,
    },
    {
        "name": "logging_sensitive_data",
        "category": "Secrets & Configuration",
        "description": "Posible logging de datos sensibles",
        "regex": r'(?:Console\.Write|Log\.|logger\.|Debug\.Print|Trace\.).*(?:password|token|secret|key|credential)',
        "extensions": [".cs"],
        "case_insensitive": True,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 2: AUTHENTICATION & AUTHORIZATION
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "missing_authorize_attribute",
        "category": "Authentication & Authorization",
        "description": "Controller o Action sin atributo [Authorize]",
        "regex": r'\[(?:Http(?:Get|Post|Put|Delete|Patch)|Route)\s*\([^\]]*\]\s*(?:public)',
        "extensions": [".cs"],
        "case_insensitive": False,
        "negative_lookbehind": r'\[Authorize',
    },
    {
        "name": "allowanonymous_sensitive",
        "category": "Authentication & Authorization",
        "description": "AllowAnonymous en endpoint potencialmente sensible",
        "regex": r'\[AllowAnonymous\][^}]*(?:admin|user|account|profile|setting|config|delete|update|create)',
        "extensions": [".cs"],
        "case_insensitive": True,
    },
    {
        "name": "jwt_none_algorithm",
        "category": "Authentication & Authorization",
        "description": "JWT configurado para aceptar algoritmo 'none'",
        "regex": r'(?:ValidateIssuerSigningKey\s*=\s*false|RequireSignedTokens\s*=\s*false|algorithm.*none)',
        "extensions": [".cs", ".js", ".ts"],
        "case_insensitive": True,
    },
    {
        "name": "jwt_no_expiration",
        "category": "Authentication & Authorization",
        "description": "JWT sin validacion de expiracion",
        "regex": r'(?:RequireExpirationTime\s*=\s*false|ValidateLifetime\s*=\s*false)',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "idor_direct_id_access",
        "category": "Authentication & Authorization",
        "description": "Acceso directo a recurso por ID sin validar ownership",
        "regex": r'(?:Find|FindAsync|GetById|FirstOrDefault)\s*\(\s*(?:id|userId|recordId)\s*\)',
        "extensions": [".cs"],
        "case_insensitive": True,
    },
    {
        "name": "role_check_bypass",
        "category": "Authentication & Authorization",
        "description": "Verificacion de rol comentada o bypaseada",
        "regex": r'//\s*(?:\[Authorize|User\.IsInRole|ClaimsPrincipal)',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "hardcoded_role_check",
        "category": "Authentication & Authorization",
        "description": "Rol hardcodeado que puede ser bypaseable",
        "regex": r'User\.IsInRole\s*\(\s*"[^"]+"\s*\)',
        "extensions": [".cs"],
        "case_insensitive": False,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 3: SQL INJECTION
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "sql_string_concatenation",
        "category": "Input Validation & Injection",
        "description": "SQL construido con concatenacion de strings",
        "regex": r'(?:SELECT|INSERT|UPDATE|DELETE|EXEC|EXECUTE)\s+[^;]*\s*\+\s*(?:\w+|"[^"]*")',
        "extensions": [".cs"],
        "case_insensitive": True,
    },
    {
        "name": "sql_string_format",
        "category": "Input Validation & Injection",
        "description": "SQL construido con string.Format o interpolacion",
        "regex": r'(?:string\.Format|FormattableString|\$")[^;]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)',
        "extensions": [".cs"],
        "case_insensitive": True,
    },
    {
        "name": "raw_sql_execution",
        "category": "Input Validation & Injection",
        "description": "Ejecucion de SQL raw con input de usuario",
        "regex": r'(?:ExecuteSqlRaw|FromSqlRaw|ExecuteNonQuery|ExecuteReader|ExecuteScalar)\s*\([^)]*\+',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "dynamic_linq_query",
        "category": "Input Validation & Injection",
        "description": "LINQ dinamico que puede ser vulnerable",
        "regex": r'\.Where\s*\(\s*["\'].*\+.*["\']\s*\)',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "stored_proc_dynamic",
        "category": "Input Validation & Injection",
        "description": "Stored procedure con parametros dinamicos concatenados",
        "regex": r'(?:EXEC|EXECUTE|sp_executesql)\s+.*\+',
        "extensions": [".cs"],
        "case_insensitive": True,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 4: XSS (Cross-Site Scripting)
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "xss_raw_html",
        "category": "Input Validation & Injection",
        "description": "HTML raw sin encoding en Razor",
        "regex": r'@Html\.Raw\s*\(',
        "extensions": [".cshtml", ".razor"],
        "case_insensitive": False,
    },
    {
        "name": "xss_innerhtml",
        "category": "Input Validation & Injection",
        "description": "Asignacion directa a innerHTML",
        "regex": r'\.innerHTML\s*=\s*(?!\s*["\'][^"\']*["\'])',
        "extensions": [".js", ".ts", ".cshtml", ".html"],
        "case_insensitive": False,
    },
    {
        "name": "xss_document_write",
        "category": "Input Validation & Injection",
        "description": "Uso de document.write con datos dinamicos",
        "regex": r'document\.write\s*\([^)]*(?:\+|`)',
        "extensions": [".js", ".ts", ".html", ".cshtml"],
        "case_insensitive": False,
    },
    {
        "name": "xss_eval_usage",
        "category": "Input Validation & Injection",
        "description": "Uso de eval() que puede ejecutar codigo malicioso",
        "regex": r'\beval\s*\(',
        "extensions": [".js", ".ts"],
        "case_insensitive": False,
    },
    {
        "name": "xss_jquery_html",
        "category": "Input Validation & Injection",
        "description": "jQuery .html() con datos no sanitizados",
        "regex": r'\$\([^)]+\)\.html\s*\([^)]*(?:\+|`|\$)',
        "extensions": [".js", ".ts", ".html", ".cshtml"],
        "case_insensitive": False,
    },
    {
        "name": "xss_response_write",
        "category": "Input Validation & Injection",
        "description": "Response.Write sin encoding",
        "regex": r'Response\.Write\s*\([^)]*(?:Request|input|param)',
        "extensions": [".cs", ".aspx", ".cshtml"],
        "case_insensitive": True,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 5: COMMAND INJECTION
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "command_injection_process_start",
        "category": "Input Validation & Injection",
        "description": "Process.Start con argumentos dinamicos",
        "regex": r'Process\.Start\s*\([^)]*(?:\+|string\.Format|\$")',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "command_injection_cmd",
        "category": "Input Validation & Injection",
        "description": "Ejecucion de cmd.exe con parametros concatenados",
        "regex": r'(?:cmd\.exe|/c|powershell)[^;]*\+',
        "extensions": [".cs"],
        "case_insensitive": True,
    },
    {
        "name": "command_injection_shell",
        "category": "Input Validation & Injection",
        "description": "Shell command con input de usuario",
        "regex": r'(?:ProcessStartInfo|ShellExecute)[^;]*Arguments\s*=\s*[^;]*\+',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "js_exec_command",
        "category": "Input Validation & Injection",
        "description": "Ejecucion de comandos en Node.js",
        "regex": r'(?:exec|spawn|execSync|spawnSync)\s*\([^)]*(?:\+|`|\$\{)',
        "extensions": [".js", ".ts"],
        "case_insensitive": False,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 6: PATH TRAVERSAL
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "path_traversal_file_access",
        "category": "Input Validation & Injection",
        "description": "Acceso a archivo con path no validado",
        "regex": r'(?:File\.(?:Read|Write|Open|Delete|Exists)|StreamReader|StreamWriter|FileStream)\s*\([^)]*(?:Request|input|param|\+)',
        "extensions": [".cs"],
        "case_insensitive": True,
    },
    {
        "name": "path_traversal_path_combine",
        "category": "Input Validation & Injection",
        "description": "Path.Combine con input de usuario sin validacion",
        "regex": r'Path\.Combine\s*\([^)]*(?:Request|input|param|fileName)',
        "extensions": [".cs"],
        "case_insensitive": True,
    },
    {
        "name": "path_traversal_directory",
        "category": "Input Validation & Injection",
        "description": "Operaciones de directorio con path no validado",
        "regex": r'Directory\.(?:GetFiles|GetDirectories|Delete|Create)\s*\([^)]*(?:\+|Request|input)',
        "extensions": [".cs"],
        "case_insensitive": True,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 7: UNSAFE DESERIALIZATION
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "unsafe_deserialization_binaryformatter",
        "category": "Input Validation & Injection",
        "description": "BinaryFormatter deserialization (inseguro)",
        "regex": r'BinaryFormatter\s*\(\s*\)\.Deserialize',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "unsafe_deserialization_javascriptserializer",
        "category": "Input Validation & Injection",
        "description": "JavaScriptSerializer sin type binding",
        "regex": r'JavaScriptSerializer\s*\(\s*\)\.Deserialize',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "unsafe_deserialization_newtonsoft",
        "category": "Input Validation & Injection",
        "description": "Newtonsoft con TypeNameHandling peligroso",
        "regex": r'TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "unsafe_deserialization_xmlserializer",
        "category": "Input Validation & Injection",
        "description": "XmlSerializer con tipo dinamico",
        "regex": r'XmlSerializer\s*\(\s*(?:Type\.GetType|typeof)\s*\([^)]*\+',
        "extensions": [".cs"],
        "case_insensitive": False,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 8: CRYPTOGRAPHIC MISUSE
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "weak_crypto_md5",
        "category": "Cryptographic Misuse",
        "description": "Uso de MD5 (algoritmo debil)",
        "regex": r'MD5\.Create|MD5CryptoServiceProvider|HashAlgorithm\.Create\s*\(\s*"MD5"',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "weak_crypto_sha1",
        "category": "Cryptographic Misuse",
        "description": "Uso de SHA1 (algoritmo debil para passwords)",
        "regex": r'SHA1\.Create|SHA1CryptoServiceProvider|SHA1Managed',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "weak_crypto_des",
        "category": "Cryptographic Misuse",
        "description": "Uso de DES/3DES (algoritmos obsoletos)",
        "regex": r'(?:DES|TripleDES|DESCryptoServiceProvider|TripleDESCryptoServiceProvider)\.Create',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "hardcoded_iv",
        "category": "Cryptographic Misuse",
        "description": "Vector de inicializacion (IV) hardcodeado",
        "regex": r'\.IV\s*=\s*(?:new\s+byte\[\]|Encoding\.\w+\.GetBytes)',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "hardcoded_encryption_key",
        "category": "Cryptographic Misuse",
        "description": "Llave de encriptacion hardcodeada",
        "regex": r'\.Key\s*=\s*(?:new\s+byte\[\]|Encoding\.\w+\.GetBytes\s*\(\s*")',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "weak_random",
        "category": "Cryptographic Misuse",
        "description": "Uso de Random() para generacion de tokens (usar RNGCryptoServiceProvider)",
        "regex": r'new\s+Random\s*\(\s*\)[^;]*(?:token|key|secret|password|salt)',
        "extensions": [".cs"],
        "case_insensitive": True,
    },
    {
        "name": "ecb_mode",
        "category": "Cryptographic Misuse",
        "description": "Uso de modo ECB (inseguro)",
        "regex": r'CipherMode\.ECB|Mode\s*=\s*CipherMode\.ECB',
        "extensions": [".cs"],
        "case_insensitive": False,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 9: INSECURE CONFIGURATION
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "ssl_disabled",
        "category": "Secrets & Configuration",
        "description": "Validacion SSL deshabilitada",
        "regex": r'(?:ServerCertificateValidationCallback\s*=|ServicePointManager\.ServerCertificateValidationCallback)[^;]*(?:true|=>)',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "cors_allow_all",
        "category": "Secrets & Configuration",
        "description": "CORS configurado para permitir cualquier origen",
        "regex": r'(?:AllowAnyOrigin|WithOrigins\s*\(\s*"\*"|Access-Control-Allow-Origin.*\*)',
        "extensions": [".cs", ".json", ".config"],
        "case_insensitive": True,
    },
    {
        "name": "debug_enabled_prod",
        "category": "Secrets & Configuration",
        "description": "Debug habilitado (posible en produccion)",
        "regex": r'(?:debug\s*=\s*"true"|compilation\s+debug\s*=\s*"true"|ASPNETCORE_ENVIRONMENT.*Development)',
        "extensions": [".config", ".json", ".cs"],
        "case_insensitive": True,
    },
    {
        "name": "custom_errors_off",
        "category": "Secrets & Configuration",
        "description": "CustomErrors deshabilitado (expone stack traces)",
        "regex": r'customErrors\s+mode\s*=\s*"Off"',
        "extensions": [".config"],
        "case_insensitive": True,
    },
    {
        "name": "http_only_cookie_disabled",
        "category": "Secrets & Configuration",
        "description": "HttpOnly deshabilitado en cookies",
        "regex": r'HttpOnly\s*=\s*false',
        "extensions": [".cs", ".config"],
        "case_insensitive": True,
    },
    {
        "name": "secure_cookie_disabled",
        "category": "Secrets & Configuration",
        "description": "Secure flag deshabilitado en cookies",
        "regex": r'(?:Secure\s*=\s*false|requireSSL\s*=\s*"false")',
        "extensions": [".cs", ".config"],
        "case_insensitive": True,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 10: TEMPLATE INJECTION
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "razor_template_injection",
        "category": "Input Validation & Injection",
        "description": "Compilacion dinamica de Razor con input de usuario",
        "regex": r'RazorEngine|CompileRenderString|Engine\.Razor\.RunCompile',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
    {
        "name": "regex_dos",
        "category": "Input Validation & Injection",
        "description": "Regex potencialmente vulnerable a ReDoS",
        "regex": r'new\s+Regex\s*\([^)]*(?:\+\*|\*\+|\.\*\.\*)',
        "extensions": [".cs", ".js", ".ts"],
        "case_insensitive": False,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 11: LDAP INJECTION
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "ldap_injection",
        "category": "Input Validation & Injection",
        "description": "LDAP query con input no sanitizado",
        "regex": r'(?:DirectorySearcher|SearchRequest)[^;]*Filter\s*=\s*[^;]*\+',
        "extensions": [".cs"],
        "case_insensitive": False,
    },

    # ─────────────────────────────────────────────────────────────────────────
    # CATEGORIA 12: XML INJECTION (XXE)
    # ─────────────────────────────────────────────────────────────────────────
    {
        "name": "xxe_vulnerable_xmlreader",
        "category": "Input Validation & Injection",
        "description": "XmlReader sin deshabilitar DTD (vulnerable a XXE)",
        "regex": r'XmlReader\.Create\s*\([^)]*\)',
        "extensions": [".cs"],
        "case_insensitive": False,
        "negative_lookbehind": r'DtdProcessing\.Prohibit',
    },
    {
        "name": "xxe_vulnerable_xmldocument",
        "category": "Input Validation & Injection",
        "description": "XmlDocument sin XmlResolver null (vulnerable a XXE)",
        "regex": r'(?:XmlDocument|XmlTextReader)\s*\(\s*\)(?!.*XmlResolver\s*=\s*null)',
        "extensions": [".cs"],
        "case_insensitive": False,
    },
]


# Patrones que indican que YA existe una mitigacion de seguridad
SECURITY_GUARDS = [
    r'\.Parameterized',
    r'SqlParameter',
    r'AddWithValue',
    r'Parameters\.Add',
    r'@\w+',  # Parametros SQL nombrados
    r'Html\.Encode',
    r'HttpUtility\.HtmlEncode',
    r'AntiXss',
    r'Sanitize',
    r'\.Escape',
    r'\[ValidateAntiForgeryToken\]',
    r'\[Authorize\]',
    r'Path\.GetFileName',  # Para path traversal
    r'Path\.GetFullPath',
    r'\.Replace\s*\(\s*["\']\.\./',  # Sanitizacion basica de path traversal
    r'WhiteList',
    r'AllowedExtensions',
    r'ContentType.*application/json',  # Para XXE
    r'DtdProcessing\.Prohibit',
    r'XmlResolver\s*=\s*null',
]


def _has_security_guard(context_lines: List[str], current_line: str) -> bool:
    """Verifica si en las lineas de contexto hay una mitigacion de seguridad."""
    all_text = " ".join(context_lines) + " " + current_line
    for guard in SECURITY_GUARDS:
        if re.search(guard, all_text, re.IGNORECASE):
            return True
    return False


def _get_context(lines: List[str], line_idx: int, window: int = 7) -> Tuple[List[str], List[str]]:
    """Obtiene lineas de contexto antes y despues del hallazgo."""
    start = max(0, line_idx - window)
    end = min(len(lines), line_idx + window + 1)
    before = [f"{start + i + 1}: {lines[start + i]}" for i in range(line_idx - start)]
    after = [f"{line_idx + 2 + i}: {lines[line_idx + 1 + i]}" for i in range(end - line_idx - 1)]
    return before, after


def scan_file(file_path: str) -> List[Finding]:
    """Escanea un archivo individual buscando vulnerabilidades de seguridad."""
    findings = []
    ext = os.path.splitext(file_path)[1].lower()

    try:
        with open(file_path, "r", encoding="utf-8-sig", errors="replace") as f:
            lines = f.readlines()
    except (OSError, IOError):
        return findings

    for pattern_def in PATTERNS:
        if ext not in pattern_def["extensions"]:
            continue

        flags = re.IGNORECASE if pattern_def.get("case_insensitive") else 0
        regex = re.compile(pattern_def["regex"], flags)

        for i, line in enumerate(lines):
            stripped = line.strip()

            # Ignorar comentarios
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue
            if stripped.startswith("#") and ext in [".py", ".sh", ".yml", ".yaml"]:
                continue

            match = regex.search(line)
            if not match:
                continue

            # Verificar negative lookbehind si existe
            if pattern_def.get("negative_lookbehind"):
                context_start = max(0, i - 10)
                context_text = "".join(lines[context_start:i+5])
                if re.search(pattern_def["negative_lookbehind"], context_text, re.IGNORECASE):
                    continue

            # Verificar si ya hay una mitigacion de seguridad
            context_start = max(0, i - 7)
            context_lines = [lines[j].strip() for j in range(context_start, i)]

            if _has_security_guard(context_lines, stripped):
                continue

            before, after = _get_context(lines, i)

            finding = Finding(
                file_path=file_path,
                line_number=i + 1,
                line_content=stripped,
                pattern_name=pattern_def["name"],
                category=pattern_def["category"],
                context_before=before,
                context_after=after,
            )
            findings.append(finding)

    return findings


def scan_directory(root_path: str, extensions: List[str] = None) -> List[Finding]:
    """Escanea recursivamente un directorio buscando vulnerabilidades de seguridad."""
    if extensions is None:
        extensions = [".cs", ".js", ".ts", ".tsx", ".html", ".cshtml", ".razor",
                     ".config", ".json", ".xml", ".aspx"]

    all_findings = []
    scanned = 0

    for dirpath, dirnames, filenames in os.walk(root_path):
        # Ignorar directorios comunes no relevantes
        dirnames[:] = [
            d for d in dirnames
            if d not in {"bin", "obj", "node_modules", ".git", ".vs", "packages",
                        "debug", "release", "TestResults", ".nuget", "artifacts"}
        ]

        for filename in filenames:
            ext = os.path.splitext(filename)[1].lower()
            if ext not in extensions:
                continue

            file_path = os.path.join(dirpath, filename)
            findings = scan_file(file_path)
            all_findings.extend(findings)
            scanned += 1

    # Resumen por categoria
    categories = {}
    for f in all_findings:
        categories[f.category] = categories.get(f.category, 0) + 1

    print(f"[Security Scanner] Archivos escaneados: {scanned}")
    print(f"[Security Scanner] Vulnerabilidades potenciales: {len(all_findings)}")
    for cat, count in sorted(categories.items()):
        print(f"    - {cat}: {count}")

    return all_findings
