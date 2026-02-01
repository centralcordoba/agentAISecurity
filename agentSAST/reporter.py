"""
reporter.py - Genera reporte markdown con los hallazgos de seguridad analizados.
Formato especializado para auditorias de seguridad (SAST).
"""

import os
from datetime import datetime
from typing import List
from collections import Counter
from scanner import Finding


def _severity_order(severity: str) -> int:
    """Ordena por severidad (mayor primero)."""
    order = {
        "Critical": 0,
        "High": 1,
        "Medium": 2,
        "Low": 3,
        "NEEDS_REVIEW": 4,
        "ERROR": 5,
        "FALSE_POSITIVE": 6
    }
    return order.get(severity, 99)


def _severity_badge(severity: str) -> str:
    """Retorna badge para la severidad."""
    badges = {
        "Critical": "[!!!]",
        "High": "[!!]",
        "Medium": "[!]",
        "Low": "[~]",
        "NEEDS_REVIEW": "[?]",
    }
    return badges.get(severity, "[?]")


def _get_lang(file_path: str) -> str:
    """Detecta lenguaje para syntax highlight del markdown."""
    ext = os.path.splitext(file_path)[1].lower()
    return {
        ".cs": "csharp",
        ".js": "javascript",
        ".ts": "typescript",
        ".html": "html",
        ".cshtml": "html",
        ".razor": "html",
        ".json": "json",
        ".xml": "xml",
        ".config": "xml",
    }.get(ext, "")


def _get_cwe_link(analysis: str) -> str:
    """Extrae CWE del analisis y genera link."""
    import re
    cwe_match = re.search(r'CWE-(\d+)', analysis)
    if cwe_match:
        cwe_num = cwe_match.group(1)
        return f"[CWE-{cwe_num}](https://cwe.mitre.org/data/definitions/{cwe_num}.html)"
    return ""


def generate_report(findings: List[Finding], output_path: str, scanned_path: str,
                    model_used: str) -> str:
    """Genera el reporte markdown completo de seguridad."""

    # Filtrar false positives para el reporte principal
    real_vulns = [f for f in findings if f.severity not in ("FALSE_POSITIVE", "ERROR")]
    false_positives = [f for f in findings if f.severity == "FALSE_POSITIVE"]
    errors = [f for f in findings if f.severity == "ERROR"]

    # Ordenar por severidad
    real_vulns.sort(key=lambda f: (_severity_order(f.severity), f.category, f.file_path, f.line_number))

    # Contadores
    severity_counts = Counter(f.severity for f in real_vulns)
    category_counts = Counter(f.category for f in real_vulns)
    file_counts = Counter(f.file_path for f in real_vulns)

    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    lines = []

    # ═══════════════════════════════════════════════════════════════════════
    # HEADER
    # ═══════════════════════════════════════════════════════════════════════
    lines.append("# Reporte de Auditoria de Seguridad (SAST)\n")
    lines.append(f"**Fecha:** {now}  ")
    lines.append(f"**Directorio analizado:** `{scanned_path}`  ")
    lines.append(f"**Modelo LLM utilizado:** `{model_used}`  ")
    lines.append(f"**Total de hallazgos analizados:** {len(findings)}  ")
    lines.append(f"**Vulnerabilidades confirmadas:** {len(real_vulns)}  ")
    lines.append(f"**Falsos positivos descartados:** {len(false_positives)}  ")
    lines.append(f"**Errores de analisis:** {len(errors)}\n")

    # ═══════════════════════════════════════════════════════════════════════
    # RESUMEN EJECUTIVO
    # ═══════════════════════════════════════════════════════════════════════
    lines.append("---\n")
    lines.append("## Resumen Ejecutivo\n")

    # Tabla de severidades
    lines.append("### Por Severidad\n")
    lines.append("| Severidad | Cantidad | Indicador |")
    lines.append("|-----------|----------|-----------|")
    for sev in ["Critical", "High", "Medium", "Low", "NEEDS_REVIEW"]:
        count = severity_counts.get(sev, 0)
        if count > 0:
            badge = _severity_badge(sev)
            lines.append(f"| {sev} | {count} | {badge} |")
    lines.append("")

    # Tabla de categorias
    if category_counts:
        lines.append("### Por Categoria\n")
        lines.append("| Categoria | Vulnerabilidades |")
        lines.append("|-----------|-----------------|")
        for cat, count in category_counts.most_common():
            lines.append(f"| {cat} | {count} |")
        lines.append("")

    # Score de riesgo
    critical_count = severity_counts.get("Critical", 0)
    high_count = severity_counts.get("High", 0)
    medium_count = severity_counts.get("Medium", 0)

    risk_score = (critical_count * 10) + (high_count * 5) + (medium_count * 2)

    if risk_score >= 20:
        risk_level = "[CRITICO]"
        risk_desc = "Se requiere remediacion INMEDIATA. Existen vulnerabilidades criticas explotables."
    elif risk_score >= 10:
        risk_level = "[ALTO]"
        risk_desc = "Se requiere remediacion URGENTE. Existen vulnerabilidades de alto impacto."
    elif risk_score >= 5:
        risk_level = "[MEDIO]"
        risk_desc = "Se recomienda remediacion a corto plazo."
    elif risk_score > 0:
        risk_level = "[BAJO]"
        risk_desc = "Vulnerabilidades menores. Remediar segun disponibilidad."
    else:
        risk_level = "[MINIMO]"
        risk_desc = "No se detectaron vulnerabilidades significativas."

    lines.append(f"### Nivel de Riesgo: {risk_level}\n")
    lines.append(f"> {risk_desc}\n")
    lines.append(f"> **Risk Score:** {risk_score} (Critical×10 + High×5 + Medium×2)\n")

    # ═══════════════════════════════════════════════════════════════════════
    # VULNERABILIDADES DETALLADAS
    # ═══════════════════════════════════════════════════════════════════════
    if real_vulns:
        lines.append("---\n")
        lines.append("## Vulnerabilidades Encontradas\n")

        current_category = None

        for i, finding in enumerate(real_vulns, 1):
            # Separador por categoria
            if finding.category != current_category:
                current_category = finding.category
                lines.append(f"\n### {current_category}\n")

            lang = _get_lang(finding.file_path)
            rel_path = finding.file_path
            badge = _severity_badge(finding.severity)

            lines.append(f"#### {badge} [{finding.severity}] Vuln #{i}: {finding.pattern_name}\n")
            lines.append(f"- **Archivo:** `{rel_path}`")
            lines.append(f"- **Linea:** {finding.line_number}")
            lines.append(f"- **Categoria:** {finding.category}")
            lines.append(f"- **Patron detectado:** `{finding.pattern_name}`")

            # Link a CWE si existe
            cwe_link = _get_cwe_link(finding.analysis)
            if cwe_link:
                lines.append(f"- **Referencia:** {cwe_link}")
            lines.append("")

            # Codigo vulnerable con contexto
            lines.append("**Codigo vulnerable:**")
            lines.append(f"```{lang}")
            for ctx in finding.context_before:
                lines.append(ctx)
            lines.append(f">>> {finding.line_number}: {finding.line_content}  // <-- VULNERABILIDAD")
            for ctx in finding.context_after:
                lines.append(ctx)
            lines.append("```\n")

            # Analisis
            if finding.analysis:
                lines.append("**Analisis:**")
                lines.append(f"> {finding.analysis}\n")

            # Escenario de explotacion
            if finding.exploitation_scenario:
                lines.append("**Escenario de explotacion:**")
                lines.append(f"> WARNING: {finding.exploitation_scenario}\n")

            # Fix sugerido
            if finding.suggested_fix:
                lines.append("**Solucion recomendada:**")
                lines.append(f"```{lang}")
                lines.append(finding.suggested_fix)
                lines.append("```\n")

            lines.append("---\n")

    # ═══════════════════════════════════════════════════════════════════════
    # RESUMEN POR ARCHIVO
    # ═══════════════════════════════════════════════════════════════════════
    if file_counts:
        lines.append("## Resumen por Archivo\n")
        lines.append("| Archivo | Vulnerabilidades | Severidad Maxima |")
        lines.append("|---------|-----------------|------------------|")

        file_max_severity = {}
        for f in real_vulns:
            current = file_max_severity.get(f.file_path, "Low")
            if _severity_order(f.severity) < _severity_order(current):
                file_max_severity[f.file_path] = f.severity

        for file_path, count in file_counts.most_common():
            short = os.path.basename(file_path)
            max_sev = file_max_severity.get(file_path, "")
            badge = _severity_badge(max_sev)
            lines.append(f"| `{short}` | {count} | {badge} {max_sev} |")
        lines.append("")

    # ═══════════════════════════════════════════════════════════════════════
    # FALSOS POSITIVOS
    # ═══════════════════════════════════════════════════════════════════════
    if false_positives:
        lines.append("## Falsos Positivos (descartados)\n")
        lines.append("Estos hallazgos fueron detectados por el scanner pero el LLM determino que no son vulnerabilidades reales:\n")
        for fp in false_positives:
            analysis_short = fp.analysis[:100] if fp.analysis else "Sin analisis"
            lines.append(f"- `{os.path.basename(fp.file_path)}:{fp.line_number}` - {fp.pattern_name}: {analysis_short}")
        lines.append("")

    # ═══════════════════════════════════════════════════════════════════════
    # RECOMENDACIONES
    # ═══════════════════════════════════════════════════════════════════════
    lines.append("## Recomendaciones Generales\n")

    # Recomendaciones especificas basadas en las categorias encontradas
    if "Input Validation & Injection" in category_counts:
        lines.append("### Inyeccion y Validacion de Entrada\n")
        lines.append("1. **SQL Injection:** Usar SIEMPRE consultas parametrizadas (`SqlParameter`, `@param`)")
        lines.append("2. **XSS:** Usar `Html.Encode()` o `@Html.DisplayFor()` en lugar de `@Html.Raw()`")
        lines.append("3. **Command Injection:** Evitar `Process.Start` con input de usuario. Usar whitelists")
        lines.append("4. **Path Traversal:** Validar paths con `Path.GetFullPath()` y verificar que esten dentro del directorio permitido")
        lines.append("5. **Deserializacion:** Nunca usar `BinaryFormatter`. Preferir `System.Text.Json` con tipos explicitos\n")

    if "Secrets & Configuration" in category_counts:
        lines.append("### Secretos y Configuracion\n")
        lines.append("1. **Nunca hardcodear secretos:** Usar Azure Key Vault, AWS Secrets Manager, o variables de entorno")
        lines.append("2. **Connection strings:** Usar Managed Identity o Windows Authentication cuando sea posible")
        lines.append("3. **Logging:** Nunca loguear passwords, tokens o datos sensibles")
        lines.append("4. **SSL:** Siempre validar certificados en produccion")
        lines.append("5. **CORS:** Configurar origenes especificos, no usar `AllowAnyOrigin()`\n")

    if "Authentication & Authorization" in category_counts:
        lines.append("### Autenticacion y Autorizacion\n")
        lines.append("1. **JWT:** Validar expiracion, issuer, audience y firma. Nunca aceptar algoritmo 'none'")
        lines.append("2. **[Authorize]:** Aplicar por defecto en el controller base. Usar [AllowAnonymous] solo donde sea necesario")
        lines.append("3. **IDOR:** Siempre verificar que el usuario actual tenga permiso sobre el recurso solicitado")
        lines.append("4. **Roles:** Preferir policies sobre roles hardcodeados\n")

    if "Cryptographic Misuse" in category_counts:
        lines.append("### Criptografia\n")
        lines.append("1. **Hashing de passwords:** Usar `BCrypt`, `Argon2` o `PBKDF2` con salt")
        lines.append("2. **Encriptacion:** Usar AES-256 con modo GCM o CBC con HMAC")
        lines.append("3. **Random:** Usar `RNGCryptoServiceProvider` o `RandomNumberGenerator` para tokens")
        lines.append("4. **Keys:** Nunca hardcodear. Usar derivacion de claves (HKDF) o key management\n")

    # Recomendaciones generales
    lines.append("### Buenas Practicas Generales\n")
    lines.append("1. Implementar logging de seguridad para detectar intentos de ataque")
    lines.append("2. Usar HTTPS en todos los endpoints")
    lines.append("3. Implementar rate limiting para prevenir brute force")
    lines.append("4. Mantener dependencias actualizadas (revisar CVEs)")
    lines.append("5. Realizar code review con enfoque en seguridad")
    lines.append("6. Implementar pruebas de seguridad automatizadas en CI/CD\n")

    # ═══════════════════════════════════════════════════════════════════════
    # REFERENCIAS
    # ═══════════════════════════════════════════════════════════════════════
    lines.append("## Referencias\n")
    lines.append("- [OWASP Top 10 2021](https://owasp.org/Top10/)")
    lines.append("- [CWE Top 25](https://cwe.mitre.org/top25/archive/2023/2023_top25_list.html)")
    lines.append("- [Microsoft Secure Coding Guidelines](https://docs.microsoft.com/en-us/dotnet/standard/security/secure-coding-guidelines)")
    lines.append("- [OWASP .NET Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DotNet_Security_Cheat_Sheet.html)\n")

    # Footer
    lines.append("---\n")
    lines.append(f"*Reporte generado automaticamente por Security SAST Agent - {now}*\n")

    content = "\n".join(lines)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)

    print(f"\n[Reporter] Reporte generado en: {output_path}")
    print(f"[Reporter] {len(real_vulns)} vulnerabilidades documentadas, {len(false_positives)} falsos positivos descartados")

    return output_path
