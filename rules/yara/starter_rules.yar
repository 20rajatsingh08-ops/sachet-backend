rule CyberGuard_EICAR_Test_Signature
{
    meta:
        description = "Standard benign EICAR test signature for AV/YARA pipeline verification"
        severity = "high"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule CyberGuard_Obfuscated_Script_Indicator
{
    meta:
        description = "Detects obfuscated PowerShell or JavaScript execution patterns"
        severity = "high"
    strings:
        $ps_enc = /powershell(\.exe)?\s+.*-(enc|encodedcommand)\b/i
        $b64_ps = "FromBase64String(" nocase
        $iex = "Invoke-Expression" nocase
        $js_eval_atob = /eval\s*\(\s*atob\s*\(/i
    condition:
        any of them
}

rule CyberGuard_Embedded_Credentials_Indicator
{
    meta:
        description = "Detects embedded private keys or live API key patterns inside uploads"
        severity = "medium"
    strings:
        $pem_rsa = "-----BEGIN RSA PRIVATE KEY-----"
        $pem_ec = "-----BEGIN EC PRIVATE KEY-----"
        $sk_live = /sk-(live|proj)-[A-Za-z0-9_-]{12,}/
    condition:
        any of them
}

rule CyberGuard_Macro_Execution_Indicator
{
    meta:
        description = "Detects suspicious Office macro auto-execution triggers"
        severity = "high"
    strings:
        $auto_open = "AutoOpen" nocase
        $doc_open = "Document_Open" nocase
        $wscript = "WScript.Shell" nocase
        $shell_exec = "ShellExecute" nocase
    condition:
        2 of them
}
