param([switch]$Force, [switch]$Admin, [int]$Length = 32)

# Generate a shared secret for the MCP endpoint (secret-token.txt)
# or the local admin dashboard (-Admin -> admin-token.txt).
# The MCP endpoint accepts its token via:
#   - "Authorization: Bearer <token>"
#   - "?token=<token>"
#   - path prefix "/<token>/mcp"  (recommended - works with every client)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$TokenFile = Join-Path $Root $(if ($Admin) { "admin-token.txt" } else { "secret-token.txt" })

if ((Test-Path $TokenFile) -and (-not $Force)) {
    Write-Output "Token already exists: $TokenFile"
    Write-Output "Use -Force to regenerate (you will have to update the API key in Muse)."
    exit 0
}

$bytes = New-Object byte[] $Length
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$token = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')

# UTF8 without BOM
[System.IO.File]::WriteAllText($TokenFile, $token, (New-Object System.Text.UTF8Encoding $false))

# restrict ACL to the current user
try {
    $acl = Get-Acl $TokenFile
    $acl.SetAccessRuleProtection($true, $false)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        "$env:USERDOMAIN\$env:USERNAME", "FullControl", "Allow")
    $acl.SetAccessRule($rule)
    Set-Acl -Path $TokenFile -AclObject $acl
} catch { }

Write-Output "===SUMMARY==="
Write-Output "TokenFile: $TokenFile"
Write-Output "TokenLength: $($token.Length)"
Write-Output "Token: $token"
Write-Output "Next: restart the agent so it picks up the token"
Write-Output "      powershell -ExecutionPolicy Bypass -File $Root\start.ps1"
Write-Output "============="
