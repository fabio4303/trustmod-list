# Richtet das Admin-Panel ein. Passwort und Token gehen direkt zu Cloudflare
# und werden nirgendwo gespeichert oder angezeigt.
# Auch zum Aendern: einfach nochmal starten.
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
$OutputEncoding = New-Object System.Text.UTF8Encoding $false
Set-Location $PSScriptRoot

function Read-Hidden([string]$Text) {
    $s = Read-Host $Text -AsSecureString
    $p = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($p) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p) }
}
function Send-Secret([string]$Name, [string]$Value) {
    $Value | npx.cmd wrangler secret put $Name | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Host "FEHLER: $Name konnte nicht gespeichert werden." -ForegroundColor Red; exit 1 }
}

Write-Host ''
Write-Host 'Admin-Panel einrichten' -ForegroundColor Cyan
Write-Host 'Beim Tippen siehst du nur Sternchen, das ist normal.'
while ($true) {
    $pw = (Read-Hidden 'Neues Passwort (mindestens 10 Zeichen)').Trim()
    if ($pw.Length -lt 10) { Write-Host 'Zu kurz, bitte nochmal.' -ForegroundColor Yellow; continue }
    if ($pw -cne (Read-Hidden 'Passwort nochmal eintippen').Trim()) { Write-Host 'Nicht gleich, bitte nochmal.' -ForegroundColor Yellow; continue }
    break
}

# Der Token kommt aus der Admin-Datei der Mod
$file = Join-Path $env:APPDATA 'norisk\NoRiskClientV3\data\profiles\Fabio\config\trustmod-admin.json'
$token = ''
if (Test-Path $file) { try { $token = [string](Get-Content $file -Raw | ConvertFrom-Json).token } catch {} }
if ($token -notmatch '^(github_pat_|ghp_)') { $token = (Read-Hidden 'GitHub-Token einfuegen').Trim() }

Write-Host 'Speichere bei Cloudflare ...'
Send-Secret 'GITHUB_TOKEN' $token.Trim()
Send-Secret 'ADMIN_PASSWORD' $pw
Write-Host 'FERTIG! Du kannst dich jetzt anmelden:' -ForegroundColor Green
Write-Host 'https://fabio4303.github.io/trustmod-list/admin.html'
