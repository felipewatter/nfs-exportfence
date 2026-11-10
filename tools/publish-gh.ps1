# Assistente opcional para publicação no GitHub; não cria, não força e não muda branch protection.
# Uso após criar um repositório público VAZIO: pwsh -File tools/publish-gh.ps1
[CmdletBinding()]
param([string]$Repository = 'felipewatter/nfs-exportfence')
$ErrorActionPreference = 'Stop'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw 'Instale GitHub CLI: https://cli.github.com/' }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'Instale Git for Windows.' }
& gh auth status *> $null
if ($LASTEXITCODE -ne 0) { & gh auth login --web --hostname github.com }
& gh repo view $Repository --json name,visibility,isEmpty --jq '.name + "|" + .visibility + "|" + (.isEmpty|tostring)' | Write-Host
if ($LASTEXITCODE -ne 0) { throw "Crie primeiro https://github.com/new (nome: nfs-exportfence)." }
$remote = "https://github.com/$Repository.git"
if (-not (Test-Path '.git')) { & git init -b main }
$existing = & git remote get-url origin 2>$null
if ($existing -and $existing -ne $remote) { throw "Remote origin atual diferente: $existing" }
if (-not $existing) { & git remote add origin $remote }
& git add -A
if ($LASTEXITCODE -ne 0) { throw 'git add falhou' }
& git diff --cached --check
if ($LASTEXITCODE -ne 0) { throw 'Há erros no staged diff' }
& git diff --cached --quiet
if ($LASTEXITCODE -ne 0) { & git commit -m 'feat: initial NFS ExportFence security audit gate' }
if ($LASTEXITCODE -ne 0) { throw 'git commit falhou; confira user.name e user.email' }
& git push -u origin main
if ($LASTEXITCODE -ne 0) { throw 'Push falhou; nenhuma ação force aplicada' }
Write-Host 'Código enviado. Confira a CI em https://github.com/felipewatter/nfs-exportfence/actions'
Write-Host 'Não crie a tag v1.0.0 antes da CI do commit main ficar verde.'
