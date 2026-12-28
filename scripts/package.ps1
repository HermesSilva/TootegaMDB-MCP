# Empacota a extensão (.vsix) com os binários das duas plataformas.
#
# Pré-requisito: binários já gerados em dist/ (no WSL:  bash scripts/build-dist.sh).
# Uso (PowerShell, na raiz do projeto):
#   pwsh scripts/package.ps1                              pacote para instalar localmente
#   pwsh scripts/package.ps1 -ImagesUrl https://...       pacote para publicar no Marketplace
param([string]$ImagesUrl = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$ext = Join-Path $root 'extension'

foreach ($plat in 'win32-x64', 'linux-x64') {
    $exe = if ($plat -like 'win32*') { 'tmdb.exe' } else { 'tmdb' }
    $src = Join-Path $root "dist\$plat\$exe"
    if (-not (Test-Path $src)) { throw "Binário ausente: $src (rode scripts/build-dist.sh no WSL)" }
    $dst = Join-Path $ext "bin\$plat"
    New-Item -ItemType Directory -Force $dst | Out-Null
    Copy-Item $src (Join-Path $dst $exe) -Force
}

# a licença (fonte única na raiz) vai dentro do pacote
Copy-Item (Join-Path $root 'LICENSE') (Join-Path $ext 'LICENSE') -Force

Push-Location $ext
try {
    # O Marketplace só mostra imagens servidas por https. Com -ImagesUrl os caminhos relativos do
    # README viram URLs absolutas (ex.: https://raw.githubusercontent.com/ORG/REPO/main/extension).
    # Sem ele o pacote mantém os caminhos relativos: funciona instalado localmente, mas as
    # animações não apareceriam na página do Marketplace.
    # A versão da extensão é maior.menor.BUILD, o mesmo número do executável (tmdb version).
    # O VS Code só aceita três partes, então o build é a terceira; o package.json é atualizado aqui.
    $build = (Get-Content (Join-Path $root 'BUILD') -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
    $pkgPath = Join-Path $ext 'package.json'
    $pkgText = [IO.File]::ReadAllText($pkgPath, [Text.Encoding]::UTF8)
    $current = ($pkgText | ConvertFrom-Json).version
    $version = (($current -split '\.')[0..1] -join '.') + ".$build"
    if ($version -ne $current) {
        $pkgText = [regex]::Replace($pkgText, '("version"\s*:\s*")[^"]*(")', "`${1}$version`${2}", 1)
        [IO.File]::WriteAllText($pkgPath, $pkgText, (New-Object Text.UTF8Encoding $false))
    }
    $exeVersion = (& (Join-Path $root 'dist\win32-x64\tmdb.exe') version) -replace '^\S+\s+', ''
    if ($exeVersion -ne $version) { throw "Versão do executável ($exeVersion) difere da extensão ($version): gere os binários de novo" }
    $vsix = Join-Path $root "dist\tootega-mdb-$version.vsix"
    $vsceArgs = @('package', '--no-dependencies', '--allow-missing-repository', '--out', $vsix)
    if ($ImagesUrl) { $vsceArgs += @('--baseImagesUrl', $ImagesUrl, '--baseContentUrl', $ImagesUrl) }
    else { $vsceArgs += '--no-rewrite-relative-links' }
    npx --yes '@vscode/vsce' @vsceArgs
    if ($LASTEXITCODE -ne 0) { throw "vsce falhou" }
}
finally {
    Pop-Location
}
Get-ChildItem (Join-Path $root 'dist') -Filter *.vsix | Format-Table Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } } -AutoSize
