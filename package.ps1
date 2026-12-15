$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
dotnet publish -c Release -o bin/bundle
if ($LASTEXITCODE) { throw 'Publish failed' }
Copy-Item LICENSE,README.md bin/bundle
Compress-Archive -Path bin/bundle/FlowLens.exe,bin/bundle/FlowLens.dll,bin/bundle/FlowLens.*.json,bin/bundle/README.md,bin/bundle/LICENSE -DestinationPath FlowLens-Desktop-win-x64.zip -Force

