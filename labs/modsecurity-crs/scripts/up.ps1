$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force -Path runtime, reports | Out-Null
docker compose -f compose.yaml up -d --build
