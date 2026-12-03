Set-Location (Split-Path $PSScriptRoot -Parent)
python -m pip install .
pyblocker doctor
Write-Host "Run foreground (admin):  pyblocker serve"
Write-Host "For a service use NSSM:  nssm install PyBlocker `"$((Get-Command python).Source)`" `"-m app.main serve`""
