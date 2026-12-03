nssm stop PyBlocker 2>$null
nssm remove PyBlocker confirm 2>$null
python -m pip uninstall -y pyblocker
