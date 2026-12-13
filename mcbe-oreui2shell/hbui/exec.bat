@echo off
powershell -NoProfile -ExecutionPolicy Bypass -STA -Command ^
"$proof = 'C:\Users\Lucy\Documents\mcbe-oreui2shell.txt'; ^
Set-Content -LiteralPath $proof -Value 'mcbe-oreui2shell - Lucy Olbrich - 15/11/2026' -Encoding UTF8; ^
Add-Type -AssemblyName System.Windows.Forms; ^
$msg = 'mcbe-oreui2shell' + [char]10 + [char]10 + 'Lucy Olbrich - 15/11/2026' + [char]10 + [char]10 + 'Proof written to: ' + $proof; ^
[void][System.Windows.Forms.MessageBox]::Show($msg, 'OOPPSSS!', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)"
