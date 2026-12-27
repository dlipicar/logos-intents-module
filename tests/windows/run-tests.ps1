# tests/windows/run-tests.ps1: the module's tests on Windows. `nix build .#intents-module-tests-windows` puts it beside the
# test program and the DLL; copy that directory to a Windows machine and run it there:
#   powershell -NoProfile -ExecutionPolicy Bypass -File run-tests.ps1
$said = & (Join-Path $PSScriptRoot 'test_lcn_intents.exe') (Join-Path $PSScriptRoot 'liblogos_intents_module.dll') 2>&1 | Out-String
$code = $LASTEXITCODE
$said.TrimEnd()
if ($code -eq 0 -and $said.Contains('INTENTS_MODULE_TESTS_OK') -and -not $said.Contains('Skipping')) { 'PASSED'; exit 0 }
"FAILED (exit code $code)"; exit 1
