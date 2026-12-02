#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'VPNShareWeb.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw 'PowerShell parse error' }
$fn = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-FullIpv4Routes'},$true)
if (-not $fn) { throw 'Route coverage helper missing' }
. ([scriptblock]::Create($fn.Extent.Text))
if (-not (Test-FullIpv4Routes @('0.0.0.0/0'))) { throw 'Default route rejected' }
if (-not (Test-FullIpv4Routes @('0.0.0.0/1','128.0.0.0/1'))) { throw 'Two half routes rejected' }
if (-not (Test-FullIpv4Routes @('0.0.0.0/2','64.0.0.0/2','128.0.0.0/2','192.0.0.0/2'))) { throw 'Four quarter routes rejected' }
if (Test-FullIpv4Routes @('0.0.0.0/1')) { throw 'Incomplete split-default accepted' }
if (Test-FullIpv4Routes @('192.168.0.0/16','10.0.0.0/8','bad','255.255.255.255/32')) { throw 'Local routes accepted as full VPN' }
if (Test-FullIpv4Routes @('0.0.0.0/1','0.0.0.0/2','128.0.0.0/2')) { throw 'Overlapping partial coverage accepted' }
if (Test-FullIpv4Routes @()) { throw 'Empty routes accepted' }
Write-Host 'PASS: full and incomplete IPv4 route coverage'
