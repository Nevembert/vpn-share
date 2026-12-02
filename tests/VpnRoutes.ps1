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

$ipFn = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-VpnIpv4Addresses'},$true)
if (-not $ipFn) { throw 'VPN address helper missing' }
. ([scriptblock]::Create($ipFn.Extent.Text))
$xray = @{name='happ-xray';description='Happ Tunnel'}
$other = @{name='other';description='Generic Tunnel'}
$e = Test-VpnIpv4Addresses $xray @('169.254.10.1')
if (-not $e.manual -or $e.ordinary) { throw 'Xray link-local manual-only policy failed' }
if ((Test-VpnIpv4Addresses $other @('169.254.10.1')).manual) { throw 'Generic link-local incorrectly accepted' }
if (-not (Test-VpnIpv4Addresses $other @('10.0.0.2')).ordinary) { throw 'Ordinary VPN IPv4 rejected' }
if ((Test-VpnIpv4Addresses $xray @()).manual) { throw 'Empty address list accepted' }
Write-Host 'PASS: Xray link-local manual-only policy'
