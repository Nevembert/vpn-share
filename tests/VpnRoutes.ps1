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

foreach ($name in @('Test-UsbNetworkAdapter','Test-OutputAdapter','Test-UsbDownstream')) {
  $helper = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
  if (-not $helper) { throw ('Missing helper: '+$name) }
  . ([scriptblock]::Create($helper.Extent.Text))
}
foreach ($name in @('Remote NDIS Compatible Device','USB Ethernet/RNDIS Gadget','USB NCM Host Device','Realtek USB GbE Family Controller')) {
  if (-not (Test-UsbNetworkAdapter $name)) { throw ('USB NIC rejected: '+$name) }
}
foreach ($name in @('Happ Tunnel','Microsoft Wi-Fi Direct Virtual Adapter','MediaTek Wi-Fi 6 MT7921','Realtek PCIe GbE Family Controller','USB Wireless LAN Adapter','USB Wi-Fi Network Adapter')) {
  if (Test-UsbNetworkAdapter $name) { throw ('Non-USB adapter accepted: '+$name) }
}
$usb = @{usbCandidate=$true;hotspotCandidate=$false;vpnCandidate=$false;status='Up';ifIndex=42}
$wifi = @{usbCandidate=$false;hotspotCandidate=$true;vpnCandidate=$false}
if (-not (Test-OutputAdapter $usb 'usb') -or (Test-OutputAdapter $usb 'wifi')) { throw 'USB target mode check failed' }
if (-not (Test-OutputAdapter $wifi 'wifi') -or (Test-OutputAdapter $wifi 'usb')) { throw 'Wi-Fi target mode check failed' }
if (Test-OutputAdapter @{usbCandidate=$true;vpnCandidate=$true} 'usb') { throw 'VPN accepted as USB downstream' }
function Get-NetRoute { param($AddressFamily,$ErrorAction) @($script:mockRoutes) }
$script:mockRoutes = @(@{InterfaceIndex=19;DestinationPrefix='0.0.0.0/0'})
if (-not (Test-UsbDownstream $usb)) { throw 'USB downstream with no default route rejected' }
$script:mockRoutes += @{InterfaceIndex=42;DestinationPrefix='0.0.0.0/0'}
if (Test-UsbDownstream $usb) { throw 'USB uplink accepted as downstream' }
Write-Host 'PASS: wired mode classification and uplink guard'
