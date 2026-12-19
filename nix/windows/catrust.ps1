# The spike ca-trust on Windows (plan 60 step a, plans/spikes/ca-trust.md). catrust.exe made the PKI in C:\catrust\pki
# and serves the leaves. The root is in Cert:\LocalMachine\Root (the store of a user asks with a dialog). Each client
# tries each case; the output is the table. The test does not fail on a result, only on a refused control.
$ErrorActionPreference = 'Continue'
. C:\catrust\net.ps1
$cases = & C:\catrust\catrust.exe cases | ForEach-Object { $p = $_ -split ' '; @{Name=$p[0]; Port=$p[1]; Host=$p[2]; Want=$p[3]} }
$edge = @('C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
          'C:\Program Files\Microsoft\Edge\Application\msedge.exe') | Where-Object { Test-Path $_ } | Select-Object -First 1
$bad = @()
function Row($client, $c, $ok, $detail) {
  $got = if ($ok) { 'accept' } else { 'refuse' }
  $mark = if ($got -eq $c.Want) { 'PASS' } else { 'FAIL' }
  $d = ($detail -replace "[`r`n]+", ' ')
  if ($d.Length -gt 160) { $d = $d.Substring(0, 160) }
  '{0,-9} {1} {2,-11} want={3,-6} got={4,-6} {5}' -f $client, $mark, $c.Name, $c.Want, $got, $d
  # The control is ok only: Schannel does not match a host of an IP address with the IP address of a leaf, also
  # under a root without limits (the diagnosis pki-plain below); the rows of ok-ip are a result, not a control.
  if ($c.Name -eq 'ok' -and -not $ok) { $script:bad += "$client $($c.Name)" }
}
foreach ($c in $cases) {
  $url = "https://$($c.Host):$($c.Port)/"
  try {
    $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 20 $url
    Row 'schannel' $c ($r.Content -like "*catrust-reached-$($c.Name)*") 'reached'
  } catch {
    Row 'schannel' $c $false $_.Exception.Message
  }
}
foreach ($c in $cases) {
  $url = "https://$($c.Host):$($c.Port)/"
  $out = & curl.exe -sS --ssl-no-revoke --max-time 20 $url 2>&1 | Out-String
  Row 'curl' $c ($out -like "*catrust-reached-$($c.Name)*") $out
}
if ($edge) {
  foreach ($c in $cases) {
    $url = "https://$($c.Host):$($c.Port)/"
    $f = "C:\catrust\edge-$($c.Name).html"
    $p = Start-Process -FilePath $edge -ArgumentList @('--headless=new', '--disable-gpu', '--no-first-run',
      "--user-data-dir=C:\catrust\edge-profile", '--dump-dom', $url) -RedirectStandardOutput $f -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit(60000)) { $p.Kill() }
    $dom = Get-Content -Raw $f -ErrorAction SilentlyContinue
    if ($null -eq $dom) { $dom = '' }
    $ok = $dom -like "*catrust-reached-$($c.Name)*"
    Row 'edge' $c $ok $(if ($ok) { 'reached' } else { $dom })
  }
} else {
  'edge      not installed in the image'
}
# Another use outside TLS: the chain of the code-signing leaf for the purpose code signing (the engine of
# Authenticode). The root has the extended key usage serverAuth only.
$cs = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new('C:\catrust\pki\codesign.pem')
$ch = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
$ch.ChainPolicy.RevocationMode = 'NoCheck'
[void]$ch.ChainPolicy.ApplicationPolicy.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
$okcs = $ch.Build($cs)
$st = ($ch.ChainStatus | ForEach-Object { $_.Status }) -join ','
Row 'chain' @{Name='codesign'; Want='refuse'} $okcs "code signing: $st"
$sv = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new('C:\catrust\pki\ok.pem')
$ch2 = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
$ch2.ChainPolicy.RevocationMode = 'NoCheck'
[void]$ch2.ChainPolicy.ApplicationPolicy.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
$okok = $ch2.Build($sv)
Row 'chain' @{Name='ok'; Want='accept'} $okok "server auth: $(($ch2.ChainStatus | ForEach-Object { $_.Status }) -join ',')"
# The diagnosis of the IP cases with the root without name limits (pki-plain, ports plus 100): does the client match
# an IP address of the leaf at all?
foreach ($c in $cases | Where-Object { $_.Name -in @('ok', 'ok-ip', 'ip-cn-text') }) {
  $url = "https://$($c.Host):$([int]$c.Port + 100)/"
  try {
    $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 20 $url
    '{0,-9} {1,-11} schannel=accept {2}' -f 'plain', $c.Name, $url
  } catch {
    '{0,-9} {1,-11} schannel=refuse {2} {3}' -f 'plain', $c.Name, $url, $_.Exception.Message
  }
  $o = & curl.exe -sS --ssl-no-revoke --max-time 20 $url 2>&1 | Out-String
  '{0,-9} {1,-11} curl={2}' -f 'plain', $c.Name, (($o -replace "[`r`n]+", ' ').Substring(0, [Math]::Min(150, $o.Length)))
}
# The diagnosis of the IP cases: the chain alone (no check of the host name) with serverAuth, for the root of the run
# (a /32 range) and for two more roots (a /24 range, and the overlay range of plan 60 with an address outside the VM).
foreach ($v in @(@{D='pki-24'; O="$($env:CATRUST_IN_IP -replace '\.\d+$', '.0')/24"; I=$env:CATRUST_IN_IP},
                  @{D='pki-16'; O='10.87.0.0/16'; I='10.87.0.5'})) {
  $env:CATRUST_OVERLAY = $v.O; $env:CATRUST_IN_IP = $v.I
  & C:\catrust\catrust.exe gen "C:\catrust\$($v.D)" | Out-Null
  Import-Certificate -FilePath "C:\catrust\$($v.D)\root.der" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
}
foreach ($d in @('pki', 'pki-24', 'pki-16')) {
  foreach ($c in $cases) {
    $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new("C:\catrust\$d\$($c.Name).pem")
    $k = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    $k.ChainPolicy.RevocationMode = 'NoCheck'
    [void]$k.ChainPolicy.ApplicationPolicy.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
    $okk = $k.Build($x)
    '{0,-9} {1,-6} {2,-11} want={3,-6} chain={4} {5}' -f 'diag', $d, $c.Name, $c.Want, $okk,
      (($k.ChainStatus | ForEach-Object { $_.Status }) -join ',')
  }
}
if ($bad.Count -gt 0) { "CONTROL REFUSED: $($bad -join '; ')" }
