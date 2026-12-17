# wintun of its authors (the signed driver and the DLL that Nebula loads from dist\windows\wintun\bin\<arch>\, plan 52
# §3): the Windows tests and the release zips (plan 52 step j) use the same file.
{ fetchurl }:
fetchurl {
  url = "https://www.wintun.net/builds/wintun-0.14.1.zip";
  sha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";
}
