# Put the built Windows files into the two zips that are published.
param([Parameter(Mandatory)][string]$Version, [string]$Target = "target/release", [string]$Out = "out")
$ErrorActionPreference = "Stop"
$pkg = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())
New-Item -ItemType Directory -Force $Out, $pkg/installer, $pkg/portable | Out-Null
Copy-Item "$Target/bundle/nsis/*_${Version}_*.exe", "$Target/bundle/msi/*_${Version}_*.msi", packaging/README-windows.txt $pkg/installer/
Copy-Item "$Target/fortycollect.exe" "$pkg/portable/FortyCollect_${Version}_portable.exe"
Copy-Item packaging/README-windows.txt $pkg/portable/
Get-ChildItem $pkg -Recurse -Filter README-windows.txt | Rename-Item -NewName README.txt
foreach ($k in "Installer", "Portable") {
  Compress-Archive -Force -Path "$pkg/$($k.ToLower())/*" -DestinationPath "$Out/FortyCollect_${Version}_Windows_x64_$k.zip"
}
Remove-Item -Recurse -Force $pkg
