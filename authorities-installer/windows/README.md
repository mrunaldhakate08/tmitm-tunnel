## Prerequisites to compile the .wxs file into MSI installer
- WixToolset v3.11 which can be downloaded from - https://github.com/wixtoolset/wix3/releases/tag/wix3112rtm
- .NET framework v 3.5 

## Steps to compile file .wxs file to .msi
- Add WixToolset binaries path to System Environment PATH variable (Ex binary path to WixToolset Binaries - C:\Program Files (x86)\WiX Toolset v3.11\bin) . 
- Open Terminal and run following commands
    1. candle.exe .\miniorange-cert-installer.wxs
    2. light.exe .\miniorange-cert-installer.wixobj
- .msi installer will be ready to install 
- Note : Make sure the ca.crt file exists in the same directory or update the path accordingly