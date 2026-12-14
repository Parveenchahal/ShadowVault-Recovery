[Setup]
AppName=ShadowVault Recovery
AppVersion=1.2
AppPublisher=ShadowVault
DefaultDirName={autopf}\ShadowVaultRecovery
DefaultGroupName=ShadowVault Recovery
OutputDir=C:\Users\infoc\hello_rust\installer_output
OutputBaseFilename=ShadowVaultRecovery_Setup
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin

[Dirs]
Name: "{commonappdata}\ShadowVaultRecovery"; Permissions: users-modify

[Files]
Source: "C:\Users\infoc\hello_rust\dist\ShadowVaultRecovery\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "C:\Users\infoc\hello_rust\target\release\hello_rust.exe"; DestDir: "{app}\service"; Flags: ignoreversion
Source: "C:\Users\infoc\hello_rust\nssm.exe"; DestDir: "{app}\service"; Flags: ignoreversion

[Icons]
Name: "{group}\ShadowVault Recovery"; Filename: "{app}\ShadowVaultRecovery.exe"
Name: "{autodesktop}\ShadowVault Recovery"; Filename: "{app}\ShadowVaultRecovery.exe"

[Run]
Filename: "{app}\service\nssm.exe"; Parameters: "stop ShadowService"; Flags: runhidden
Filename: "{app}\service\nssm.exe"; Parameters: "remove ShadowService confirm"; Flags: runhidden
Filename: "{app}\service\nssm.exe"; Parameters: "install ShadowService ""{app}\service\hello_rust.exe"""; Flags: runhidden
Filename: "{app}\service\nssm.exe"; Parameters: "set ShadowService Start SERVICE_AUTO_START"; Flags: runhidden
Filename: "{app}\service\nssm.exe"; Parameters: "start ShadowService"; Flags: runhidden
Filename: "{app}\ShadowVaultRecovery.exe"; Description: "Launch ShadowVault Recovery"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\service\nssm.exe"; Parameters: "stop ShadowService"; Flags: runhidden
Filename: "{app}\service\nssm.exe"; Parameters: "remove ShadowService confirm"; Flags: runhidden
