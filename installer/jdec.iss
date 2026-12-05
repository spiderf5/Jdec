; Inno Setup Script for jdec Commercial Desktop Installer
; Build with: ISCC.exe /DMyAppVersion=0.3.0b1 installer\jdec.iss

#ifndef MyAppVersion
  #define MyAppVersion "0.3.0b1"
#endif

[Setup]
AppId={{8D6B5F8B-5D41-4A1F-9E45-3B57F5C77B91}
AppName=jdec Workbench
AppVersion={#MyAppVersion}
AppPublisher=jdec Contributors
AppPublisherURL=https://github.com/spiderf5/Jdec
DefaultDirName={autopf}\jdec
DefaultGroupName=jdec Workbench
LicenseFile=..\LICENSE
OutputDir=..\dist_desktop
OutputBaseFilename=JdecSetup-{#MyAppVersion}-win64
Compression=lzma2/max
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
ChangesAssociations=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "jaropenwith"; Description: "Register Open-With association for .jar files"; GroupDescription: "File integration:"

[Files]
Source: "..\dist_desktop\Jdec\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\jdec Workbench"; Filename: "{app}\Jdec.exe"
Name: "{group}\Uninstall jdec"; Filename: "{uninstallexe}"
Name: "{autodesktop}\jdec Workbench"; Filename: "{app}\Jdec.exe"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Software\Classes\.jar\OpenWithProgids"; ValueType: string; ValueName: "JdecWorkbench.jar"; ValueData: ""; Flags: uninsdeletevalue; Tasks: jaropenwith
Root: HKA; Subkey: "Software\Classes\JdecWorkbench.jar"; ValueType: string; ValueName: ""; ValueData: "Java Archive (jdec Workbench)"; Flags: uninsdeletekey; Tasks: jaropenwith
Root: HKA; Subkey: "Software\Classes\JdecWorkbench.jar\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\Jdec.exe"" ""%1"""; Flags: uninsdeletekey; Tasks: jaropenwith

[Run]
Filename: "{app}\Jdec.exe"; Description: "Launch jdec Workbench"; Flags: nowait postinstall skipifsilent
