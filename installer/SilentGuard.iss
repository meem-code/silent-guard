; SILENT GUARD Antivirus — Inno Setup 6 script
; Build with: scripts/package.ps1  (or ISCC.exe installer\SilentGuard.iss after scripts/publish.ps1)
; Produces installer\Output\SilentGuard-Setup-<version>-x64.exe

#define AppName "SILENT GUARD"
#define AppVersion "0.9.0"
#define AppPublisher "Eng. Abdullah (meem-code)"
#define AppURL "https://www.facebook.com/meem.code/"
#define AppExe "SilentGuard.exe"
#define PublishDir "..\artifacts\publish\win-x64"

[Setup]
AppId={{6C2B7E1A-3F4D-4E59-9B7A-5A1C0D2E8F31}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}
AppUpdatesURL={#AppURL}
AppCopyright=Copyright (C) 2026 Eng. Abdullah (meem-code). All rights reserved.
DefaultDirName={autopf}\SILENT GUARD
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
OutputDir=Output
OutputBaseFilename=SilentGuard-Setup-{#AppVersion}-x64
SetupIconFile=silentguard.ico
UninstallDisplayIcon={app}\{#AppExe}
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 1809+ / Windows 11
MinVersion=10.0.17763
PrivilegesRequired=admin
WizardStyle=modern
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} Antivirus Setup
VersionInfoProductName={#AppName} Antivirus
LicenseFile=LICENSE.txt
; Code-sign the installer and the app when a certificate is available:
; SignTool=signtool sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 /a $f

[Languages]
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "تشغيل SILENT GUARD مع بدء Windows"; GroupDescription: "خيارات:"; Flags: unchecked

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; Per-user auto-start (same value the app writes from Settings).
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "SilentGuard"; \
    ValueData: """{app}\{#AppExe}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{cmd}"; Parameters: "/C taskkill /IM {#AppExe} /F"; Flags: runhidden; RunOnceId: "KillApp"

[UninstallDelete]
; User data (database, quarantine vault, signatures) lives in %LocalAppData%\SilentGuard and is kept
; on uninstall so that quarantined items are not lost. Users can delete that folder manually.
Type: filesandordirs; Name: "{app}\engines"
