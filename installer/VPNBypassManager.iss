; Inno Setup 6 script for VPN Bypass Manager (per-user, zero-UAC install/upgrade/uninstall)
; Sign-ready: pass /S"signtool=..." to ISCC.exe once an OV/EV code-signing certificate is configured.

#define MyAppName "VPN Bypass Manager"
#define MyAppNameFa "مدیریت استثناهای VPN"
#ifndef MyAppVersion
  #define MyAppVersion "1.0.6"
#endif
#ifndef DistDir
  #define DistDir "..\dist\VPNBypassManager"
#endif
#ifndef OutDir
  #define OutDir "..\installer_output"
#endif
#define MyAppPublisher "VPN Bypass Manager Contributors"
#define MyAppURL "https://github.com/0antuosh0-create/vpn-bypass-manager"
#define MyAppExeName "VPNBypassManager.exe"

[Setup]
AppId={{8D6B4F3A-5A1E-4C9B-B7F2-9A2E4D1C6E81}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={localappdata}\Programs\VPNBypassManager
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
; Per-user installation avoids unnecessary UAC elevation and keeps {localappdata} consistent
PrivilegesRequired=lowest
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductName={#MyAppName}
OutputDir={#OutDir}
OutputBaseFilename=VPNBypassManager-Setup-{#MyAppVersion}
SetupIconFile=..\src\vpn_bypass_manager\ui\assets\app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
CloseApplications=yes
RestartApplications=no
; SignTool=signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $f

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#DistDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
// Only ask about removing user data during a full interactive uninstall (never during upgrades or silent runs).
// Never terminates unrelated VPN clients (Arman VPN, v2rayN, Xray) or download managers (IDM).
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
  Msg: String;
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
  begin
    DataDir := ExpandConstant('{localappdata}\VPNBypassManager');
    if DirExists(DataDir) then
    begin
      Msg := 'Do you also want to remove your saved rules, settings, logs, and backups?' + #13#10 +
             DataDir + #13#10#13#10 +
             'Choose No to keep your configuration and backups for future reinstalls.';
      if MsgBox(Msg, mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(DataDir, True, True, True);
      end;
    end;
  end;
end;
