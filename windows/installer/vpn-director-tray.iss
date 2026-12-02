#ifndef AppVersion
  #define AppVersion "0.0.0-dev"
#endif

[Setup]
AppId={{B8F3A4C1-6E72-4F5A-9D1E-2C3B4A5D6E7F}
AppName=VPN Director Tray
AppVersion={#AppVersion}
AppPublisher=VPN Director
DefaultDirName={autopf}\VPN Director Tray
DefaultGroupName=VPN Director Tray
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\assets\app.ico
UninstallDisplayIcon={app}\vpn-director-tray.exe
OutputDir=..\dist
OutputBaseFilename=vpn-director-tray-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
english.RouterPageTitle=Router Address
english.RouterPageSubTitle=Optional default router address for all users on this PC
english.RouterPageDesc=Leave blank to automatically detect the default IPv4 gateway (port 8444). You can enter an IPv4 address or hostname (for example, 192.168.1.1:8444).
english.RouterPagePrompt=Router address (optional):
russian.RouterPageTitle=Адрес роутера
russian.RouterPageSubTitle=Необязательный адрес роутера по умолчанию для всех пользователей этого ПК
russian.RouterPageDesc=Оставьте поле пустым для автоопределения шлюза IPv4 по умолчанию (порт 8444). Можно указать IPv4-адрес или имя хоста (например, 192.168.1.1:8444).
russian.RouterPagePrompt=Адрес роутера (необязательно):

[Files]
Source: "..\target\release\vpn-director-tray.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\VPN Director Tray\VPN Director Tray"; Filename: "{app}\vpn-director-tray.exe"

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "VPNDirectorTray"; ValueData: """{app}\vpn-director-tray.exe"""; Flags: uninsdeletevalue

[Run]
Filename: "{app}\vpn-director-tray.exe"; Description: "{cm:LaunchProgram,VPN Director Tray}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallDelete]
Type: files; Name: "{commonappdata}\VPN Director Tray\config.json"
Type: dirifempty; Name: "{commonappdata}\VPN Director Tray"

[Code]
var
  RouterPage: TInputQueryWizardPage;
  ExistingRouter: String;
  ExistingCertSha256: String;

function MachineConfigDir(): String;
begin
  Result := ExpandConstant('{commonappdata}\VPN Director Tray');
end;

function MachineConfigPath(): String;
begin
  Result := MachineConfigDir() + '\config.json';
end;

function EscapeJsonString(const S: String): String;
var
  I: Integer;
  Ch: Char;
begin
  Result := '';
  for I := 1 to Length(S) do
  begin
    Ch := S[I];
    if Ch = '\' then
      Result := Result + '\\'
    else if Ch = '"' then
      Result := Result + '\"'
    else if Ord(Ch) >= 32 then
      Result := Result + Ch;
  end;
end;

function ExtractJsonStringValue(const Json, Key: String): String;
var
  Needle: String;
  StartPos, I, Len: Integer;
  Escaped: Boolean;
  Ch: Char;
begin
  Result := '';
  Needle := '"' + Key + '"';
  StartPos := Pos(Needle, Json);
  if StartPos = 0 then
    Exit;

  I := StartPos + Length(Needle);
  Len := Length(Json);
  while (I <= Len) and ((Json[I] = ' ') or (Json[I] = #9) or (Json[I] = #10) or (Json[I] = #13)) do
    I := I + 1;
  if (I > Len) or (Json[I] <> ':') then
    Exit;
  I := I + 1;
  while (I <= Len) and ((Json[I] = ' ') or (Json[I] = #9) or (Json[I] = #10) or (Json[I] = #13)) do
    I := I + 1;
  if (I > Len) or (Json[I] <> '"') then
    Exit;

  I := I + 1;
  Escaped := False;
  while I <= Len do
  begin
    Ch := Json[I];
    if Escaped then
    begin
      Result := Result + Ch;
      Escaped := False;
    end
    else if Ch = '\' then
      Escaped := True
    else if Ch = '"' then
      Exit
    else
      Result := Result + Ch;
    I := I + 1;
  end;
end;

procedure StopRunningInstances();
var
  TaskkillPath: String;
  ResultCode: Integer;
begin
  TaskkillPath := ExpandConstant('{sys}\taskkill.exe');
  // Ask tray instances to close gracefully (WM_CLOSE -> NIM_DELETE removes tray icon cleanly).
  Exec(TaskkillPath, '/IM vpn-director-tray.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);
  // Force-kill any remaining instances across all user sessions so file locks are released.
  Exec(TaskkillPath, '/F /IM vpn-director-tray.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure InitializeWizard;
var
  RawAnsi: AnsiString;
  JsonText, ParamRouter: String;
begin
  ExistingRouter := '';
  ExistingCertSha256 := '';

  if FileExists(MachineConfigPath()) then
  begin
    if LoadStringFromFile(MachineConfigPath(), RawAnsi) then
    begin
      JsonText := String(RawAnsi);
      ExistingRouter := Trim(ExtractJsonStringValue(JsonText, 'router'));
      ExistingCertSha256 := Trim(ExtractJsonStringValue(JsonText, 'cert_sha256'));
    end;
  end;

  RouterPage := CreateInputQueryPage(
    wpSelectDir,
    CustomMessage('RouterPageTitle'),
    CustomMessage('RouterPageSubTitle'),
    CustomMessage('RouterPageDesc')
  );
  RouterPage.Add(CustomMessage('RouterPagePrompt'), False);

  ParamRouter := Trim(ExpandConstant('{param:ROUTER|}'));
  if ParamRouter <> '' then
    RouterPage.Values[0] := ParamRouter
  else
    RouterPage.Values[0] := ExistingRouter;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningInstances();
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    StopRunningInstances();
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  RouterVal, CertVal, JsonOut, CfgPath: String;
  HasRouter, HasCert: Boolean;
begin
  if CurStep <> ssPostInstall then
    Exit;

  RouterVal := Trim(RouterPage.Values[0]);
  if SameText(RouterVal, ExistingRouter) then
    CertVal := ExistingCertSha256
  else
    CertVal := '';

  HasRouter := RouterVal <> '';
  HasCert := CertVal <> '';
  CfgPath := MachineConfigPath();

  if (not HasRouter) and (not HasCert) then
  begin
    if FileExists(CfgPath) then
      DeleteFile(CfgPath);
    Exit;
  end;

  ForceDirectories(MachineConfigDir());
  JsonOut := '{' + #13#10;
  if HasRouter then
  begin
    JsonOut := JsonOut + '  "router": "' + EscapeJsonString(RouterVal) + '"';
    if HasCert then
      JsonOut := JsonOut + ',';
    JsonOut := JsonOut + #13#10;
  end;
  if HasCert then
    JsonOut := JsonOut + '  "cert_sha256": "' + EscapeJsonString(CertVal) + '"' + #13#10;
  JsonOut := JsonOut + '}' + #13#10;

  SaveStringToFile(CfgPath, Utf8Encode(JsonOut), False);
end;
