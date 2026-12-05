using System;
using System.IO;
using System.Net;
using System.Text;
using System.Linq;
using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading.Tasks;

namespace HermesBridge {
 static class App {
  [STAThread] static void Main(string[] args){
   if(args.Length>0 && args[0]=="--probe"){
    var a=new string[args.Length-1];Array.Copy(args,1,a,0,a.Length);
    Environment.ExitCode=TunnelProbe.Run(a);return;
   }
   bool resident=false,resume=false,resumeUpdate=false;
   string expectedSid=null;
   for(int i=0;i<args.Length;i++){
    if(args[i]=="--resident")resident=true;
    else if(args[i]=="--resume")resume=true;
    else if(args[i]=="--resume-update")resumeUpdate=true;
    else if(args[i]=="--elevated-from-sid"&&i+1<args.Length)expectedSid=args[++i];
    else{MessageBox.Show("Неверный параметр запуска коннектора.","Hermes Connector",MessageBoxButtons.OK,MessageBoxIcon.Warning);return;}
   }
   string sid=ElevationSupport.CurrentSid();
   if(expectedSid!=null&&(!ElevationSupport.ValidateSameUser(expectedSid,sid)||!ElevationSupport.IsElevated())){
    MessageBox.Show("Windows UAC запустил приложение под другой учётной записью либо без повышения прав. " +
      "Текущая регистрация МОСТ не переносится к другому пользователю.",
      "Hermes Connector — безопасность",MessageBoxButtons.OK,MessageBoxIcon.Warning);return;
   }
   if(resume&&expectedSid==null){
    MessageBox.Show("Автоматическое восстановление разрешено только при подтверждённом UAC-переходе.","Hermes Connector");return;
   }
   using(var single=new SingleInstanceGate(sid,expectedSid!=null||resumeUpdate)){
    if(!single.Acquired){
     if(!resident)MessageBox.Show("Hermes Connector уже запущен для этой учётной записи. Проверь значок в области уведомлений Windows.","Hermes Connector",MessageBoxButtons.OK,MessageBoxIcon.Information);
     return;
    }
    Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
    Application.Run(new BridgeForm(resident,resume||resumeUpdate,resumeUpdate));
   }
  }
 }
 sealed class BridgeForm : Form {
  readonly bool launchResident,resumeAfterElevation,resumeAfterAutoUpdate;
  ConnectorPreferences preferences=new ConnectorPreferences(); ActivityJournal journal; ResidentPinStore residentPin;
  bool loadingPrefs=false;DateTime sessionStarted=DateTime.MinValue;
  string PrefsPath {get{return Path.Combine(root,"ui-preferences.ini");}}
  readonly string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"HermesBridge");
  TextBox host=new TextBox(),port=new TextBox(),slot=new TextBox(),known=new TextBox(),device=new TextBox();
  NumericUpDown ttl=new NumericUpDown(); CheckBox autoDisconnect=new CheckBox(); Label mostCode=new Label(); Label state=new Label(); Button start=new Button(),stop=new Button(),reload=new Button(),save=new Button(),import=new Button();
  Label modeTitle=new Label(), minutesSuffix=new Label(); Button modeSupport=new Button(),modeResident=new Button(); bool modeSwitchBusy=false; ConnectorMode? queuedMode=null; int journalExpandedBy=0; bool journalDrawerOpen=false;
  NotifyIcon tray=new NotifyIcon(); ToolStripMenuItem trayToggle; Icon connectedTrayIcon; System.Windows.Forms.Timer heartbeat=new System.Windows.Forms.Timer();
  Process tunnel; UserSessionAgent userAgent; DateTime deadline; bool running=false, quitting=false, updating=false, forwardConfirmed=false, enrolling=false, cancelEnrollment=false; int enrollmentGeneration=0; string lastTunnelFailure="";
  string Config {get{return Path.Combine(root,"client.ini");}}
  string Ssh {get{return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"OpenSSH","ssh.exe");}}
  string Key {get{return Path.Combine(root,"keys","device_ed25519");}}
  string Known {get{return Path.Combine(root,"known_hosts");}}
  Panel advanced=new Panel(); Label heading=new Label(), subtitle=new Label(), deviceInfo=new Label(), connectionInfo=new Label(), expiryInfo=new Label(); Button setup=new Button(), keyCopy=new Button(), shortcut=new Button(); LinkLabel updates=new LinkLabel(); System.Windows.Forms.Timer updateTimer=new System.Windows.Forms.Timer();
  TextBox actionLog=new TextBox(); Label sshInfo=new Label(), sshServerInfo=new Label(); LinkLabel elevateLink=new LinkLabel(); ToolStripMenuItem elevateMenu; bool elevating=false; Button uninstall=new Button(), closeApp=new Button(), copyLog=new Button(), installSsh=new Button(), sshServerInstall=new Button(), sshRepair=new Button(); Button logToggle=new Button(); Label logTitle=new Label(); Panel mainContent, journalPanel; string firewallInfo="не проверено"; string sshVersion=null; SshServerHealth sshHealth; bool sshHealthBusy=false; DateTime nextSshHealth=DateTime.MinValue; bool updateAvailable=false; string activeMostCode=""; bool revoking=false; bool revocationPending=false; bool leaseCheckBusy=false; bool tickBusy=false; DateTime nextLeaseCheck=DateTime.MinValue; string gatewayMode="auto", enrollmentApi=GatewayEndpoints.Primary; ToolStripMenuItem gatewayMenu; ToolStripMenuItem modeMenu; ToolStripMenuItem disableStartupMenu; ToolStripMenuItem codeMenu; ToolStripMenuItem pinMenu; string announcedCode="";
  Color ink=Color.FromArgb(37,31,25), muted=Color.FromArgb(115,99,83), blue=Color.FromArgb(150,85,41), surface=Color.FromArgb(248,244,238);
  public BridgeForm(bool startedAsResident=false,bool resumeAfterUac=false,bool resumeAfterUpdater=false){
   launchResident=startedAsResident;resumeAfterElevation=resumeAfterUac;resumeAfterAutoUpdate=resumeAfterUpdater;
   Text="Hermes Connector 0.3.7"; StartPosition=FormStartPosition.CenterScreen;
   Font=new Font("Segoe UI",10f);BackColor=Color.White;ForeColor=ink;
   FormBorderStyle=FormBorderStyle.Sizable;MaximizeBox=true;AutoScaleMode=AutoScaleMode.Font;
   Directory.CreateDirectory(root);Directory.CreateDirectory(Path.Combine(root,"keys"));journal=new ActivityJournal(Path.Combine(root,"activity.log"));residentPin=new ResidentPinStore(Path.Combine(root,"resident-pin.bin"));
   heading=new Label(){Text="Hermes Connector",Font=new Font("Segoe UI Semibold",19,FontStyle.Bold),Left=30,Top=24,Width=388,Height=42};Controls.Add(heading);
   subtitle=new Label(){Text="0.3.7 · сеанс пользователя",ForeColor=muted,Left=31,Top=74,Width=255,Height=27};Controls.Add(subtitle);
   Panel card=new Panel(){Left=28,Top=167,Width=403,Height=130,BackColor=surface};Controls.Add(card);
   state.Left=17;state.Top=12;state.Width=250;state.Height=44;state.Font=new Font("Segoe UI Semibold",17,FontStyle.Bold);card.Controls.Add(state);
   connectionInfo.Left=18;connectionInfo.Top=54;connectionInfo.Width=368;connectionInfo.Height=30;connectionInfo.ForeColor=muted;card.Controls.Add(connectionInfo);
   deviceInfo.Left=18;deviceInfo.Top=94;deviceInfo.Width=368;deviceInfo.Height=28;deviceInfo.ForeColor=muted;card.Controls.Add(deviceInfo);
   mostCode.SetBounds(273,14,119,32);mostCode.Font=new Font("Consolas",12,FontStyle.Bold);mostCode.TextAlign=ContentAlignment.MiddleRight;card.Controls.Add(mostCode);
   start.Text="Подключить Гермеса";start.Left=28;start.Top=312;start.Width=403;start.Height=48;start.FlatStyle=FlatStyle.Flat;start.FlatAppearance.BorderSize=0;start.BackColor=Color.FromArgb(36,133,78);start.ForeColor=Color.White;start.Font=new Font("Segoe UI Semibold",12,FontStyle.Bold);Controls.Add(start);
   stop.Text="Отключить Гермеса";stop.Left=28;stop.Top=312;stop.Width=403;stop.Height=48;stop.FlatStyle=FlatStyle.Flat;stop.BackColor=Color.White;stop.ForeColor=Color.White;Controls.Add(stop);
   setup.Text="Настройки и регистрация  ▾";setup.Left=22;setup.Top=384;setup.Width=395;setup.Height=40;setup.FlatStyle=FlatStyle.Flat;setup.ForeColor=muted;Controls.Add(setup);
   updates.Text="Проверить";updates.SetBounds(337,77,94,24);updates.TextAlign=ContentAlignment.MiddleRight;updates.LinkColor=blue;updates.ActiveLinkColor=blue;Controls.Add(updates);
   updates.Click+=async (s,e)=>await CheckAndInstallUpdateAsync(false);

   expiryInfo.Left=30;expiryInfo.Top=462;expiryInfo.Width=400;expiryInfo.Height=24;expiryInfo.ForeColor=muted;Controls.Add(expiryInfo);
   advanced.Left=0;advanced.Top=505;advanced.Width=495;advanced.Height=280;advanced.Visible=false;Controls.Add(advanced);
   int y=5;AddLine("Устройство",device,ref y);AddLine("Сервер",host,ref y);AddLine("Порт сервера",port,ref y);AddLine("Порт сессии",slot,ref y);
   ttl.Minimum=5;ttl.Maximum=1440;ttl.Value=60;ttl.Left=270;ttl.Top=y;ttl.Width=90;
   advanced.Controls.Add(new Label(){Text="Сессия, минут",Left=26,Top=y+4,Width=240});advanced.Controls.Add(ttl);y+=35;
   known.Visible=false;
   keyCopy=new Button(){Text="Скопировать ключ",Left=25,Top=y,Width=208,Height=32};advanced.Controls.Add(keyCopy);
   import.Text="Импорт регистрации";import.Left=249;import.Top=y;import.Width=208;import.Height=32;advanced.Controls.Add(import);
   shortcut.Text="Ярлык на рабочем столе";shortcut.Left=25;shortcut.Top=y+39;shortcut.Width=432;shortcut.Height=32;advanced.Controls.Add(shortcut);
   shortcut.Click+=(s,e)=>CreateDesktopShortcut();
   save.Text="Сохранить";save.Left=25;save.Top=y+78;save.Width=208;save.Height=32;advanced.Controls.Add(save);
   reload.Text="Перечитать";reload.Left=249;reload.Top=y+78;reload.Width=208;reload.Height=32;advanced.Controls.Add(reload);
   advanced.Height=y+119;
   keyCopy.Click+=(s,e)=>{if(EnsureKey()){Clipboard.SetText(File.ReadAllText(Key+".pub"));Status("Ключ скопирован. Нужна регистрация на шлюзе.");}};
   import.Click+=(s,e)=>ImportProvision();save.Click+=(s,e)=>SaveSettingsFromUser();
   reload.Click+=async (s,e)=>{
    if(!AuthorizeProtectedAction(ResidentAction.ReopenRegistration))return;
    if(await EnsureRevokedAsync())LoadSettings();
    else Status("Перезагрузка настроек отменена: Gate не подтвердил отзыв.");
   };
   start.Click+=async (s,e)=>await ConnectFromUserAsync();stop.Click+=async (s,e)=>await DisconnectAsync();
   setup.Visible=false;advanced.Visible=false;
   stop.BackColor=Color.FromArgb(176,56,56);stop.FlatAppearance.BorderSize=0;
   sshInfo.SetBounds(31,103,285,45);sshInfo.ForeColor=muted;Controls.Add(sshInfo);
   elevateLink.Text="Перезапустить от администратора";
   elevateLink.SetBounds(31,147,250,20);elevateLink.LinkColor=Color.FromArgb(176,56,56);
   elevateLink.Click+=(sender,e)=>RestartAsAdministrator();Controls.Add(elevateLink);
   installSsh.Text="Установить SSH-клиент";
   installSsh.Click+=async (sender,e)=>{
    if(AuthorizeProtectedAction(ResidentAction.InstallSsh))await InstallOpenSshAsync(SshComponent.Client);
   };
   Controls.Add(installSsh);
   sshServerInstall.Text="Установить SSH-сервер";
   sshServerInstall.Click+=async (sender,e)=>{
    if(AuthorizeProtectedAction(ResidentAction.InstallSsh))await InstallOpenSshAsync(SshComponent.Server);
   };
   Controls.Add(sshServerInstall);
   sshRepair.Text="Проверить и исправить SSH";
   sshRepair.Click+=async (sender,e)=>await RepairLocalSshAsync();
   Controls.Add(sshRepair);
   sshServerInfo.ForeColor=muted;Controls.Add(sshServerInfo);
   shortcut.Parent= this;shortcut.SetBounds(28,376,190,37);shortcut.Visible=true;
   closeApp.Text="Закрыть Connector";closeApp.SetBounds(230,376,201,37);closeApp.Click+=async (s,e)=>await ExitWithRevokeAsync();Controls.Add(closeApp);
   logTitle=new Label(){Text="Журнал действий",Left=467,Top=33,Width=376,Height=28,Font=new Font("Segoe UI Semibold",13,FontStyle.Bold)};Controls.Add(logTitle);
   actionLog.SetBounds(463,78,395,440);actionLog.Multiline=true;actionLog.ScrollBars=ScrollBars.Vertical;actionLog.ReadOnly=true;actionLog.BorderStyle=BorderStyle.FixedSingle;actionLog.BackColor=Color.FromArgb(251,249,246);actionLog.ForeColor=ink;actionLog.Font=new Font("Consolas",9);Controls.Add(actionLog);
   copyLog.Text="Копировать журнал";copyLog.SetBounds(674,528,184,30);copyLog.Click+=(s,e)=>Clipboard.SetText(actionLog.Text);Controls.Add(copyLog);
   logToggle.Text="Показать журнал  ▾";logToggle.SetBounds(28,483,403,38);Controls.Add(logToggle);
   logToggle.Click+=(sender,e)=>SetLogExpanded(!preferences.LogExpanded);
   autoDisconnect.Text="Автоматическое отключение";autoDisconnect.SetBounds(30,429,238,28);autoDisconnect.Checked=false;Controls.Add(autoDisconnect);
   ttl.Parent=this;ttl.SetBounds(302,429,75,28);ttl.Minimum=5;ttl.Maximum=1440;ttl.Value=60;ttl.Enabled=false;
   autoDisconnect.CheckedChanged+=(sender,e)=>{ttl.Enabled=autoDisconnect.Checked;if(loadingPrefs)return;if(running){sessionStarted=DateTime.UtcNow;UpdateDeadline();}SavePreferences();Status("Настройки таймера изменены.");};
   ttl.ValueChanged+=(sender,e)=>{if(loadingPrefs)return;if(running){sessionStarted=DateTime.UtcNow;UpdateDeadline();}SavePreferences();};
   minutesSuffix.Text="мин";Controls.Add(minutesSuffix);
   modeTitle.Text="Режим работы";modeTitle.Font=new Font("Segoe UI Semibold",10.5f,FontStyle.Bold);Controls.Add(modeTitle);
   modeSupport.Text="Разовая поддержка";modeResident.Text="Постоянно · после одобрения";
   modeSupport.Click+=(sender,e)=>SwitchMode(ConnectorMode.Support);
   modeResident.Click+=(sender,e)=>SwitchMode(ConnectorMode.Resident);
   Controls.Add(modeSupport);Controls.Add(modeResident);
   uninstall.Text="Полностью удалить Connector";uninstall.SetBounds(25,advanced.Height-40,403,32);
   advanced.Height+=15;uninstall.FlatStyle=FlatStyle.Flat;uninstall.ForeColor=Color.FromArgb(176,56,56);advanced.Controls.Add(uninstall);
   uninstall.Click+=async (s,e)=>await UninstallConnectorAsync();
   BuildCleanLayout();
   UpdateSshState();
   Icon=System.Drawing.Icon.ExtractAssociatedIcon(System.Reflection.Assembly.GetExecutingAssembly().Location);tray.Icon=Icon;tray.Text="Hermes Connector";tray.Visible=true;tray.DoubleClick+=(s,e)=>ShowMain();tray.BalloonTipTitle="Hermes Connector";tray.BalloonTipText="Работает в области уведомлений. Двойной щелчок открывает окно.";
   connectedTrayIcon=MakeConnectedTrayIcon(Icon);
   ContextMenuStrip menu=new ContextMenuStrip();menu.Items.Add("Открыть",null,(s,e)=>ShowMain());
   trayToggle=new ToolStripMenuItem("Подключить");trayToggle.Click+=async (s,e)=>{
    if(running||enrolling||revocationPending)await DisconnectAsync();
    else await ConnectFromUserAsync();
   };menu.Items.Add(trayToggle);
   gatewayMenu=new ToolStripMenuItem("Сервер МОСТ");
   foreach(string mode in new[]{"auto","brdg1","brdg2","brdg3"}){
    string selected=mode;
    string label=mode=="auto"?"Автоматически: BRDG1 → BRDG2 → BRDG3":
      mode=="brdg1"?"BRDG1 — B7 (основной)":mode=="brdg2"?"BRDG2 — LV1":"BRDG3 — LV2";
    ToolStripMenuItem item=new ToolStripMenuItem(label){Tag=selected};
    item.Click+=(sender,e)=>SetGatewayMode(selected);
    gatewayMenu.DropDownItems.Add(item);
   }
   menu.Items.Add(gatewayMenu);
   modeMenu=new ToolStripMenuItem("Режим работы");
   modeMenu.DropDownItems.Add("Временная поддержка",null,(sender,e)=>SwitchMode(ConnectorMode.Support));
   modeMenu.DropDownItems.Add("Постоянный агент",null,(sender,e)=>SwitchMode(ConnectorMode.Resident));
   menu.Items.Add(modeMenu);
   pinMenu=new ToolStripMenuItem("Изменить PIN доступа к настройкам");
   pinMenu.Click+=(sender,e)=>ChangeResidentPin();menu.Items.Add(pinMenu);
   elevateMenu=new ToolStripMenuItem("Перезапустить с правами администратора");
   elevateMenu.Click+=(sender,e)=>RestartAsAdministrator();
   menu.Items.Add(elevateMenu);
   disableStartupMenu=new ToolStripMenuItem("Отключить автозапуск");
   disableStartupMenu.Click+=(sender,e)=>DisableStartupLocally();
   menu.Items.Add(disableStartupMenu);
   codeMenu=new ToolStripMenuItem("Код МОСТ");codeMenu.Visible=false;
   codeMenu.Click+=(sender,e)=>{if(!String.IsNullOrEmpty(activeMostCode))Clipboard.SetText(activeMostCode);};
   menu.Items.Add(codeMenu);
   menu.Items.Add("Выход",null,async (s,e)=>await ExitWithRevokeAsync());tray.ContextMenuStrip=menu;
   // Automatic updates only while remote support is disconnected. Signed manifest required.
   updateTimer.Interval=6*60*60*1000;
   updateTimer.Tick+=async (s,e)=>await CheckAndInstallUpdateAsync(true);
   updateTimer.Start();
   Shown+=async (s,e)=>{
    if(resumeAfterAutoUpdate&&preferences.Mode==ConnectorMode.Resident&&WindowsStartup.Enabled()){
     try{WindowsStartup.Enable(System.Reflection.Assembly.GetExecutingAssembly().Location);}
     catch(Exception ex){Status("Не удалось обновить автозапуск после установки: "+ex.Message);}
    }
    if(preferences.Mode==ConnectorMode.Resident&&(WindowsStartup.Enabled()||launchResident)){
     string ticketPath=Path.Combine(root,"approval-ticket");
     bool approved=File.Exists(Path.Combine(root,"approved-bridge.cfg"));
     if(ResidentStartupPolicy.ShouldMinimizeOnStart(true,WindowsStartup.Enabled(),launchResident,
       File.Exists(ticketPath),approved))Hide();
     // A pending ticket is NOT an approved tunnel: leave the window visible
     // and show the saved operator code until explicit consent is granted.
     if(!running&&!enrolling)LaunchResidentEnrollment();
    }else if(resumeAfterElevation&&!running&&!enrolling){
     await StartOrEnrollAsync();
    }
    await CheckAndInstallUpdateAsync(true);
    await RefreshSshHealthAsync(false);
   };
   heartbeat.Interval=2000;heartbeat.Tick+=async (s,e)=>{if(tickBusy)return;tickBusy=true;try{await TickAsync();}finally{tickBusy=false;}};heartbeat.Start();
   LoadSettings();RestorePreferences();actionLog.Text=journal.Tail();EnsureDesktopShortcut();FormClosing+=(s,e)=>{if(!quitting){e.Cancel=true;Hide();}else{StopBridge();tray.Visible=false;tray.Dispose();if(connectedTrayIcon!=null)connectedTrayIcon.Dispose();}};
  }
  void BuildCleanLayout(){
   // One scrollable main column plus a bottom drawer. No expanding to the
   // right and no fixed bottom clipping at 125/150% Windows display scaling.
   mainContent=new Panel{Dock=DockStyle.Fill,AutoScroll=true,BackColor=Color.White};
   journalPanel=new Panel{Dock=DockStyle.Right,Width=450,BackColor=Color.FromArgb(248,244,238),Padding=new Padding(8,10,8,8)};
   Control[] existing=Controls.Cast<Control>().ToArray();
   foreach(Control c in existing){
    if(c==logToggle)continue;
    if(c==actionLog||c==logTitle||c==copyLog)journalPanel.Controls.Add(c);
    else mainContent.Controls.Add(c);
   }
   Controls.Add(mainContent);Controls.Add(journalPanel);Controls.Add(logToggle);
   logToggle.Dock=DockStyle.Bottom;logToggle.Height=42;
   logToggle.FlatStyle=FlatStyle.Flat;logToggle.FlatAppearance.BorderSize=0;
   logToggle.BackColor=Color.FromArgb(245,240,234);logToggle.ForeColor=blue;
   journalPanel.Visible=false;
   setup.Visible=true;setup.Text="Дополнительные настройки  ▾";
   // Rebuild the legacy advanced form as a simple aligned two-column grid.
   // Previously save/reload and uninstall literally overlapped inside a 309px panel.
   advanced.Height=331;
   var labels=advanced.Controls.OfType<Label>().ToArray();
   string[] captions={"Устройство","Сервер","Порт сервера","Порт сессии"};
   for(int i=0;i<captions.Length;i++){
    var label=labels.FirstOrDefault(x=>x.Text==captions[i]);
    if(label!=null)label.SetBounds(18,18+37*i,190,27);
   }
   foreach(var label in labels.Where(x=>x.Text=="Сессия, минут"))label.Visible=false;
   keyCopy.Top=181;import.Top=181;
   save.Top=228;reload.Top=228;
   shortcut.Parent=mainContent;
   sshInfo.AutoEllipsis=true;sshServerInfo.AutoEllipsis=true;
   foreach(Button b in new[]{installSsh,sshServerInstall,sshRepair}){
    b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderColor=Color.FromArgb(208,197,186);
    b.BackColor=Color.FromArgb(248,244,238);b.ForeColor=ink;
    b.Font=new Font("Segoe UI",9.0f);
   }
   var sshToolTip=new ToolTip();sshToolTip.SetToolTip(sshServerInfo,
    "Для подключения Гермеса нужен SSH-клиент. Входящий SSH-сервер на этом ПК не обязателен.");
   setup.Click+=(sender,e)=>{
    if(!AuthorizeResidentSettings())return;
    advanced.Visible=!advanced.Visible;
    setup.Text=advanced.Visible?"Скрыть дополнительные настройки  ▴":"Дополнительные настройки  ▾";
    ArrangeCleanLayout();
   };
   int screenWidth=Screen.FromControl(this).WorkingArea.Width;
   int screenHeight=Screen.FromControl(this).WorkingArea.Height;
   MinimumSize=new Size(Math.Min(600,Math.Max(480,screenWidth-40)),Math.Min(470,Math.Max(390,screenHeight-40)));
   ClientSize=new Size(Math.Min(720,Math.Max(490,screenWidth-60)),Math.Min(760,Math.Max(405,screenHeight-90)));
   Resize+=(sender,e)=>ArrangeCleanLayout();
   ArrangeCleanLayout();
  }
  void ArrangeCleanLayout(){
   if(mainContent==null||journalPanel==null||mainContent.IsDisposed)return;
   mainContent.SuspendLayout();advanced.SuspendLayout();
   try{
    // Fixed content minimum means shrinking the window cannot overlap labels
    // or buttons. Native AutoScroll handles the narrow-window escape route.
    int w=Math.Max(555,mainContent.ClientSize.Width-45);
    int margin=24,gap=10;
    heading.SetBounds(margin,17,w-125,44);
    subtitle.SetBounds(margin,61,w-125,28);
    updates.SetBounds(margin+w-118,65,112,25);
    sshInfo.SetBounds(margin,96,w,50);
    elevateLink.SetBounds(margin,146,295,26);
    sshServerInfo.SetBounds(margin,178,w,42);
    int bw=(w-2*gap)/3;
    installSsh.SetBounds(margin,232,bw,40);
    sshServerInstall.SetBounds(margin+bw+gap,232,bw,40);
    sshRepair.SetBounds(margin+2*(bw+gap),232,w-2*(bw+gap),40);
    Panel card=state.Parent as Panel;
    if(card!=null){
     card.SetBounds(margin,287,w,120);
     state.SetBounds(18,9,w-160,42);
     mostCode.SetBounds(w-136,11,117,32);
     connectionInfo.SetBounds(18,51,w-38,29);
     deviceInfo.SetBounds(18,85,w-38,26);
    }
    modeTitle.SetBounds(margin,416,w,25);
    int modeW=(w-gap)/2;
    modeSupport.SetBounds(margin,444,modeW,43);
    modeResident.SetBounds(margin+modeW+gap,444,w-modeW-gap,43);
    start.SetBounds(margin,500,w,49);stop.SetBounds(margin,500,w,49);
    expiryInfo.SetBounds(margin,560,w,26);
    autoDisconnect.SetBounds(margin,593,236,29);
    ttl.SetBounds(margin+240,593,79,29);
    minutesSuffix.SetBounds(margin+327,595,60,27);
    shortcut.SetBounds(margin,635,modeW,37);
    closeApp.SetBounds(margin+modeW+gap,635,w-modeW-gap,37);
    setup.SetBounds(margin,689,w,38);
    advanced.SetBounds(margin,735,w,advanced.Height);
    int labelWidth=Math.Max(175,w-260);
    string[] captions={"Устройство","Сервер","Порт сервера","Порт сессии"};
    TextBox[] fields={device,host,port,slot};
    for(int i=0;i<fields.Length;i++){
     int y=16+37*i;
     fields[i].SetBounds(w-220,y,194,28);
     var label=advanced.Controls.OfType<Label>().FirstOrDefault(x=>x.Text==captions[i]);
     if(label!=null)label.SetBounds(18,y+3,labelWidth,25);
    }
    keyCopy.SetBounds(19,181,modeW-4,38);
    import.SetBounds(19+modeW+gap,181,w-modeW-gap-38,38);
    save.SetBounds(19,230,modeW-4,38);
    reload.SetBounds(19+modeW+gap,230,w-modeW-gap-38,38);
    uninstall.SetBounds(19,283,w-38,36);
    logTitle.SetBounds(18,17,Math.Max(170,journalPanel.ClientSize.Width-36),30);
    actionLog.SetBounds(18,60,Math.Max(210,journalPanel.ClientSize.Width-36),
      Math.Max(200,journalPanel.ClientSize.Height-130));
    copyLog.SetBounds(Math.Max(18,journalPanel.ClientSize.Width-193),
      Math.Max(276,journalPanel.ClientSize.Height-55),175,34);
    mainContent.AutoScrollMinSize=new Size(w+margin+10,
      advanced.Visible?advanced.Bottom+22:setup.Bottom+23);
   }finally{advanced.ResumeLayout(false);mainContent.ResumeLayout(false);}
  }
  async System.Threading.Tasks.Task CheckAndInstallUpdateAsync(bool automatic){
   // A live support/resident tunnel is NOT a reason to block updates.
   // The updater pauses it only after the new binary has passed SHA256 checks.
   if(!AutoUpdatePolicy.CanUpdate(quitting,updating,enrolling,revoking,revocationPending)){
    if(!automatic)Status("Обновление будет проверено после завершения регистрации или отзыва МОСТ.");
    return;
   }
   updating=true;updates.Enabled=false;updates.Text="Проверка обновления…";
   try{
    GitHubUpdater.Release manifest=await GitHubUpdater.CheckAsync();
    updateAvailable=manifest!=null;
    if(manifest==null){if(!automatic)Status("Версия Гермес Коннектора актуальна.");return;}
    if(automatic){
     string failedPath=Path.Combine(root,"last-failed-auto-update.txt");
     var candidate=Array.Find(manifest.assets,a=>a!=null&&a.name=="HermesBridge.exe");
     if(candidate!=null&&File.Exists(failedPath)&&
        AutoUpdatePolicy.IsQuarantined(candidate.digest.Substring(7),File.ReadAllText(failedPath),DateTime.UtcNow)){
      Status("Предыдущее автообновление этого выпуска не удалось; отложено на 24 часа.");return;
     }
    }
    if(!automatic&&MessageBox.Show("Установить обновление "+manifest.tagName+
      "? Текущий туннель кратко прервётся, после установки соединение восстановится автоматически.",
      "Гермес Коннектор",MessageBoxButtons.YesNo,MessageBoxIcon.Question,
      MessageBoxDefaultButton.Button1)!=DialogResult.Yes)return;
    updates.Text="Загрузка и проверка…";
    // Download never interrupts the approved session. Fail closed if digest
    // is absent/mismatched, or the GitHub asset URL is not canonical HTTPS.
    string staged=await GitHubUpdater.StageAsync(manifest,Path.Combine(root,"updates"));
    if(!AutoUpdatePolicy.CanUpdate(quitting,false,enrolling,revoking,revocationPending))return;
    bool reconnect=AutoUpdatePolicy.ResumeAfterSwap(running,preferences.Mode==ConnectorMode.Resident);
    // Launch the rollback-capable helper first. After it starts we may pause
    // only the LOCAL socket and ssh.exe, preserving Gate approval and DPAPI.
    GitHubUpdater.Apply(manifest,staged,reconnect);
    LogAction("Автообновление подготовлено: "+manifest.tagName+". Текущий билет МОСТ сохранён.");
    StopBridge();quitting=true;Close();
   }catch(Exception ex){
    LogAction("Автообновление не применено: "+ex.GetType().Name+" "+ex.Message);
    if(!automatic)MessageBox.Show("Не удалось обновить: "+ex.Message,"Гермес Коннектор",MessageBoxButtons.OK,MessageBoxIcon.Warning);
    else Status("Проверка обновления не удалась; работаю с прежней версией.");
   }finally{
    updating=false;updates.Enabled=true;
    if(!quitting){updates.Text=updateAvailable?"Обновить":"Проверить";updates.LinkColor=updateAvailable?Color.FromArgb(36,133,78):blue;}
   }
  }
  async Task UninstallConnectorAsync(){
   if(!AuthorizeProtectedAction(ResidentAction.RemoveProgram))return;
   if(MessageBox.Show("Окончательно удалить Connector и его локальные ключи, настройки, обновления и ярлык?\n\nТуннель будет остановлен, серверное разрешение должно быть отозвано до удаления.","Удаление Hermes Connector",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes)return;
   try{
    string exe=System.Reflection.Assembly.GetExecutingAssembly().Location;
    string desktop=Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
    string link=Path.Combine(desktop,"Hermes Connector.lnk");
    string expectedRoot=Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"HermesBridge"));
    if(!String.Equals(Path.GetFullPath(root).TrimEnd('\\'),expectedRoot.TrimEnd('\\'),StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("Неправильная папка приложения");
    if(!await EnsureRevokedAsync())throw new InvalidOperationException("Gate не подтвердил отзыв доступа. Повтори после восстановления связи.");
    if(WindowsStartup.Enabled())WindowsStartup.Disable();
    int ownPid=Process.GetCurrentProcess().Id;
    // Detached helper waits for this process to EXIT before deleting its locked executable.
    // Remove-Item deletes directly, NOT via the Recycle Bin; never empty the whole Bin.
    string script=""+
     "$pidToWait="+ownPid+";"+
     "for($n=0;$n -lt 120;$n++){if(-not (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue)){break};Start-Sleep -Milliseconds 500};"+
     "if(Get-Process -Id $pidToWait -ErrorAction SilentlyContinue){exit 4};"+
     "$targets=@("+PsLiteral(exe)+","+PsLiteral(link)+","+PsLiteral(expectedRoot)+");"+
     "foreach($target in $targets){for($retry=0;$retry -lt 10;$retry++){try{Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop;break}catch{Start-Sleep -Milliseconds 500}}}";
    string encoded=Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
    Process.Start(new ProcessStartInfo("powershell.exe","-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "+encoded){UseShellExecute=false,CreateNoWindow=true});
    quitting=true;Close();
   }catch(Exception ex){MessageBox.Show("Не удалось запустить удаление: "+ex.Message,"Hermes Connector",MessageBoxButtons.OK,MessageBoxIcon.Warning);}
  }
  static string PsLiteral(string text){return "'"+text.Replace("'","''")+"'";}
  void AddLine(string title,TextBox t,ref int y){advanced.Controls.Add(new Label(){Text=title,Left=26,Top=y+4,Width=240});t.Left=270;t.Top=y;t.Width=189;advanced.Controls.Add(t);y+=34;}
  void EnsureDesktopShortcut(){
   try {
    string desktop=Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
    if(!String.IsNullOrWhiteSpace(desktop)){string exe=System.Reflection.Assembly.GetExecutingAssembly().Location;string appdir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"HermesBridge");if(!File.Exists(Path.Combine(desktop,"Hermes Connector.lnk"))||String.Equals(Path.GetDirectoryName(exe),appdir,StringComparison.OrdinalIgnoreCase))CreateDesktopShortcut(true);}
   }catch(Exception){} // Shortcut failure must not prevent launching the app.
  }
  void CreateDesktopShortcut(){CreateDesktopShortcut(false);}
  void CreateDesktopShortcut(bool silent){
   try{
    string exe=System.Reflection.Assembly.GetExecutingAssembly().Location;
    string desktop=Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
    if(String.IsNullOrWhiteSpace(desktop))throw new InvalidOperationException("Не найден рабочий стол");
    string link=Path.Combine(desktop,"Hermes Connector.lnk");
    Type shellType=Type.GetTypeFromProgID("WScript.Shell");
    if(shellType==null)throw new InvalidOperationException("Нет поддержки Windows Shortcut");
    object shell=Activator.CreateInstance(shellType);
    try{
     object obj=shellType.InvokeMember("CreateShortcut",System.Reflection.BindingFlags.InvokeMethod,null,shell,new object[]{link});
     try{
      Type t=obj.GetType();var flags=System.Reflection.BindingFlags.SetProperty;
      t.InvokeMember("TargetPath",flags,null,obj,new object[]{exe});
      t.InvokeMember("WorkingDirectory",flags,null,obj,new object[]{Path.GetDirectoryName(exe)});
      t.InvokeMember("IconLocation",flags,null,obj,new object[]{exe+",0"});
      t.InvokeMember("Description",flags,null,obj,new object[]{"Hermes Connector — доступ с разрешения"});
      t.InvokeMember("Save",System.Reflection.BindingFlags.InvokeMethod,null,obj,new object[]{});
     }finally{System.Runtime.InteropServices.Marshal.FinalReleaseComObject(obj);}
    }finally{System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell);}
    if(!silent)Status("Ярлык создан на рабочем столе.");
   }catch(Exception ex){if(!silent)MessageBox.Show("Не удалось создать ярлык: "+ex.Message,"Hermes Connector",MessageBoxButtons.OK,MessageBoxIcon.Warning);}
  }
  static Icon MakeConnectedTrayIcon(Icon source){
   // Draw at tray resolution so the indicator remains legible at 16px.
   using(Bitmap bitmap=new Bitmap(32,32))using(Graphics g=Graphics.FromImage(bitmap)){
    g.Clear(Color.Transparent);g.DrawIcon(source,new Rectangle(0,0,32,32));
    using(Brush rim=new SolidBrush(Color.White))g.FillEllipse(rim,17,17,15,15);
    using(Brush dot=new SolidBrush(Color.FromArgb(34,197,94)))g.FillEllipse(dot,19,19,11,11);
    IntPtr hicon=bitmap.GetHicon();
    try{using(Icon temp=Icon.FromHandle(hicon))return (Icon)temp.Clone();}
    finally{DestroyIcon(hicon);}
   }
  }
  [System.Runtime.InteropServices.DllImport("user32.dll")]static extern bool DestroyIcon(IntPtr handle);
  void ShowMain(){
   if(preferences.Mode==ConnectorMode.Resident&&!AuthorizeResidentSettings())return;
   Show();WindowState=FormWindowState.Normal;Activate();
  }
  bool EnsureResidentPin(){
   try{
    bool first=residentPin.InitializeDefault();
    if(first)MessageBox.Show("Первоначальный PIN управления треем: 1111. " +
      "Этот PIN слабый и подходит только для начальной настройки. " +
      "Сразу измените его в меню трея «Изменить PIN». " +
      "Остановка удалённой поддержки остаётся доступной без PIN.",
      "Настройка PIN",MessageBoxButtons.OK,MessageBoxIcon.Warning);
    return true;
   }catch(Exception ex){
    MessageBox.Show("Не удалось подготовить PIN-хранилище: "+ex.Message,
      "PIN постоянного агента",MessageBoxButtons.OK,MessageBoxIcon.Error);return false;
   }
  }
  bool EnsurePinChangedFromDefault(){
   try{
    if(!residentPin.IsDefault())return true;
    if(MessageBox.Show("Установлен заводской PIN 1111 — он известен всем и НЕ защищает постоянный доступ.\n\n"+
      "Прежде чем разрешать изменение режима, сервера или настроек, задайте другой PIN. " +
      "При отмене удалённая поддержка останется в текущем состоянии; отключение и отзыв всегда доступны.\n\n"+
      "Изменить PIN сейчас?","Обязательная смена PIN",MessageBoxButtons.YesNo,
      MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return false;
    if(!ResidentPinDialog.Change(this,residentPin))return false;
    return !residentPin.IsDefault();
   }catch(Exception ex){Status("Не удалось подтвердить безопасность PIN: "+ex.Message);return false;}
  }
  bool AuthorizeProtectedAction(ResidentAction action){
   bool ticketPresent=File.Exists(Path.Combine(root,"approval-ticket"));
   if(!ResidentActionPolicy.NeedsPin(preferences.Mode==ConnectorMode.Resident,action,ticketPresent))return true;
   return AuthorizeResidentSettings();
  }
  bool AuthorizeResidentSettings(){
   if(preferences.Mode!=ConnectorMode.Resident)return true;
   // Missing/corrupt PIN must never silently reset to default 1111.
   // Only an explicit first transition TO resident may create a new PIN.
   if(!residentPin.Exists){
    Status("PIN постоянного агента отсутствует. Изменения заблокированы; отзыв доступа остаётся доступен.");
    return false;
   }
   if(!EnsurePinChangedFromDefault())return false;
   string publicKey="";
   try{if(File.Exists(Key+".pub"))publicKey=File.ReadAllText(Key+".pub");}catch(IOException){}
   string pending="";
   if(!File.Exists(Path.Combine(root,"approved-bridge.cfg"))){
    pending=!String.IsNullOrWhiteSpace(activeMostCode)?activeMostCode:
       PendingCodeStore.Read(Path.Combine(root,"pending-code"));
   }
   string identity=ResidentIdentity.Summary(device.Text.Trim(),Environment.MachineName,
     Environment.UserDomainName+"\\"+Environment.UserName,publicKey,pending);
   return ResidentPinDialog.Authenticate(this,residentPin,identity);
  }
  void ChangeResidentPin(){
   if(preferences.Mode==ConnectorMode.Resident&&!residentPin.Exists){
    Status("PIN отсутствует. Автоматический сброс PIN запрещён; остановка и отзыв доступны.");return;
   }
   if(!EnsureResidentPin())return;
   if(ResidentPinDialog.Change(this,residentPin))LogAction("PIN управления треем изменён текущим пользователем.");
  }
  void RestorePreferences(){
   loadingPrefs=true;
   try{
    preferences=ConnectorPreferences.Load(PrefsPath);
    // Disabling or deleting HKCU autostart is NOT authorization to downgrade
    // resident mode and bypass its PIN. Report startup fault separately.
    if(preferences.Mode==ConnectorMode.Resident&&!WindowsStartup.Enabled())
     LogAction("Автозапуск выключен, но режим permanent и защита PIN сохранены.");
    autoDisconnect.Checked=preferences.AutoDisconnect;
    autoDisconnect.Enabled=preferences.Mode==ConnectorMode.Support;
    ttl.Value=preferences.DisconnectMinutes;
    ttl.Enabled=preferences.Mode==ConnectorMode.Support&&preferences.AutoDisconnect;
    // The drawer ALWAYS starts collapsed, regardless of the previous run.
    preferences.LogExpanded=false;
    SetLogExpanded(false,false);
    UpdateModeMenu();
   }finally{loadingPrefs=false;}
  }
  void SavePreferences(){
   if(loadingPrefs)return;
   preferences.AutoDisconnect=autoDisconnect.Checked&&preferences.Mode==ConnectorMode.Support;
   preferences.DisconnectMinutes=(int)ttl.Value;
   try{preferences.Save(PrefsPath);}catch(Exception ex){LogAction("Сохранение настроек: "+ex.Message);}
  }
  void SetLogExpanded(bool expanded,bool save=true){
   preferences.LogExpanded=expanded;
   // Control.Visible is false while the parent form is hidden in the tray;
   // keep our own state or a hidden-to-shown transition would lose the drawer.
   if(journalPanel!=null&&journalDrawerOpen!=expanded){
    if(expanded){
     var work=Screen.FromControl(this).WorkingArea;
     // Widen only as far as the user's screen permits; on a narrow monitor
     // the left pane remains scrollable instead of clipping the controls.
     int available=Math.Max(0,work.Right-Right-15);
     journalExpandedBy=Math.Min(journalPanel.Width,available);
     journalPanel.Visible=true;
     if(journalExpandedBy>0)ClientSize=new Size(ClientSize.Width+journalExpandedBy,ClientSize.Height);
    }else{
     journalPanel.Visible=false;
     if(journalExpandedBy>0)ClientSize=new Size(Math.Max(MinimumSize.Width,ClientSize.Width-journalExpandedBy),ClientSize.Height);
     journalExpandedBy=0;
    }
   }
   journalDrawerOpen=expanded;
   logTitle.Visible=expanded;actionLog.Visible=expanded;copyLog.Visible=expanded;
   logToggle.Text=expanded?"Скрыть журнал  ◂":"Показать журнал  ▸";
   if(journalPanel!=null)ArrangeCleanLayout();
   if(save)SavePreferences();
  }
  void UpdateDeadline(){
   deadline=preferences.Mode==ConnectorMode.Support&&autoDisconnect.Checked?
    sessionStarted.AddMinutes((double)ttl.Value):DateTime.MaxValue;
  }
  void DisableStartupLocally(){
   if(preferences.Mode!=ConnectorMode.Resident)return;
   if(!AuthorizeResidentSettings())return;
   if(MessageBox.Show("Выключить автоматический запуск Гермес Коннектора при следующем входе в Windows?\n\n"+
      "Текущий SSH-туннель не прерывается. Эта операция НЕ является отзывом разрешения на сервере. " +
      "Для полного прекращения доступа нужно отдельно завершить сеанс и дождаться подтверждения от Gate.",
      "Отключение постоянного режима",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
   try{WindowsStartup.Disable();}
   catch(Exception ex){Status("Не удалось выключить автозапуск: "+ex.Message);return;}
   UpdateModeMenu();
   Status("Автозапуск выключен. Текущее серверное разрешение не изменено.");
  }
  void UpdateModeMenu(){
   if(disableStartupMenu!=null)disableStartupMenu.Visible=preferences.Mode==ConnectorMode.Resident&&WindowsStartup.Enabled();
   if(modeMenu!=null){
    modeMenu.DropDownItems[0].Text=(preferences.Mode==ConnectorMode.Support?"✓ ":"")+"Временная поддержка";
    modeMenu.DropDownItems[1].Text=(preferences.Mode==ConnectorMode.Resident?"✓ ":"")+"Постоянный агент";
   }
   if(modeSupport!=null&&modeResident!=null){
    bool resident=preferences.Mode==ConnectorMode.Resident;
    modeSupport.Enabled=!modeSwitchBusy;modeResident.Enabled=!modeSwitchBusy;
    foreach(var b in new[]{modeSupport,modeResident}){
     bool active=b==modeResident?resident:!resident;
     b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderColor=active?Color.FromArgb(36,133,78):Color.FromArgb(210,201,192);
     b.BackColor=active?Color.FromArgb(229,246,236):Color.FromArgb(247,245,243);
     b.ForeColor=active?Color.FromArgb(22,101,52):ink;
    }
    modeSupport.Text=resident?"Разовая поддержка":"✓ Разовая поддержка";
    modeResident.Text=resident?"✓ Постоянный режим":"Постоянно · после одобрения";
   }
   bool support=preferences.Mode==ConnectorMode.Support;
   autoDisconnect.Visible=support;ttl.Visible=support;minutesSuffix.Visible=support;
   autoDisconnect.Enabled=support;
   // Resident users must still see pending codes, stop access, device status
   // and the update/journal. Destructive advanced settings require PIN.
   shortcut.Visible=true;closeApp.Visible=true;uninstall.Visible=true;
   installSsh.Visible=true;sshServerInstall.Visible=true;sshRepair.Visible=true;
   sshServerInfo.Visible=true;updates.Visible=true;logToggle.Visible=true;
   elevateLink.Visible=!ElevationSupport.IsElevated();
   if(elevateMenu!=null)elevateMenu.Visible=!ElevationSupport.IsElevated();
   SetLogExpanded(preferences.LogExpanded,false);
  }
  bool RestartAsAdministrator(){
   if(elevating||quitting)return false;
   if(!AuthorizeResidentSettings())return false;
   if(ElevationSupport.IsElevated()){
    Status("Коннектор уже запущен с правами администратора.");return false;
   }
   if(updating||revoking||revocationPending){
    Status("Сначала заверши обновление или отзыв прежней регистрации МОСТ.");return false;
   }
   TokenElevationKind kind;
   try{kind=ElevationSupport.CurrentTokenKind();}
   catch(Exception ex){Error("Не удалось определить тип Windows-токена: "+ex.Message);return false;}
   if(!ElevationSupport.CanElevateSameUser(false,kind)){
    MessageBox.Show("У текущей учётной записи нет доступного повышенного токена. " +
      "Windows может потребовать пароль ДРУГОГО администратора. Это будет другой пользователь, " +
      "поэтому регистрация МОСТ и пользовательский сеанс Alex не будут перенесены. " +
      "Диагностика в обычных правах остаётся доступной.",
      "Требуются права текущего пользователя",MessageBoxButtons.OK,MessageBoxIcon.Information);
    return false;
   }
   bool active=running||enrolling;
   string question="Windows откроет UAC для этой же учётной записи. " +
     "Коннектор после подтверждения запустится с правами администратора, " +
     "не меняя владельца регистрации МОСТ.\n\n"+
     (active?"Текущий SSH-туннель кратко прервётся и будет восстановлен с прежним разрешением. " +
       "Разрешение на текущем Gate НЕ отзывается и не требуется новый код МОСТ.\n\n":"")+
     "При отмене UAC существующий процесс продолжит работу. " +
     "Автозапуск после следующего входа в Windows останется с ОБЫЧНЫМИ правами.\n\nПродолжить?";
   if(MessageBox.Show(question,"Повышение прав Hermes Connector",MessageBoxButtons.YesNo,
      MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return false;
   elevating=true;
   try{
    ElevationSupport.StartElevated(System.Reflection.Assembly.GetExecutingAssembly().Location,
      ElevationSupport.CurrentSid(),preferences.Mode==ConnectorMode.Resident);
    // Only AFTER Windows accepts UAC, release the existing per-user mutex.
    // Do NOT call DisconnectAsync/EnsureRevokedAsync: the ticket stays valid.
    LogAction("Подтверждён переход к повышенному экземпляру. Старое разрешение МОСТ сохранено.");
    StopBridge();quitting=true;Close();return true;
   }catch(System.ComponentModel.Win32Exception ex){
    Status(ex.NativeErrorCode==1223?"Запрос UAC отменён. Текущий туннель не прерван.":
      "Windows не разрешила повышение прав: "+ex.Message);
    return false;
   }catch(Exception ex){Error("Перезапуск с правами администратора не выполнен: "+ex.Message);return false;}
   finally{elevating=false;}
  }
  async void LaunchResidentEnrollment(){
   // A pending ticket may wait minutes for manual owner approval. Do not hold
   // the mode switch UI lock for that entire time.
   try{await StartOrEnrollAsync();}
   catch(Exception ex){Status("Не удалось запросить постоянный режим: "+ex.Message);}
  }
  async void SwitchMode(ConnectorMode next){
   if(next==preferences.Mode){queuedMode=null;return;}
   if(modeSwitchBusy)return;
   if(preferences.Mode==ConnectorMode.Resident&&next==ConnectorMode.Support&&
     !AuthorizeProtectedAction(ResidentAction.ChooseTemporaryMode))return;
   modeSwitchBusy=true;
   try{
    // Choosing resident is itself a request to obtain NEW consent, not a
    // prerequisite to already having an SSH tunnel or an approved ticket.
    var decision=ModeSwitchPolicy.Evaluate(running,enrolling,
      File.Exists(Path.Combine(root,"approval-ticket")),revoking,revocationPending);
    if(decision==ModeTransition.Blocked){
     Status("Нельзя изменить режим, пока прежний отзыв не подтверждён сервером.");return;
    }
    if(decision==ModeTransition.WaitForSubmission){
     queuedMode=next;
     Status("Дожидаемся ответа на текущую заявку, затем автоматически отменим её и запросим новый режим. Подключаться сначала не нужно.");return;
    }
    if(decision==ModeTransition.InspectAndRevoke){
     string ticketPath=Path.Combine(root,"approval-ticket");
     if(!File.Exists(ticketPath)){
      Status("Есть старое соединение без подтверждённого билета. Сначала отключи его и проверь отзыв на Gate.");return;
     }
     EnrollmentResult previous;
     try{previous=await EnrollmentClient.PollAsync(EnrollmentEndpoint,TicketStore.Read(ticketPath));}
     catch(Exception ex){Status("Не удалось определить прежнее разрешение. Режим не меняем: "+ex.Message);return;}
     if(previous.status=="approved"||previous.status=="expiring"||running){
      if(MessageBox.Show("У этого устройства уже есть действующее разрешение на прежний режим.\n"+
       "Для изменения срока и типа доступа нужно отозвать его и получить НОВОЕ подтверждение оператора.\n"+
       "Текущий SSH-туннель прервётся. Изменить режим с отзывом разрешения?",
       "Смена разрешения МОСТ",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
       MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
     }else if(previous.status!="pending"&&previous.status!="expired"&&previous.status!="denied"&&previous.status!="revoked"){
      Status("Прежнее разрешение имеет статус "+previous.status+". Новый запрос заблокирован до проверки отзыва.");return;
     }
     if(previous.status=="pending"||previous.status=="approved"||previous.status=="expiring"||running){
      Status("Отменяем заявку или отзываем старый доступ перед сменой режима…");
      await DisconnectAsync();
      if(revocationPending||File.Exists(ticketPath)||running||enrolling){
       Status("Gate ещё не подтвердил отзыв. Новый запрос не создаётся.");return;
      }
     }else{
      StopBridge();ClearLocalApproval();
     }
     // Once revoked, never carry a stale slot or SSH pin to the new broker.
     host.Text="";slot.Text="";port.Text="22471";
     gatewayMode="auto";enrollmentApi=GatewayEndpoints.Bridge1;
    }
    if(next==ConnectorMode.Resident){
     if(!EnsureResidentPin()||!EnsurePinChangedFromDefault())return;
     if(MessageBox.Show("Включить постоянную поддержку этого пользователя?\n\n"+
       "Коннектор сразу отправит заявку на доступ через BRDG1/2/3. " +
       "Оператор увидит компьютер и запрошенный бессрочный режим, " +
       "после чего должен ЯВНО одобрить доступ. До одобрения удалённые команды запрещены.\n\n"+
       "После входа в Windows программа будет возобновлять ожидание или подключение. " +
       "Повышение прав администратора НЕ требуется; оно выполняется только отдельной командой.\n\n"+
       "Отключить и отозвать доступ можно в любой момент. Включить?",
       "Постоянный режим",MessageBoxButtons.YesNo,MessageBoxIcon.Question,
       MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
     try{WindowsStartup.Enable(System.Reflection.Assembly.GetExecutingAssembly().Location);}
     catch(Exception ex){Status("Не удалось включить автозапуск: "+ex.Message);return;}
    }else{
     try{WindowsStartup.Disable();}
     catch(Exception ex){Status("Не удалось отключить автозапуск: "+ex.Message);return;}
    }
    preferences.Mode=next;
    queuedMode=null;
    if(next==ConnectorMode.Resident){
     loadingPrefs=true;try{autoDisconnect.Checked=false;}finally{loadingPrefs=false;}
    }
    UpdateModeMenu();UpdateDeadline();SavePreferences();
    Status(next==ConnectorMode.Resident?
     "Постоянный режим выбран. Запрашиваем одобрение у оператора; до него доступа нет.":
     "Разовая поддержка выбрана. При подключении потребуется новое подтверждение.");
    // Do NOT Hide here. The owner/customer must see the pending code and
    // retain a visible cancellation action; X still minimizes to tray.
    if(next==ConnectorMode.Resident)LaunchResidentEnrollment();
   }catch(Exception ex){Status("Смена режима не выполнена: "+ex.Message);}
   finally{modeSwitchBusy=false;UpdateModeMenu();}
  }
  void Status(string value){
   if(state==null)return;
   bool processAlive=false;
   try{processAlive=tunnel!=null&&!tunnel.HasExited;}catch{}
   state.Text=running&&processAlive&&forwardConfirmed&&userAgent!=null?"Туннель открыт":enrolling?"Ожидаем разрешение":running?"Подключение…":"Доступ отключён";
   state.ForeColor=running&&processAlive&&forwardConfirmed&&userAgent!=null?Color.FromArgb(22,101,52):running?blue:ink;
   connectionInfo.Text=value;
   deviceInfo.Text="ПК: "+Environment.MachineName+" · IPv4: "+(EnrollmentClient.LocalIPv4()??"не определён");mostCode.Text=activeMostCode;
   if(codeMenu!=null){codeMenu.Visible=!String.IsNullOrWhiteSpace(activeMostCode);codeMenu.Text="Код МОСТ: "+activeMostCode+" — копировать";}
   if(!String.IsNullOrWhiteSpace(activeMostCode)&&value.StartsWith("Код МОСТ: ",StringComparison.Ordinal)&&announcedCode!=activeMostCode){
    announcedCode=activeMostCode;
    tray.BalloonTipTitle="Нужно подтверждение МОСТ";
    tray.BalloonTipText="Код "+activeMostCode+". Передай его оператору для разрешения подключения.";
    if(tray.Visible)tray.ShowBalloonTip(5000);
   }
   expiryInfo.Text=running&&preferences.Mode==ConnectorMode.Support&&autoDisconnect.Checked?"Отключение: "+deadline.ToLocalTime().ToString("HH:mm"):"Автоотключение выключено";
   bool connected=running&&processAlive&&forwardConfirmed&&userAgent!=null;
   bool busy=running||enrolling||revoking||revocationPending;
   start.Visible=!busy;stop.Visible=busy;
   start.Enabled=!busy&&!modeSwitchBusy;
   stop.Enabled=(running||enrolling||revocationPending)&&!revoking;
   start.Text=preferences.Mode==ConnectorMode.Resident?"Запросить постоянный доступ":"Подключить Гермеса";
   stop.Text=enrolling&&!running?"Отменить заявку МОСТ":"Отключить и отозвать доступ";
   if(trayToggle!=null){trayToggle.Text=running||enrolling||revocationPending?"Отключить":"Подключить";trayToggle.Enabled=true;}
   if(tray.Visible){tray.Icon=connected&&connectedTrayIcon!=null?connectedTrayIcon:Icon;tray.Text=connected?"Hermes Connector — туннель открыт":enrolling?"Hermes Connector — ожидание одобрения":"Hermes Connector — отключён";}
   UpdateSshState();LogAction(value);
  }
  void LogAction(string message){
   if(String.IsNullOrWhiteSpace(message)||actionLog.IsDisposed)return;
   string sanitized=ActivityJournal.Sanitize(message);
   if(String.IsNullOrWhiteSpace(sanitized))return;
   try{journal.Append(message);}catch(IOException){}catch(UnauthorizedAccessException){}
   if(actionLog.TextLength>24000)actionLog.Text=actionLog.Text.Substring(actionLog.TextLength-12000);
   actionLog.AppendText(DateTime.Now.ToString("HH:mm:ss")+"  "+sanitized+Environment.NewLine);
  }
  void UpdateSshState(){
   bool installed=File.Exists(Ssh);
   if(installed&&sshVersion==null){
    sshVersion="доступен";
    try{
     var psi=new ProcessStartInfo(Ssh,"-V"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true};
     using(var proc=Process.Start(psi)){
      string line=proc.StandardError.ReadLine();
      if(!proc.WaitForExit(2500)){proc.Kill();}else if(!String.IsNullOrWhiteSpace(line)){
       var match=System.Text.RegularExpressions.Regex.Match(line,@"OpenSSH[_ ](?:for_Windows_)?([0-9.]+p[0-9]+)");
       sshVersion=match.Success?match.Groups[1].Value:"доступен";
      }
     }
    }catch{}
   }
   using(var id=WindowsIdentity.GetCurrent()){
    var principal=new WindowsPrincipal(id);
    bool isAdmin=principal.IsInRole(WindowsBuiltInRole.Administrator);
    sshInfo.Text="Учётная запись: "+id.Name+(isAdmin?" [администратор]":" [обычные права]")+"\n"+
      "SSH-клиент: "+(installed?"установлен ("+sshVersion+")":"не установлен");
    elevateLink.Visible=preferences.Mode==ConnectorMode.Support&&!isAdmin;
    if(elevateMenu!=null)elevateMenu.Visible=!isAdmin;
   }
   bool supported=SshServerHealth.SupportsWindowsCapability();
   bool support=preferences.Mode==ConnectorMode.Support;
   installSsh.Visible=support;sshServerInstall.Visible=support;sshRepair.Visible=support;
   installSsh.Enabled=supported&&!installed&&!sshHealthBusy;
   installSsh.Text=installed?"✓ SSH-клиент установлен":"Установить SSH-клиент";
   bool serverInstalled=sshHealth!=null&&sshHealth.ServerInstalled;
   sshServerInstall.Enabled=supported&&!serverInstalled&&!sshHealthBusy;
   sshServerInstall.Text=serverInstalled?"✓ SSH-сервер установлен":"Установить SSH-сервер";
   sshRepair.Enabled=supported&&!sshHealthBusy;
   sshRepair.Text=sshHealthBusy?"Проверка SSH…":"Проверить и исправить SSH";
   sshServerInfo.Text="Сервер SSH: "+(sshHealth==null?"проверяется":
      !sshHealth.ServerInstalled?"не установлен":sshHealth.ServiceRunning?"sshd запущен ("+ServerLabel(sshHealth.State)+")":"sshd остановлен")+"\n"+
      "Входящий TCP/22: "+firewallInfo;
  }
  static string ServerLabel(SshServerState state){
   switch(state){
    case SshServerState.ServerMissing: return "не установлен";
    case SshServerState.ServerStopped: return "остановлен";
    case SshServerState.PortClosed: return "порт 22 недоступен";
    case SshServerState.WrongProtocol: return "ошибка SSH-протокола";
    case SshServerState.Ready: return "порт 22 работает; вход Гермеса не проверен";
    case SshServerState.Unknown: return "ошибка проверки";
    default: return "не проверен";
   }
  }
  async Task RefreshSshHealthAsync(bool notify){
   if(sshHealthBusy)return;
   sshHealthBusy=true;UpdateSshState();
   try {
    sshHealth=await Task.Run(()=>SshServerHealth.Probe(Ssh));
    firewallInfo=await SshMaintenance.ProbeFirewallAsync();
    if(notify)Status("SSH проверен: "+sshHealth.Explanation+"; правило TCP/22: "+firewallInfo);
   }catch(Exception ex){sshHealth=null;firewallInfo="ошибка проверки";if(notify)Status("Проверка OpenSSH не удалась: "+ex.Message);}
   finally{sshHealthBusy=false;UpdateSshState();}
  }
  async Task<bool> InstallOpenSshAsync(SshComponent component){
   if(sshHealthBusy)return false;
   string name=component==SshComponent.Client?"OpenSSH Client":"OpenSSH Server";
   if(MessageBox.Show("Установить "+name+" штатными средствами Windows?\n\n"+
      "Может понадобиться Windows Update, доступ к источнику компонентов и подтверждение UAC. " +
      "Внимание: Windows может при установке SSH Server создать правило входящего TCP/22. " +
      "Коннектор отключит только новое правило и не запустит службу, но во время установки возможно краткое изменение правил. " +
      "Уже работающие SSH-службы и настройки не изменяем.",
      "Hermes Connector — компоненты SSH",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return false;
   sshHealthBusy=true;
   try{
    Status("Подготовка "+name+"…");
    int code=await OpenSshComponents.InstallAsync(component);
    if(code!=0){Status("Установка "+name+" завершилась с ошибкой "+code+". Проверь Windows Update / WSUS.");return false;}
    sshVersion=null;UpdateSshState();
    Status(name+" установлен. Состояние службы и правила проверь отдельной кнопкой SSH.");
    return true;
   }catch(System.ComponentModel.Win32Exception ex){Status("Запрос прав администратора отклонён или недоступен: "+ex.Message);return false;}
   catch(Exception ex){Status("Ошибка установки "+name+": "+ex.Message);return false;}
   finally{sshHealthBusy=false;UpdateSshState();}
  }
  async Task RepairLocalSshAsync(){
   if(sshHealthBusy)return;
   if(!AuthorizeProtectedAction(ResidentAction.InstallSsh))return;
   await RefreshSshHealthAsync(false);
   if(sshHealth!=null&&sshHealth.Ready&&firewallInfo.StartsWith("разрешающее правило",StringComparison.Ordinal)){
    MessageBox.Show("OpenSSH Server уже отвечает локально и разрешающее правило TCP/22 найдено.\n"+
      "Коннектор подключается к BRDG1/2/3 через SSH-клиент; входящий SSH-сервер для этой функции необязателен.\n"+
      "Доступ с других компьютеров этой проверкой не подтверждался.",
      "SSH — проверка",MessageBoxButtons.OK,MessageBoxIcon.Information);return;
   }
   if(sshHealth!=null&&!sshHealth.ServerInstalled){
    MessageBox.Show("SSH Server не установлен. Сначала нажмите «Установить SSH-сервер», " +
      "затем повторите проверку и настройку службы.","SSH — диагностика",
      MessageBoxButtons.OK,MessageBoxIcon.Information);return;
   }
   if(MessageBox.Show("Исправить локальный SSH-сервер?\n\n"+
      "Windows запросит подтверждение UAC. Скрипт проверит службу sshd, " +
      "запустит её и настроит автозапуск. При отсутствии разрешающего правила " +
      "создаст отдельное входящее правило TCP/22 ТОЛЬКО для частной/доменной локальной сети.\n\n"+
      "Публичный доступ из интернета не открывается. Другие правила, VPN, " +
      "текущий SSH-туннель МОСТ и пользовательские сеансы не изменяются.\n\nПродолжить?",
      "Настройка локального SSH",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
      MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
   sshHealthBusy=true;UpdateSshState();
   try{
    int code=await SshMaintenance.RepairAsync();
    if(code!=0){Status("Проверка/настройка SSH завершилась с ошибкой (код "+code+").");return;}
    Status("Настройка SSH завершена; проверяем службу и входящее правило.");
   }catch(System.ComponentModel.Win32Exception ex){
    Status(ex.NativeErrorCode==1223?"UAC отменён, настройки не изменены.":"UAC/SSH: "+ex.Message);
   }catch(Exception ex){Status("Не удалось настроить SSH: "+ex.Message);}
   finally{sshHealthBusy=false;UpdateSshState();}
   await RefreshSshHealthAsync(false);
  }
  async Task<bool> EnsureOpenSshClientAsync(){
   if(File.Exists(Ssh))return true;
   Status("OpenSSH Client не найден. Коннектор предложит установку.");
   if(!await InstallOpenSshAsync(SshComponent.Client))return false;
   return File.Exists(Ssh);
  }
  Uri EnrollmentEndpoint {get{return GatewayEndpoints.Stored(enrollmentApi,host.Text.Trim());}}
  void UpdateGatewayMenu(){
   if(gatewayMenu==null)return;
   foreach(ToolStripMenuItem item in gatewayMenu.DropDownItems)item.Checked=String.Equals(item.Tag as string,gatewayMode,StringComparison.Ordinal);
  }
  void SetGatewayMode(string value){
   if(!AuthorizeProtectedAction(ResidentAction.ChangeGateway))return;
   if(running||enrolling||revoking||revocationPending||File.Exists(Path.Combine(root,"approval-ticket"))||(!String.IsNullOrWhiteSpace(slot.Text)&&File.Exists(Known))){
    Status("Сначала заверши разрешение и дождись подтверждённого отзыва на текущем Gate.");return;
   }
   if(value!="auto"&&value!="brdg1"&&value!="brdg2"&&value!="brdg3")return;
   gatewayMode=value;
   enrollmentApi=GatewayEndpoints.ForMode(value);
   SaveSettings();UpdateGatewayMenu();
   Status("Шлюз МОСТ: "+(value=="auto"?"автоматически BRDG1 → BRDG2 → BRDG3":value.ToUpperInvariant()));
  }
  void LoadSettings(){
   device.Text=Environment.MachineName;host.Text="";port.Text="22471";slot.Text="";known.Text=Known;ttl.Value=60;
   gatewayMode="auto";enrollmentApi=null;
   if(File.Exists(Config)){foreach(string line in File.ReadAllLines(Config,Encoding.UTF8)){
    int i=line.IndexOf('=');if(i<1)continue;string name=line.Substring(0,i),value=line.Substring(i+1);
    if(name=="device")device.Text=value;if(name=="host")host.Text=value;if(name=="port")port.Text=value;if(name=="slot")slot.Text=value;
    if(name=="gateway_mode"&&(value=="auto"||value=="brdg1"||value=="brdg2"||value=="brdg3"||value=="gr2"))gatewayMode=value;
    if(name=="enrollment_api")enrollmentApi=value;
    int n;if(name=="ttl"&&int.TryParse(value,out n))ttl.Value=Math.Max(5,Math.Min(1440,n));
   }}
   // Pre-GR versions wrote no broker URL. A pending old ticket belongs to DE2.
   if(String.IsNullOrWhiteSpace(enrollmentApi)&&File.Exists(Path.Combine(root,"approval-ticket"))&&String.IsNullOrWhiteSpace(host.Text))enrollmentApi=GatewayEndpoints.Legacy;
   bool migrate=GatewayMigration.ShouldMigrate(gatewayMode,enrollmentApi,host.Text.Trim(),
     File.Exists(Path.Combine(root,"approval-ticket")),File.Exists(Known),
     File.Exists(Path.Combine(root,"approved-bridge.cfg")));
   if(migrate){
    gatewayMode="auto";enrollmentApi=GatewayEndpoints.Bridge1;
    host.Text="";slot.Text="";port.Text="22471";
   }
   enrollmentApi=GatewayEndpoints.Stored(enrollmentApi,host.Text.Trim()).AbsoluteUri;
   if(migrate){
    try{
     string backup=Config+".before-brdg-"+DateTime.UtcNow.ToString("yyyyMMddTHHmmssfff")+"Z";
     File.Copy(Config,backup,false);
     SaveSettings();
     LogAction("Настройки GR2 без активного разрешения переведены на BRDG1/2/3; предыдущая конфигурация сохранена.");
    }catch(Exception ex){Status("Не удалось сохранить новый маршрут BRDG: "+ex.Message);}
   }
   UpdateGatewayMenu();
   Status("Нажми «Подключить Гермеса» для запроса доступа. Шлюз: "+gatewayMode.ToUpperInvariant()+".");
  }
  void SaveSettingsFromUser(){
   if(!AuthorizeProtectedAction(ResidentAction.EditRegistration))return;
   if(running||enrolling||revoking||revocationPending||
     File.Exists(Path.Combine(root,"approval-ticket"))||
     (!String.IsNullOrWhiteSpace(slot.Text)&&File.Exists(Known))){
    Status("Нельзя менять сервер или устройство при действующем разрешении. Сначала отключи и дождись отзыва.");
    return;
   }
   SaveSettings();
  }
  void SaveSettings(){
   if(!Valid(false))return;
   string result="device="+device.Text.Trim()+"\nhost="+host.Text.Trim()+"\nport="+port.Text.Trim()+"\nslot="+slot.Text.Trim()+"\nttl="+ttl.Value+"\ngateway_mode="+gatewayMode+"\nenrollment_api="+EnrollmentEndpoint.AbsoluteUri+"\n";
   File.WriteAllText(Config,result,Encoding.UTF8);Status("Настройки сохранены.");
  }
  bool Valid(bool strict){
   string safe="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_";
   Func<string,bool> ok=s=>s.Length>0&&s.Length<128&&s.All(c=>safe.IndexOf(c)>=0);
   int p,r;if(!ok(device.Text.Trim())){Error("Некорректное имя устройства");return false;}
   if(strict||host.Text.Trim().Length>0)if(!ok(host.Text.Trim())){Error("Некорректный домен");return false;}
   if(!int.TryParse(port.Text,out p)||p<1||p>65535){Error("Некорректный SSH-порт");return false;}
   if(strict||slot.Text.Trim().Length>0)if(!int.TryParse(slot.Text,out r)||r<1024||r>65535){Error("Некорректный обратный порт");return false;}
   return true;
  }
  void ImportProvision(){
   if(!AuthorizeProtectedAction(ResidentAction.ImportRegistration))return;
   if(running||enrolling||revoking||revocationPending||
     File.Exists(Path.Combine(root,"approval-ticket"))||File.Exists(Known)){
    Status("Импорт нового сервера возможен только после завершения и отзыва предыдущего разрешения.");return;
   }
   using(var dlg=new OpenFileDialog()){
    dlg.Filter="Hermes Bridge registration (*.bridge)|*.bridge|All files (*.*)|*.*";
    if(dlg.ShowDialog()!=DialogResult.OK)return;
    var rows=File.ReadAllLines(dlg.FileName,Encoding.UTF8);
    var values=new System.Collections.Generic.Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
    foreach(string row in rows){int i=row.IndexOf('=');if(i<1)continue;values[row.Substring(0,i).Trim()]=row.Substring(i+1).Trim();}
    string h,p,r,k;
    if(!values.TryGetValue("host",out h)||!values.TryGetValue("port",out p)||!values.TryGetValue("slot",out r)||!values.TryGetValue("hostkey",out k)){Error("Неполный файл регистрации");return;}
    if(k.IndexOf('\n')>=0||k.IndexOf('\r')>=0 || !k.StartsWith("ssh-ed25519 ")){Error("Неверный SSH host key");return;}
    host.Text=h;port.Text=p;slot.Text=r;
    if(!Valid(true))return;
    File.WriteAllText(Known,"["+h+"]:"+p+" "+k+Environment.NewLine,Encoding.ASCII);
    SaveSettings();Status("Регистрация импортирована. Проверь достоверность источника файла.");
   }
  }
  void Error(string message){MessageBox.Show(message,"Гермес Мост",MessageBoxButtons.OK,MessageBoxIcon.Warning);}
  bool EnsureKey(){
   if(File.Exists(Key))return true;
   string keygen=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"OpenSSH","ssh-keygen.exe");
   if(!File.Exists(keygen)){Error("Требуется OpenSSH Client в Windows.");return false;}
   var psi=new ProcessStartInfo(keygen,"-q -t ed25519 -N \"\" -f \""+Key+"\"");psi.UseShellExecute=false;psi.CreateNoWindow=true;
   using(Process p=Process.Start(psi)){p.WaitForExit(15000);if(!p.HasExited){p.Kill();Error("Генерация ключа превысила 15 секунд");return false;}if(p.ExitCode!=0){Error("Не удалось создать ключ устройства");return false;}}
   return File.Exists(Key)&&File.Exists(Key+".pub");
  }
  async Task ConnectFromUserAsync(){
   if(!AuthorizeProtectedAction(ResidentAction.RequestNewEnrollment))return;
   await StartOrEnrollAsync();
  }
  async Task StartOrEnrollAsync(){
   if(running||enrolling||revoking||revocationPending)return;
   if(!await EnsureOpenSshClientAsync())return;
   if(!EnsureKey())return;
   if(!String.IsNullOrWhiteSpace(slot.Text)&&File.Exists(Known)&&File.Exists(Path.Combine(root,"approval-ticket"))){
    try{
     EnrollmentResult a=await EnrollmentClient.PollAsync(EnrollmentEndpoint,TicketStore.Read(Path.Combine(root,"approval-ticket")));
     if(a.status=="approved"&&EnrollmentClient.Valid(a.config)&&a.config.slot.ToString()==slot.Text.Trim()&&a.config.host==host.Text.Trim()){
      await StartBridgeAsync();return;
     }
     if(a.status=="revoked"||a.status=="expired"||a.status=="denied"){
      Status("Gate подтвердил завершение предыдущего разрешения.");ClearLocalApproval();
     }else{Status("Прежнее разрешение ещё не закрыто на Gate: "+a.status);return;}
    }catch(Exception ex){Status("Невозможно проверить ранее выданное разрешение: "+ex.Message);return;}
   }
   if(!File.Exists(Path.Combine(root,"approval-ticket"))&&!String.IsNullOrWhiteSpace(slot.Text)&&File.Exists(Known)){
    Status("Старое разрешение не имеет билета отзыва. Нужен операторский отзыв на исходном Gate.");return;
   }
   bool resumePending=File.Exists(Path.Combine(root,"approval-ticket"));
   enrolling=true;cancelEnrollment=false;int generation=++enrollmentGeneration;Status(resumePending?"Восстанавливаем прежнюю заявку МОСТ…":"Проверяем BRDG1, BRDG2 и BRDG3…");
   try{
    Uri endpoint=resumePending?EnrollmentEndpoint:await GatewayEndpoints.ChooseAsync(gatewayMode);
    if(!resumePending){enrollmentApi=endpoint.AbsoluteUri;SaveSettings();}
    Status((resumePending?"Проверяем прежнюю заявку через ":"Отправляем заявку через ")+endpoint.Host+"…");
    while(!cancelEnrollment&&generation==enrollmentGeneration){
     EnrollmentTicket ticket=resumePending?new EnrollmentTicket{ticket=TicketStore.Read(Path.Combine(root,"approval-ticket")),code=""}:null;
     resumePending=false;
     while(ticket==null&&!cancelEnrollment&&generation==enrollmentGeneration){
     bool retry=false;
     try{ticket=await EnrollmentClient.SubmitAsync(endpoint,device.Text.Trim(),File.ReadAllText(Key+".pub").Trim(),preferences.Mode==ConnectorMode.Resident,preferences.Mode==ConnectorMode.Support&&autoDisconnect.Checked?(int)ttl.Value*60:0);}
     catch(WebException ex){
      var response=ex.Response as HttpWebResponse;
      bool transient=response!=null&&(response.StatusCode==HttpStatusCode.ServiceUnavailable||(int)response.StatusCode==429||response.StatusCode==HttpStatusCode.BadGateway||response.StatusCode==HttpStatusCode.GatewayTimeout);
      transient=transient||ex.Status==WebExceptionStatus.Timeout||ex.Status==WebExceptionStatus.ConnectFailure||ex.Status==WebExceptionStatus.NameResolutionFailure;
      if(!transient)throw;
      Status("МОСТ: сервер занят или недоступен. Повторяем запрос без нового нажатия…");
      retry=true;
     }
     if(retry)await Task.Delay(35000);
    }
    if(generation!=enrollmentGeneration||cancelEnrollment||ticket==null)return;
    TicketStore.Write(Path.Combine(root,"approval-ticket"),ticket.ticket);
    // Recover the operator's four-character code after a restart. No code
    // is ever persisted in plaintext; the persisted code is DPAPI user-bound.
    string codePath=Path.Combine(root,"pending-code");
    if(!String.IsNullOrWhiteSpace(ticket.code))PendingCodeStore.Write(codePath,ticket.code);
    else ticket.code=PendingCodeStore.Read(codePath);
    if(queuedMode.HasValue&&queuedMode.Value!=preferences.Mode&&IsHandleCreated){
     ConnectorMode desired=queuedMode.Value;
     queuedMode=null;
     BeginInvoke(new Action(()=>SwitchMode(desired)));
    }
    activeMostCode=ticket.code;
    if(String.IsNullOrWhiteSpace(ticket.code))Status("Прежняя заявка ещё ожидает решения на "+endpoint.Host+". Используй ранее выданный код.");
    else Status("Код МОСТ: "+ticket.code+" · Назови его при подтверждении.");
    // Reuse the same request and code until approval/rejection/expiry. Transient HTTP
    // errors must NEVER create another registration or discard this ticket.
    while(!cancelEnrollment&&generation==enrollmentGeneration){
     await Task.Delay(5000); // Poll quota is separate from POST submissions (60 requests/min/IP).
     if(cancelEnrollment||generation!=enrollmentGeneration)return;
     EnrollmentResult answer;
     try{answer=await EnrollmentClient.PollAsync(endpoint,ticket.ticket);}
     catch(WebException ex){
      var response=ex.Response as HttpWebResponse;
      if(response!=null&&(response.StatusCode==HttpStatusCode.ServiceUnavailable||(int)response.StatusCode==429||response.StatusCode==HttpStatusCode.BadGateway||response.StatusCode==HttpStatusCode.GatewayTimeout)){
       Status("Код МОСТ: "+ticket.code+" · Сервер временно занят, повторяем проверку…");continue;
      }
      if(ex.Status==WebExceptionStatus.Timeout||ex.Status==WebExceptionStatus.ConnectFailure||ex.Status==WebExceptionStatus.NameResolutionFailure){
       Status("Код МОСТ: "+ticket.code+" · Нет связи, ожидаем восстановления…");continue;
      }
      throw;
     }
     if(generation!=enrollmentGeneration||cancelEnrollment)return;
     if(answer.status=="pending"&&String.IsNullOrWhiteSpace(ticket.code)&&
       !String.IsNullOrWhiteSpace(answer.code)){
      // Optional, backwards-compatible field: an older Gate may return only
      // status, in which case stay pending without inventing a code.
      try{PendingCodeStore.Write(codePath,answer.code);ticket.code=answer.code;
       activeMostCode=ticket.code;Status("Код МОСТ восстановлен: "+ticket.code+" · Ожидается одобрение.");}
      catch(Exception ex){Status("Не удалось восстановить код заявки: "+ex.Message);}
     }
     if(answer.status=="approved"){
      EnrollmentClient.SaveApproved(answer.config,root);
      PendingCodeStore.Clear(Path.Combine(root,"pending-code"));
      TicketStore.Write(Path.Combine(root,"approval-ticket"),ticket.ticket);
      host.Text=answer.config.host;port.Text=answer.config.port.ToString();slot.Text=answer.config.slot.ToString();
      SaveSettings();enrolling=false;
      if(!cancelEnrollment)await StartBridgeAsync();return;
     }
     if(EnrollmentClient.ShouldRenewPending(answer.status)){
      // A new code is needed only after a confirmed expiry, never after a
      // transient 429/503 or network error; keep the same device SSH key.
      Status("Код "+ticket.code+" истёк. Получаем новую заявку автоматически…");
      PendingCodeStore.Clear(Path.Combine(root,"pending-code"));
      ticket=null;
      break;
     }
     if(answer.status=="denied"||answer.status=="revoked"){
      // Gate has definitively terminated the ticket; remove local bearer and
      // its displayed code. A second operator request must be deliberate.
      ClearLocalApproval();
      throw new InvalidOperationException("Заявка завершена сервером: "+answer.status+". Новая заявка требует ручного запуска.");
     }
    } // End this ticket's polling; expired tickets start a new submission.
    if(ticket!=null)break;
   } // End automatic expiry-recovery loop.
   }catch(Exception ex){if(generation==enrollmentGeneration&&!cancelEnrollment){enrolling=false;Status("Регистрация недоступна: "+ex.Message);}}
   finally{if(generation==enrollmentGeneration){enrolling=false;if(cancelEnrollment)Status("Запрос отменён.");}}
  }
  async Task StartBridgeAsync(){
   if(running)return;
   // Do not require or contact Windows OpenSSH Server. Execution stays
   // in the user logon token of THIS process.
   if(!await EnsureOpenSshClientAsync())return;
   if(String.IsNullOrWhiteSpace(host.Text)||String.IsNullOrWhiteSpace(slot.Text)||!File.Exists(Known)){
    if(EnsureKey()){
     MessageBox.Show("Этот компьютер ещё не зарегистрирован в Hermes Gate.\n\nКлюч устройства создан локально. Нажми «Скопировать ключ» в разделе регистрации и передай только публичный ключ оператору. До подтверждения сервером удалённый доступ не открывается.","Регистрация Hermes Connector",MessageBoxButtons.OK,MessageBoxIcon.Information);
     if(!advanced.Visible)setup.PerformClick();
    }
    return;
   }
   if(!Valid(true))return;
   if(!File.Exists(Ssh)){Error("OpenSSH Client не найден. Нажми установку SSH Client в окне коннектора.");return;}
   if(!File.Exists(Known)){Error("Нет проверенного known_hosts. Его выдаёт оператор после регистрации устройства.");return;}
   if(!EnsureKey())return;
   SaveSettings();
   try{
    if(userAgent==null)userAgent=new UserSessionAgent(TicketStore.Read(Path.Combine(root,"approval-ticket")),message=>{
     try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(()=>LogAction(message)));}catch(ObjectDisposedException){}
    });
   }catch(Exception ex){Status("Не удалось запустить агент текущего пользователя: "+ex.Message);return;}
   sessionStarted=DateTime.UtcNow;UpdateDeadline();running=true;retryAt=DateTime.UtcNow.AddSeconds(10);Launch();
  }
  void Launch(){
   if(!running||DateTime.UtcNow>=deadline)return;
   int serverPort=int.Parse(port.Text),remote=int.Parse(slot.Text);
   if(userAgent==null){StopBridge();Status("Агент текущего пользователя остановлен, канал закрыт.");return;}
   string args="-v -N -T -p "+serverPort+" -R 127.0.0.1:"+remote+":127.0.0.1:"+userAgent.Port+" -i \""+Key+"\" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=\""+Known+"\" "+SshTransportOptions.Flags+" hermes-bridge@"+host.Text.Trim();
   try{
    if(tunnel!=null){try{tunnel.Dispose();}catch{}tunnel=null;}
    forwardConfirmed=false;lastTunnelFailure="";
    ProcessStartInfo p=new ProcessStartInfo(Ssh,args);p.UseShellExecute=false;p.CreateNoWindow=true;p.RedirectStandardError=true;
    Process process=new Process();process.StartInfo=p;
    process.ErrorDataReceived+=(sender,e)=>{
     if(e.Data==null)return;
     bool isReady=SshEvents.ForwardReady(e.Data);
     string failure=SshEvents.HumanFailure(e.Data);
     if(!isReady&&failure==null)return;
     try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(()=>{
      if(!running||tunnel!=process)return;
      if(isReady){forwardConfirmed=true;reconnect.Connected();Status("Туннель открыт к агенту пользователя "+(userAgent==null?"неизвестно":userAgent.UserName)+". Авторизованное исполнение проверяется отдельно.");}
      if(failure!=null){lastTunnelFailure=failure;Status(failure);}
     }));}catch(ObjectDisposedException){}
    };
    process.Start();tunnel=process;process.BeginErrorReadLine();Status("Ожидаем подтверждение канала от сервера…");
   }catch(Exception ex){Status("Ошибка подключения: "+ex.Message);}
  }
  DateTime retryAt=DateTime.MinValue; readonly ReconnectPolicy reconnect=new ReconnectPolicy();
  async Task TickAsync(){
   if(!running)return;
   if(userAgent==null){StopBridge();Status("Агент пользователя не запущен — доступ закрыт.");return;}
   if(!leaseCheckBusy&&DateTime.UtcNow>=nextLeaseCheck){
    leaseCheckBusy=true;nextLeaseCheck=DateTime.UtcNow.AddSeconds(15);
    try{
     string f=Path.Combine(root,"approval-ticket");
     if(File.Exists(f)){
      EnrollmentResult a=await EnrollmentClient.PollAsync(EnrollmentEndpoint,TicketStore.Read(f));
      if(running&&a.status=="revoking"){
       // Keep the ticket for retry until Gate verifies the reverse session is gone.
       await DisconnectAsync();
       return;
      }
      if(running&&a.status!="approved"){
       StopBridge();revocationPending=false;ClearLocalApproval();
       Status("Gate прекратил разрешение ("+a.status+"). Канал закрыт; новый доступ требует МОСТ.");return;
      }
     }
    }catch(WebException){/* transient HTTPS failure: SSH keepalive independently detects the tunnel */}
    catch(Exception ex){Status("Проверка разрешения Gate: "+ex.Message);}
    finally{leaseCheckBusy=false;}
   }
   if(DateTime.UtcNow>=deadline){await DisconnectAsync();Status("Время сессии истекло; проверяем отзыв разрешения на Gate.");return;}
   if(tunnel!=null&&!tunnel.HasExited)return;
   if(tunnel!=null){forwardConfirmed=false;Status(lastTunnelFailure.Length>0?lastTunnelFailure+" Повторное подключение…":"SSH-канал прерван. Повторное подключение…");}
   if(DateTime.UtcNow<retryAt)return;
   retryAt=DateTime.UtcNow.Add(reconnect.FailedDelay());Launch();
  }
  async Task<bool> EnsureRevokedAsync(){
   if(running||enrolling||revocationPending||File.Exists(Path.Combine(root,"approval-ticket"))){
    await DisconnectAsync();
    if(revocationPending)return false;
   }
   // Legacy approvals cannot safely be treated as revoked without a ticket.
   if(!String.IsNullOrWhiteSpace(slot.Text)&&!File.Exists(Path.Combine(root,"approval-ticket"))){
    Status("Старое разрешение нельзя отозвать автоматически. Требуется операторский отзыв МОСТ.");
    return false;
   }
   return true;
  }
  async Task ExitWithRevokeAsync(){
   if(quitting||revoking)return;
   if(!await EnsureRevokedAsync()){
    if(MessageBox.Show("Локальный туннель остановлен, но Gate не подтвердил отзыв.\n\n"+
       "Можно закрыть программу локально, сохранив старую заявку и ключ для повторного отзыва. " +
       "Это НЕ означает прекращения серверных разрешений.\n\nЗакрыть локально?",
       "Ожидается отзыв МОСТ",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
   }
   StopBridge();quitting=true;Close();
  }
  async Task DisconnectAsync(){
   // Stop the transport immediately, then revoke this session on Gate before allowing a new registration.
   if(revoking)return;revoking=true;
   StopBridge();
   string ticketFile=Path.Combine(root,"approval-ticket");
   revocationPending=File.Exists(ticketFile);
   if(!File.Exists(ticketFile)){
    Status("Туннель закрыт. У прежней регистрации нет сохранённого билета; серверное разрешение может оставаться активным. Обратись к оператору МОСТ для отзыва.");revoking=false;return;
   }
   try{
    string ticket=TicketStore.Read(ticketFile).Trim();
    if(!await EnrollmentClient.RevokeAsync(EnrollmentEndpoint,ticket))throw new InvalidOperationException("Gate не подтвердил отзыв");
    ClearLocalApproval();revocationPending=false;Status("Отключено. Gate отозвал разрешение; новое подключение потребует подтверждения.");
   }catch(Exception ex){Status("Туннель закрыт, но отзыв на Gate не подтверждён: "+ex.Message+". Повтори «Отключить» после восстановления связи.");}
   finally{revoking=false;Status(revocationPending?"Отключено локально. Отзыв разрешения на Gate не завершён — нажми «Отключить» ещё раз.":"Доступ закрыт.");}
  }
  void ClearLocalApproval(){
   foreach(string f in new[]{"approval-ticket","approved-bridge.cfg","known_hosts","pending-code"}){try{string p=Path.Combine(root,f);if(File.Exists(p))File.Delete(p);}catch{}}
   host.Text="";slot.Text="";port.Text="22471";activeMostCode="";
  }
  void StopBridge(){
   cancelEnrollment=true;enrollmentGeneration++;enrolling=false;running=false;activeMostCode="";queuedMode=null;forwardConfirmed=false;lastTunnelFailure="";
   if(tunnel!=null){try{if(!tunnel.HasExited)tunnel.Kill();tunnel.Dispose();}catch{}tunnel=null;}
   if(userAgent!=null){try{userAgent.Dispose();}catch{}userAgent=null;}
   Status("Остановлено. Туннель и агент текущего пользователя завершены.");
  }
 }
}
