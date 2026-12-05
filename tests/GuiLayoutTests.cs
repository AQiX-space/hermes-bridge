using System;
using System.Drawing;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;
using HermesBridge;

// A real WinForms control-tree smoke, never calls Show() and never opens a
// network connection. Runs in an ephemeral Windows CI user account.
class GuiLayoutTests {
 static T Field<T>(object instance,string name) where T:class {
  var info=instance.GetType().GetField(name,BindingFlags.Instance|BindingFlags.NonPublic);
  if(info==null)throw new Exception("Missing UI field: "+name);
  var value=info.GetValue(instance) as T;
  if(value==null)throw new Exception("Uninitialized UI field: "+name);
  return value;
 }
 static void Check(bool state,string text){if(!state)throw new Exception(text);}
 [STAThread] static int Main(){
  try{
   Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
   using(var form=new BridgeForm()) {
    var main=Field<Panel>(form,"mainContent");
    var drawer=Field<Panel>(form,"journalPanel");
    var toggle=Field<Button>(form,"logToggle");
    var client=Field<Button>(form,"installSsh");
    var server=Field<Button>(form,"sshServerInstall");
    var repair=Field<Button>(form,"sshRepair");
    var uninstall=Field<Button>(form,"uninstall");
    var setup=Field<Button>(form,"setup");
    var log=Field<TextBox>(form,"actionLog");
    var support=Field<Button>(form,"modeSupport");
    var resident=Field<Button>(form,"modeResident");
    var state=Field<Label>(form,"state");
    var card=state.Parent as Panel;
    var start=Field<Button>(form,"start");
    var stop=Field<Button>(form,"stop");
    Check(main.Dock==DockStyle.Fill&&main.AutoScroll,"Main controls are not scrollable");
    Check(drawer.Dock==DockStyle.Right&&toggle.Dock==DockStyle.Bottom,"Journal not docked at right side");
    Check(toggle.Text.StartsWith("Показать журнал"),"Journal not collapsed at startup");
    Check(client.Parent==main&&server.Parent==main&&repair.Parent==main,"SSH maintenance buttons missing");
    Check(client.Top==server.Top&&client.Top==repair.Top,"SSH actions not in same row");
    Check(client.Right<=server.Left&&server.Right<=repair.Left,"SSH controls overlap");
    Check(support.Parent==main&&resident.Parent==main,"Resident choice not available on first screen");
    Check(support.Right<=resident.Left&&support.Top==resident.Top,"Mode controls overlap");
    Check(card.Bottom<support.Top&&support.Bottom<start.Top,"Status, mode selection and connect button overlap");
    Check(start.Bounds==stop.Bounds,"Connect and cancel actions occupy different locations");
    var advanced=Field<Panel>(form,"advanced");
    Check(uninstall.Parent==advanced,"Destructive uninstall not inside advanced settings");
    var save=Field<Button>(form,"save");var reload=Field<Button>(form,"reload");
    Check(save.Bottom<uninstall.Top&&reload.Bottom<uninstall.Top,"Advanced save or reload overlaps uninstall");
    Check(setup.Bottom<main.AutoScrollMinSize.Height,"Bottom settings toggle would be clipped without scroll");
    Check(setup.Text.StartsWith("Дополнительные"),"Advanced settings hidden without toggle");
    Check(log.Parent==drawer,"Journal is not in side panel");
    var method=form.GetType().GetMethod("SetLogExpanded",BindingFlags.Instance|BindingFlags.NonPublic);
    int oldWidth=form.Width;
    method.Invoke(form,new object[]{true,false});
    Check(drawer.Width>=320,"Journal didn't allocate a usable width on right");
    Check((bool)form.GetType().GetField("journalDrawerOpen",BindingFlags.Instance|BindingFlags.NonPublic).GetValue(form),"Journal state not opened independently of hidden WinForms parent");
    Check(form.Width>=oldWidth,"Opening journal unexpectedly narrowed app");
    Check(toggle.Text.StartsWith("Скрыть журнал"),"Journal cannot be closed");
    method.Invoke(form,new object[]{false,false});
    Check(!(bool)form.GetType().GetField("journalDrawerOpen",BindingFlags.Instance|BindingFlags.NonPublic).GetValue(form)&&toggle.Text.StartsWith("Показать журнал"),"Journal cannot collapse");
    form.ClientSize=new Size(620,520);
    Check(main.AutoScrollMinSize.Height>main.Height,"Small desktop has no scrolling escape for footer");
    Check(repair.Right<=main.AutoScrollMinSize.Width,"SSH actions exceed narrow content viewport");
    Check(support.Bottom<main.AutoScrollMinSize.Height,"Mode controls clipped at small screen");
    Console.WriteLine("PASS: WinForms right journal drawer, first-launch resident mode, aligned settings and scrollable footer");
   }
   return 0;
  }catch(Exception e){Console.Error.WriteLine(e);return 1;}
 }
}
