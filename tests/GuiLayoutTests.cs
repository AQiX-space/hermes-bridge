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
    Check(main.Dock==DockStyle.Fill&&main.AutoScroll,"Main controls are not scrollable");
    Check(drawer.Dock==DockStyle.Bottom&&toggle.Dock==DockStyle.Bottom,"Journal not docked at bottom");
    Check(toggle.Text.StartsWith("Показать журнал"),"Journal not collapsed at startup");
    Check(client.Parent==main&&server.Parent==main&&repair.Parent==main,"SSH maintenance buttons missing");
    Check(client.Top==server.Top&&client.Top==repair.Top,"SSH actions not in same row");
    Check(client.Right<=server.Left&&server.Right<=repair.Left,"SSH controls overlap");
    var advanced=Field<Panel>(form,"advanced");
    Check(uninstall.Parent==advanced,"Destructive uninstall not inside advanced settings");
    Check(setup.Bottom<main.AutoScrollMinSize.Height,"Bottom settings toggle would be clipped without scroll");
    Check(setup.Text.StartsWith("Дополнительные"),"Advanced settings hidden without toggle");
    Check(log.Parent==drawer,"Journal is on right instead of bottom");
    int oldWidth=form.Width;
    var method=form.GetType().GetMethod("SetLogExpanded",BindingFlags.Instance|BindingFlags.NonPublic);
    method.Invoke(form,new object[]{true,false});
    Check(form.Width==oldWidth,"Opening journal expanded application sideways");
    Check(toggle.Text.StartsWith("Скрыть журнал"),"Journal cannot be closed");
    method.Invoke(form,new object[]{false,false});
    Check(toggle.Text.StartsWith("Показать журнал"),"Journal cannot collapse");
    form.ClientSize=new Size(620,520);
    Check(main.AutoScrollMinSize.Height>main.Height,"Small desktop has no scrolling escape for footer");
    Check(repair.Right<=main.AutoScrollMinSize.Width+main.ClientSize.Width || repair.Right<=main.ClientSize.Width,
      "SSH actions exceed narrow content viewport");
    Console.WriteLine("PASS: WinForms bottom journal drawer, default collapsed, three SSH buttons and scrollable footer");
   }
   return 0;
  }catch(Exception e){Console.Error.WriteLine(e);return 1;}
 }
}
