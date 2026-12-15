using System.Text;
using System.Text.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;

static class Program {
    [STAThread] static int Main(string[] args){
        ApplicationConfiguration.Initialize();
        if(args is ["--test"])return Checks.Run().GetAwaiter().GetResult();
        try{
            using var window=new Desk(args is ["--smoke"]);
            Application.Run(window);
            return 0;
        }catch(Exception e){MessageBox.Show(e.Message);return 1;}
    }
}
sealed class Desk:Form {
    readonly Engine engine=new();
    ChromeCapture? capture;
    readonly Label chromeInfo=Caption("Separate test profile");
    async void Launch(){
        if(capture!=null){capture.Stop();return;}
        tabs.SelectedIndex=0;archive=null;filter.Clear();RefreshRows();
        var current=capture=new ChromeCapture(engine);
        try{await Task.Run(()=>current.Run());}
        catch(Exception ex){if(!IsDisposed)MessageBox.Show(ex.Message,"Chrome capture");}
        finally{capture=null;if(!IsDisposed)chromeInfo.Text="Chrome closed";}
    }
    readonly TabControl tabs=new(){Dock=DockStyle.Fill};
    readonly ListView list=new(){View=View.Details,FullRowSelect=true,HideSelection=false,Dock=DockStyle.Fill,MultiSelect=false,BorderStyle=BorderStyle.None};
    readonly TextBox filter=Box("",275),target=Box("",230),body=Editor(),route=Box("/items",240),field=Box("items",160),report=Editor(true);
    readonly ComboBox method=SelectOf("GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS");
    readonly Label info=Caption("Starting…");
    readonly System.Windows.Forms.Timer tick=new(){Interval=250};
    readonly ListBox rules=new(){Dock=DockStyle.Top,Height=130};
    readonly TextBox sent=Editor(true),received=Editor(true);
    Exchange[] baseline=[],last=[];
    Exchange[]? archive;
    bool busy;
    static TextBox Box(string v,int w)=>new(){Text=v,Width=w};
    static TextBox Editor(bool read=false)=>new(){Multiline=true,Dock=DockStyle.Fill,ScrollBars=ScrollBars.Both,WordWrap=false,
        Font=new Font("Consolas",10),ReadOnly=read,BackColor=Color.FromArgb(245,248,251),BorderStyle=BorderStyle.None,MaxLength=4194304};
    static Label Caption(string text)=>new(){Text=text,AutoSize=true,Margin=new Padding(6,8,6,4)};
    static ComboBox SelectOf(params string[] values){
        var c=new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList,Width=115};
        c.Items.AddRange(values);c.SelectedIndex=0;return c;
    }
    static FlowLayoutPanel Bar(params Control[] controls){
        var p=new FlowLayoutPanel{Dock=DockStyle.Top,AutoSize=true,Padding=new Padding(5),WrapContents=true};
        p.Controls.AddRange(controls);return p;
    }
    static Button Btn(string text,Action action){
        var b=new Button{Text=text,AutoSize=true,FlatStyle=FlatStyle.Flat,BackColor=Color.FromArgb(12,94,96),ForeColor=Color.White,Padding=new Padding(5,2,5,2)};
        b.FlatAppearance.BorderSize=0;
        b.Click+=(_,_)=>{try{action();}catch(Exception ex){MessageBox.Show(ex.Message,"FlowLens");}};return b;
    }
    static TabPage Page(TabControl tab,string name,params Control[] controls){
        var p=new TabPage(name){Padding=new Padding(8),BackColor=Color.White};p.Controls.AddRange(controls);tab.TabPages.Add(p);return p;
    }
    static void FileAction(bool save,string formats,Action<string> run){
        using FileDialog dlg=save?new SaveFileDialog():new OpenFileDialog();
        dlg.Filter=formats;if(dlg.ShowDialog()==DialogResult.OK)run(dlg.FileName);
    }
    Exchange[] Rows()=>archive??engine.Snapshot();
    const string Files="FlowLens JSON|*.json|HTTP Archive|*.har";
    public Desk(bool smoke=false){
        Text="FlowLens   /   Local traffic inspector";Font=new Font("Segoe UI",10);
        ClientSize=new Size(1280,790);MinimumSize=new Size(920,650);StartPosition=FormStartPosition.CenterScreen;
        var top=Bar(Caption("FLOWLENS   /   Local API"),target,Btn("Apply",()=>{engine.Configure(target.Text.Trim());archive=null;RefreshRows();}),
            Btn("Save public PEM",()=>FileAction(true,"PEM certificate|*.pem",p=>File.WriteAllText(p,engine.Cert.ExportCertificatePem()))),info);
        top.BackColor=Color.FromArgb(21,39,55);top.ForeColor=Color.White;target.ForeColor=Color.Black;
        target.PlaceholderText="Blank for demo";
        Controls.Add(tabs);Controls.Add(top);
        var split=new SplitContainer{Dock=DockStyle.Fill,Width=1200,SplitterDistance=695,SplitterWidth=6};
        foreach(var (name,w) in new[]{("Time",85),("Method",85),("Host / path",245),("Code",60),("ms",60),("Bytes",70),("Source",125)})list.Columns.Add(name,w);
        split.Panel1.Controls.Add(list);
        var detail=new TabControl{Dock=DockStyle.Fill};Page(detail,"Response",received);Page(detail,"Request",sent);
        split.Panel2.Controls.Add(detail);
        filter.PlaceholderText="POST status:200 ms:50 /items";
        filter.TextChanged+=(_,_)=>RefreshRows();
        list.SelectedIndexChanged+=(_,_)=>{
            if(list.SelectedItems.Count==0)return;
            var e=(Exchange)list.SelectedItems[0].Tag!;
            sent.Text=Describe(e.Method+" "+e.Url,e.Sent,e.Input);
            received.Text=Describe($"{e.Status}   {e.Ms} ms   {e.Bytes} bytes",e.Received,e.Output);
        };
        Page(tabs,"Traffic",split,Bar(Btn("Launch / stop Chrome",Launch),chromeInfo,Caption("Use test sites only. Stop closes this Chrome session. Open DevTools → Network for bodies.")),Bar(filter,Btn("Open",()=>FileAction(false,Files,p=>{archive=Sessions.Read(p);RefreshRows();})),
            Btn("Export",()=>FileAction(true,Files,p=>File.WriteAllText(p,p.EndsWith(".har",StringComparison.OrdinalIgnoreCase)?Sessions.Har(Rows()):JsonSerializer.Serialize(Rows(),Sessions.Pretty)))),
            Btn("Live",()=>{archive=null;RefreshRows();}),Btn("Clear live",()=>{lock(engine.History)engine.History.Clear();archive=null;RefreshRows();}),
            Btn("Copy to composer",()=>{
                if(list.SelectedItems.Count==0)return;
                var e=(Exchange)list.SelectedItems[0].Tag!;
                if(e.Source.StartsWith("Chrome"))throw new Exception("Browser captures are read-only.");
                if(!method.Items.Contains(e.Method))throw new Exception("Choose an HTTP exchange.");
                method.SelectedItem=e.Method;route.Text=new Uri(e.Url).AbsolutePath;body.Text=e.Input;tabs.SelectedIndex=1;
            })));
        var tls=new CheckBox{Text="TLS",AutoSize=true,Checked=true};
        body.Text="{\r\n  \"page\": 1\r\n}";
        Page(tabs,"Composer",body,Bar(method,route,tls,Btn("Send HTTP",()=>Send(false,tls.Checked)),Btn("Send WS text",()=>Send(true,tls.Checked)),
            Caption("Local listener only   ·   JSON body or WebSocket message")));
        var when=SelectOf("Off","Request","Response","Both");var pattern=Box("",200);
        pattern.PlaceholderText="Path contains";
        when.SelectedIndexChanged+=(_,_)=>engine.Pause=when.Text;
        pattern.TextChanged+=(_,_)=>engine.PausePath=pattern.Text;
        var verb=SelectOf("*","GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS");
        var path=Box("/items",180);var status=new NumericUpDown{Minimum=200,Maximum=599,Value=429,Width=80};
        var delay=new NumericUpDown{Maximum=60000,Value=500,Width=95};var mock=Editor();mock.Text="{\"error\":\"Rate limited\"}";
        void UpdateRules(){rules.Items.Clear();rules.Items.AddRange(engine.Rules.Keys.Order().ToArray());}
        void Store(Rule r){
            if(r.Path?.StartsWith('/')!=true || r.Body==null || !verb.Items.Contains(r.Method)||r.Status is <200 or >599 || r.Delay is <0 or >60000)throw new Exception("Invalid rule");
            engine.Rules[r.Method+" "+r.Path]=r;
        }
        rules.SelectedIndexChanged+=(_,_)=>{
            if(rules.SelectedItem is string k && engine.Rules.TryGetValue(k,out var r)){
                verb.SelectedItem=r.Method;path.Text=r.Path;status.Value=r.Status;delay.Value=r.Delay;mock.Text=r.Body;
            }
        };
        Page(tabs,"Rules & breakpoints",mock,rules,
            Bar(verb,path,Caption("Status"),status,Caption("Delay ms"),delay,Btn("Save rule",()=>{
                Store(new(verb.Text,path.Text,(int)status.Value,(int)delay.Value,mock.Text));UpdateRules();}),
                Btn("Remove",()=>{if(rules.SelectedItem is string k)engine.Rules.TryRemove(k,out _);UpdateRules();}),
                Btn("Load rules",()=>FileAction(false,"Rules|*.json",p=>{foreach(var r in JsonSerializer.Deserialize<Rule[]>(File.ReadAllText(p))!)Store(r);UpdateRules();})),
                Btn("Export rules",()=>FileAction(true,"Rules|*.json",p=>File.WriteAllText(p,JsonSerializer.Serialize(engine.Rules.Values,Sessions.Pretty))))),
            Bar(Caption("Pause HTTP"),when,pattern,Caption("90 second timeout   ·   original data resumes automatically")));
        Page(tabs,"Crawler analysis",report,Bar(Caption("JSON field"),field,Btn("Analyze",Analyze),
            Btn("Use current as baseline",()=>{baseline=Rows();Analyze();}),Btn("Load baseline",()=>FileAction(false,Files,p=>{baseline=Sessions.Read(p);Analyze();})),
            Btn("Reset baseline",()=>{baseline=[];Analyze();})));
        tabs.SelectedIndexChanged+=(_,_)=>{if(tabs.SelectedIndex==3)Analyze();};
        Shown+=async(_,_)=>{
            try{await engine.Start();RefreshRows();tick.Start();
                if(smoke){
                    method.SelectedItem="POST";
                    Send(false,true);
                    for(int i=0;i<80 && list.Items.Count==0;i++)await Task.Delay(100);
                    if(list.Items.Count!=1 || !received.Text.Contains("Atlas"))throw new Exception("Composer or inspector failed");
                    foreach(TabPage page in tabs.TabPages){
                        tabs.SelectedTab=page;await Task.Delay(100);
                        if(page.Controls.Cast<Control>().Any(c=>c.Width<=0||c.Height<=0))throw new Exception(page.Text+" layout");
                    }
                    if(!report.Text.Contains("ENDPOINTS"))throw new Exception("Analysis failed");
                    File.WriteAllText("desktop-check.log","PASS  WinForms startup, HTTPS composer, response inspector, four tabs and analysis");
                    Close();
                }
            }
            catch(Exception ex){if(smoke)File.WriteAllText("desktop-check.log",ex.ToString());else MessageBox.Show(ex.Message,"Cannot start listeners");Close();}
        };
        tick.Tick+=(_,_)=>{
            if(capture!=null)chromeInfo.Text=capture.State;
            if(busy)return;
            if(engine.Pending.TryDequeue(out var stop)&& !stop.Result.Task.IsCompleted){
                busy=true;try{Inspect(stop);}finally{busy=false;}
            }
            if(archive==null){var rows=engine.Snapshot();if(!ReferenceEquals(rows.FirstOrDefault(),last.FirstOrDefault())||rows.Length!=last.Length)RefreshRows();}
        };
        FormClosed+=(_,_)=>{capture?.Stop();tick.Stop();Task.Run(async()=>await engine.DisposeAsync()).GetAwaiter().GetResult();};
    }
    static string Describe(string title,object headers,string body)=>string.Join("\r\n\r\n",title,JsonSerializer.Serialize(headers,Sessions.Pretty),Sessions.Format(body)).ReplaceLineEndings("\r\n");
    void Analyze()=>report.Text=Sessions.Report(Rows(),baseline,field.Text.Trim()).ReplaceLineEndings("\r\n");
    void RefreshRows(){
        var selected=list.SelectedItems.Count>0?list.SelectedItems[0].Tag:null;
        last=Rows();list.BeginUpdate();list.Items.Clear();sent.Clear();received.Clear();
        var terms=filter.Text.Split(' ',StringSplitOptions.RemoveEmptyEntries);
        foreach(var e in last){
            bool Match(string term){
                if(term.StartsWith("status:"))return e.Status.ToString().StartsWith(term[7..]);
                if(term.StartsWith("ms:")&&long.TryParse(term[3..],out var n))return e.Ms>=n;
                return new[]{e.Method,e.Url,e.Source,e.Input,e.Output,e.Status.ToString()}.Any(v=>v?.Contains(term,StringComparison.OrdinalIgnoreCase)==true);
            }
            if(!terms.All(Match))continue;
            var row=new ListViewItem(new[]{e.Time.ToLocalTime().ToString("HH:mm:ss"),e.Method,new Uri(e.Url).Authority+new Uri(e.Url).AbsolutePath,e.Status.ToString(),e.Ms.ToString(),e.Bytes.ToString(),e.Source}){Tag=e};
            row.ForeColor=e.Status>=400?Color.Firebrick:Color.FromArgb(13,94,87);
            list.Items.Add(row);if(ReferenceEquals(selected,e))row.Selected=true;
        }
        if(list.SelectedItems.Count==0&&list.Items.Count>0)list.Items[0].Selected=true;
        list.EndUpdate();info.Text=$"{(archive==null?"LIVE":"FILE")}   {list.Items.Count}/{last.Length}   ·   HTTP 8788   HTTPS 8789   ·   {(engine.Target==""?"Demo":engine.Target)}";
    }
    async void Send(bool ws,bool tls){
        try{
            var path=route.Text;
            if(!path.StartsWith('/') || path.Contains('\\') || path.Contains('#'))throw new Exception("Enter a local path.");
            var url=(ws?"ws":"http")+(tls?"s://127.0.0.1:8789":"://127.0.0.1:8788")+path;
            using var timeout=new CancellationTokenSource(TimeSpan.FromMinutes(5));
            if(ws){
                using var socket=new ClientWebSocket();socket.Options.Proxy=null;
                socket.Options.RemoteCertificateValidationCallback=(_,cert,_,_)=>engine.Cert.Equals(cert);
                await socket.ConnectAsync(new Uri(url),timeout.Token);
                await socket.SendAsync(Encoding.UTF8.GetBytes(body.Text).AsMemory(),WebSocketMessageType.Text,true,timeout.Token);
                using var wait=new CancellationTokenSource(5000);
                try{while(!(await socket.ReceiveAsync(new byte[8192].AsMemory(),wait.Token)).EndOfMessage){} await socket.CloseAsync(WebSocketCloseStatus.NormalClosure,"",wait.Token);}
                catch(OperationCanceledException){}
            }else{
                using var client=new HttpClient(new HttpClientHandler{UseProxy=false,AllowAutoRedirect=false,ServerCertificateCustomValidationCallback=(_,cert,_,_)=>engine.Cert.Equals(cert)}){Timeout=TimeSpan.FromMinutes(5)};
                using var msg=new HttpRequestMessage(new HttpMethod(method.Text),url);
                if(method.Text is not ("GET" or "HEAD"))msg.Content=new StringContent(body.Text,Encoding.UTF8,"application/json");
                using var result=await client.SendAsync(msg,timeout.Token);
            }
            archive=null;filter.Clear();RefreshRows();tabs.SelectedIndex=0;if(list.Items.Count>0)list.Items[0].Selected=true;
        }catch(Exception e){MessageBox.Show(e.Message);}
    }
    void Inspect(Stop stop){
        using var dialog=new Form{Text=stop.Label,Size=new Size(780,540),StartPosition=FormStartPosition.CenterParent};
        var editor=Editor();editor.Text=stop.Original.Body;
        var code=new NumericUpDown{Minimum=200,Maximum=599,Value=Math.Max(200,stop.Original.Status),Enabled=stop.Original.Status!=0};
        dialog.Controls.Add(editor);
        dialog.Controls.Add(Bar(Caption("Status"),code,Btn("Apply & resume",()=>{stop.Result.TrySetResult(new(editor.Text,(int)code.Value));dialog.Close();}),Btn("Pass unchanged",dialog.Close)));
        using var clock=new System.Windows.Forms.Timer{Interval=500};
        clock.Tick+=(_,_)=>{if(stop.Result.Task.IsCompleted)dialog.Close();};clock.Start();
        dialog.ShowDialog(this);stop.Result.TrySetResult(stop.Original);
    }
}


