using System.Net;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
static class Checks {
    public static async Task<int> Run(){
        var log=new List<string>();
        void Check(bool ok,string name){if(!ok)throw new Exception(name);log.Add("PASS  "+name);}
        try{
            await using var engine=new Engine();
            await engine.Start();
            var builder=WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(k=>k.Listen(IPAddress.Loopback,18789));
            await using var api=builder.Build();
            api.UseWebSockets();
            api.Run(async c=>{
                if(c.WebSockets.IsWebSocketRequest){
                    using var ws=await c.WebSockets.AcceptWebSocketAsync();
                    var bytes=new byte[5000];
                    while(true){
                        var r=await ws.ReceiveAsync(bytes.AsMemory(),c.RequestAborted);
                        if(r.MessageType==WebSocketMessageType.Close){await ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure,"",default);return;}
                        await ws.SendAsync(bytes.AsMemory(0,r.Count),r.MessageType,r.EndOfMessage,default);
                    }
                }
                if(c.Request.Path=="/"){
                    c.Response.ContentType="text/html";
                    await c.Response.WriteAsync("""<script>setInterval(()=>{fetch("/ping?ignored=1");let w=new WebSocket("ws://127.0.0.1:18789/live");w.onopen=()=>w.send("sample");w.onmessage=()=>w.close()},500)</script>""");
                    return;
                }
                using var reader=new StreamReader(c.Request.Body);
                await c.Response.WriteAsJsonAsync(new{items=new[]{"ok"},echo=await reader.ReadToEndAsync()});
            });
            await api.StartAsync();
            using var client=new HttpClient(new HttpClientHandler{UseProxy=false,ServerCertificateCustomValidationCallback=(_,cert,_,_)=>engine.Cert.Equals(cert)}){Timeout=TimeSpan.FromSeconds(10)};
            const string url="https://127.0.0.1:8789/items";
            Check((await client.GetStringAsync(url)).Contains("Atlas"),"HTTPS demo with exact certificate");
            engine.Configure("http://127.0.0.1:18789");
            Check((await client.GetStringAsync("http://127.0.0.1:8788/api")).Contains("ok"),"HTTP forwarding");
            engine.Pause="Both";
            var task=client.PostAsync(url+"?q=sample",new StringContent("first"));
            async Task<Stop> Next(){
                for(int n=0;n<100;n++){if(engine.Pending.TryDequeue(out var p))return p;await Task.Delay(30);}
                throw new Exception("Missing breakpoint");
            }
            var a=await Next();Check(a.Original.Body=="first","Request paused");
            a.Result.SetResult(new("second",0));
            var b=await Next();Check(b.Original.Body.Contains("second"),"Edited body forwarded");
            b.Result.SetResult(new("{\"items\":[]}",202));
            var reply=await task;Check((int)reply.StatusCode==202 && await reply.Content.ReadAsStringAsync()=="{\"items\":[]}","Response override");
            engine.Pause="";
            engine.Rules["* /items"]=new("*","/items",429,25,"{}");
            Check((int)(await client.GetAsync(url)).StatusCode==429,"Mock");
            using var ct=new CancellationTokenSource(8000);
            using var socket=new ClientWebSocket();socket.Options.Proxy=null;
            socket.Options.RemoteCertificateValidationCallback=(_,cert,_,_)=>engine.Cert.Equals(cert);
            await socket.ConnectAsync(new Uri("wss://127.0.0.1:8789/live"),ct.Token);
            foreach(var type in new[]{WebSocketMessageType.Text,WebSocketMessageType.Binary}){
                await socket.SendAsync("abc"u8.ToArray().AsMemory(),type,false,ct.Token);
                await socket.SendAsync("def"u8.ToArray().AsMemory(),type,true,ct.Token);
                var bytes=new byte[64];var len=0;
                while(true){var part=await socket.ReceiveAsync(bytes.AsMemory(len),ct.Token);len+=part.Count;if(part.EndOfMessage)break;}
                Check(Encoding.UTF8.GetString(bytes,0,len)=="abcdef","WSS fragmented "+type);
            }
            await socket.CloseAsync(WebSocketCloseStatus.NormalClosure,"",ct.Token);
            var rows=engine.Snapshot();
            Check(rows.Count(e=>e.Status==101)==4,"Bidirectional message history");
            var har=Sessions.Har(rows);
            Check(!har.Contains("q=sample"),"No query parameters in recorded URL");
            var file=Path.Combine(Path.GetTempPath(),Guid.NewGuid()+".har");
            try{
                File.WriteAllText(file,har);var loaded=Sessions.Read(file);
                Check(loaded.Length==4 && loaded.Any(e=>e.Status==202),"HAR round trip");
                var report=Sessions.Report(rows,loaded,"missing");
                Check(report.Contains("Missing or empty")&&report.Contains("BASELINE"),"Crawler checks and baseline");
            }finally{File.Delete(file);}
            var capture=new ChromeCapture(engine);
            var run=Task.Run(()=>capture.Run(true));
            try{
                for(int n=0;n<100 && !run.IsCompleted;n++){
                    if(engine.Snapshot().Any(e=>e.Source=="Chrome text" && e.Method=="WS ←"))break;
                    await Task.Delay(150);
                }
            }finally{capture.Stop();await run.WaitAsync(TimeSpan.FromSeconds(8));}
            var browser=engine.Snapshot().Where(e=>e.Source.StartsWith("Chrome")).ToArray();
            Check(browser.Any(e=>e.Url.EndsWith("/ping") && e.Status==200),"Chrome HTTP capture ("+capture.State+")");
            Check(browser.Any(e=>e.Method=="WS ←" && e.Bytes==6) && browser.Any(e=>e.Method=="WS →"),"Chrome WS directions");
            Check(browser.All(e=>e.Input=="" && e.Output=="" && !e.Url.Contains("?")),"Chrome metadata boundary");
            await api.StopAsync();
            File.WriteAllLines("checks.log",log);return 0;
        }catch(Exception e){log.Add(e.ToString());File.WriteAllLines("checks.log",log);return 1;}
    }
}

