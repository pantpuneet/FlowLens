using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

// Only the new child process inherits these handles. No listener or existing profile.
sealed class ChromeCapture(Engine engine) {
    readonly AnonymousPipeServerStream commands=new(PipeDirection.Out,HandleInheritability.Inheritable);
    readonly AnonymousPipeServerStream events=new(PipeDirection.In,HandleInheritability.Inheritable);
    readonly object gate=new();
    int sequence;
    bool stopping;
    public volatile string State="Starting Chrome";
    readonly Dictionary<string,Exchange> open=new();
    readonly HashSet<string> sessions=new();
    public void Stop(){
        lock(gate){
            stopping=true;
            try{commands.Dispose();}catch(IOException){}
        }
    }
    void Send(string method,object args,string? session=null){
        lock(gate){
            if(stopping)return;
            var message=new Dictionary<string,object>{{"id",++sequence},{"method",method},{"params",args}};
            if(session!=null)message["sessionId"]=session;
            commands.Write(JsonSerializer.SerializeToUtf8Bytes(message));
            commands.WriteByte(0);
            commands.Flush();
        }
    }
    public void Run(bool test=false){
        var profile=Directory.CreateTempSubdirectory("FlowLens-").FullName;
        Process? chrome=null;
        try{
            var exe=new[]{Environment.SpecialFolder.ProgramFiles,Environment.SpecialFolder.ProgramFilesX86,Environment.SpecialFolder.LocalApplicationData}
                .Select(f=>Path.Combine(Environment.GetFolderPath(f),@"Google\Chrome\Application\chrome.exe")).FirstOrDefault(File.Exists)
                ?? throw new FileNotFoundException("Install Google Chrome first.");
            var start=new ProcessStartInfo(exe){UseShellExecute=false,RedirectStandardInput=true,CreateNoWindow=true};
            foreach(var flag in new[]{"--user-data-dir="+profile,"--no-first-run","--no-default-browser-check","--disable-background-mode",
                "--remote-debugging-pipe","--remote-debugging-io-pipes="+commands.GetClientHandleAsString()+","+events.GetClientHandleAsString()})
                start.ArgumentList.Add(flag);
            if(test)start.ArgumentList.Add("--headless=new");
            else start.ArgumentList.Add("--auto-open-devtools-for-tabs");
            start.ArgumentList.Add(test?"http://127.0.0.1:18789/":"about:blank");
            chrome=Process.Start(start)??throw new Exception("Chrome did not start.");
            events.DisposeLocalCopyOfClientHandle();commands.DisposeLocalCopyOfClientHandle();
            Send("Target.setAutoAttach",new{autoAttach=true,waitForDebuggerOnStart=false,flatten=true,filter=new[]{new{type="page",exclude=false},new{type="iframe",exclude=false}}});
            var bytes=new byte[65536];using var frame=new MemoryStream();
            while(true){
                int count=events.Read(bytes);if(count==0)break;
                int offset=0;
                for(int i=0;i<count;i++){
                    if(bytes[i]!=0)continue;
                    frame.Write(bytes,offset,i-offset);
                    if(frame.Length>0 && frame.Length<8388608){
                        using var doc=JsonDocument.Parse(frame.GetBuffer().AsMemory(0,(int)frame.Length));
                        Observe(doc.RootElement);
                    }
                    frame.SetLength(0);offset=i+1;
                }
                frame.Write(bytes,offset,count-offset);
                if(frame.Length>33554432)throw new IOException("Oversized Chrome event");
            }
        }finally{
            Stop();events.Dispose();
            if(chrome==null || chrome.WaitForExit(4000)){
                try{Directory.Delete(profile,true);}catch(IOException){}catch(UnauthorizedAccessException){}
            }
            chrome?.Dispose();
        }
    }
    static string Str(JsonElement node,string key)=>node.TryGetProperty(key,out var x)?x.ToString():"";
    static long Num(JsonElement node,string key)=>node.TryGetProperty(key,out var x)&&x.TryGetDouble(out var n)?(long)n:0;
    static Dictionary<string,string> Safe(JsonElement node){
        var h=new Dictionary<string,string>();
        if(node.TryGetProperty("headers",out var headers))
            foreach(var f in headers.EnumerateObject())
                if(f.Name.ToLowerInvariant() is "content-type" or "content-length" or "content-encoding" or "accept" or "retry-after")
                    h[f.Name]=f.Value.ToString();
        return h;
    }
    void Observe(JsonElement msg){
        var method=Str(msg,"method");
        if(!msg.TryGetProperty("params",out var p))return;
        if(method=="Target.attachedToTarget"){
            var sid=Str(p,"sessionId");
            sessions.Add(sid);
            Send("Network.enable",new{maxPostDataSize=0},sid);
            State="Chrome live";return;
        }
        if(method=="Target.detachedFromTarget"){
            var sid=Str(p,"sessionId");sessions.Remove(sid);
            foreach(var id in open.Keys.Where(k=>k.StartsWith(sid+":")).ToArray())open.Remove(id);
            return;
        }
        var session=Str(msg,"sessionId");
        if(!sessions.Contains(session))return;
        var key=session+":"+Str(p,"requestId");
        var now=DateTimeOffset.Now;
        if(method is "Network.requestWillBeSent" or "Network.webSocketCreated"){
            if(open.Remove(key,out var prior)&&p.TryGetProperty("redirectResponse",out var redirect))
                engine.Add(prior with{Status=(int)Num(redirect,"status"),Received=Safe(redirect),Ms=(long)(now-prior.Time).TotalMilliseconds,Time=now});
            bool ws=method=="Network.webSocketCreated";
            var r=ws?p:p.GetProperty("request");
            if(!Uri.TryCreate(Str(r,"url"),UriKind.Absolute,out var u)||u.Scheme is not ("http" or "https" or "ws" or "wss"))return;
            if(open.Count>=4096)open.Remove(open.Keys.First());
            open[key]=new(now,ws?"WS":Str(r,"method"),u.GetComponents(UriComponents.SchemeAndServer|UriComponents.Path,UriFormat.UriEscaped),
                0,0,0,Safe(r),"",new(),"","Chrome "+Str(p,"type"));
            return;
        }
        if(!open.TryGetValue(key,out var e))return;
        switch(method){
            case "Network.webSocketHandshakeResponseReceived":
            case "Network.responseReceived":
                var response=p.GetProperty("response");
                open[key]=e with{Status=(int)Num(response,"status"),Received=Safe(response)};
                if(e.Method=="WS")engine.Add(open[key] with{Time=now,Ms=(long)(now-e.Time).TotalMilliseconds});
                break;
            case "Network.loadingFinished":
            case "Network.loadingFailed":
                open.Remove(key);
                engine.Add(e with{Time=now,Ms=(long)(now-e.Time).TotalMilliseconds,Bytes=Num(p,"encodedDataLength"),
                    Source=method.EndsWith("Failed")?"Chrome failed":e.Source});break;
            case "Network.webSocketFrameSent":
            case "Network.webSocketFrameReceived":
                var f=p.GetProperty("response");var data=Str(f,"payloadData");bool text=Num(f,"opcode")==1;
                int length=text?Encoding.UTF8.GetByteCount(data):data.Length/4*3-(data.EndsWith("==")?2:data.EndsWith('=')?1:0);
                engine.Add(e with{Time=now,Method=method.EndsWith("Sent")?"WS →":"WS ←",Bytes=Math.Max(0,length),Source=text?"Chrome text":"Chrome binary"});break;
            case "Network.webSocketClosed":open.Remove(key);break;
        }
    }
}
