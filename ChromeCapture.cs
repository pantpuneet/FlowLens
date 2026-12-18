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

    public volatile string BodyHost="";
    readonly Dictionary<string,Dictionary<string,string>> early=new();
    readonly Dictionary<int,(Exchange Row,int Generation)> bodies=new();
    int epoch=engine.Generation;
    static Dictionary<string,string> Headers(JsonElement node,Dictionary<string,string>? existing=null){
        var result=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        if(existing!=null)foreach(var kv in existing)result[kv.Key]=kv.Value;
        if(node.TryGetProperty("headers",out var headers))
            foreach(var h in headers.EnumerateObject())result[h.Name]=Inspector.Header(h.Name,h.Value.ToString());
        return result;
    }
    bool Inspect(string url)=>BodyHost.Length>0 && string.Equals(new Uri(url).IdnHost,BodyHost,StringComparison.OrdinalIgnoreCase);
    static bool TextType(string mime)=>mime.StartsWith("text/",StringComparison.OrdinalIgnoreCase) ||
        new[]{"json","xml","javascript","graphql"}.Any(t=>mime.Contains(t,StringComparison.OrdinalIgnoreCase));
    static string Body(JsonElement response){
        if(!response.TryGetProperty("result",out var data))return "[Body unavailable from Chrome]";
        if(data.TryGetProperty("base64Encoded",out var encoded)&&encoded.GetBoolean())return "[Binary or encoded body]";
        return Inspector.Preview(Str(data,"body"));
    }
    void Observe(JsonElement msg){
        var current=engine.Generation;
        if(epoch!=current){
            foreach(var id in open.Where(pair=>pair.Value.Method!="WS").Select(pair=>pair.Key).ToArray())open.Remove(id);
            early.Clear();bodies.Clear();epoch=current;
        }
        if(msg.TryGetProperty("id",out var idNode)&&bodies.Remove(idNode.GetInt32(),out var pending)){
            engine.Add(pending.Row with{Output=Body(msg)},pending.Generation);return;
        }
        var method=Str(msg,"method");
        if(!msg.TryGetProperty("params",out var p))return;
        if(method=="Target.attachedToTarget"){
            var sid=Str(p,"sessionId");sessions.Add(sid);
            Send("Network.enable",new{maxPostDataSize=131072,maxResourceBufferSize=2097152,maxTotalBufferSize=33554432},sid);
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
        if(!engine.Recording){
            if(method=="Network.webSocketClosed")open.Remove(key);
            return;
        }
        if(method is "Network.requestWillBeSentExtraInfo" or "Network.responseReceivedExtraInfo"){
            bool request=method.Contains("requestWill");
            if(open.TryGetValue(key,out var entry))
                open[key]=request?entry with{Sent=Headers(p,entry.Sent)}:entry with{Received=Headers(p,entry.Received)};
            else {
                if(early.Count>=1024)early.Remove(early.Keys.First());
                early[key+(request?"-req":"-res")]=Headers(p);
            }
            return;
        }
        if(method is "Network.requestWillBeSent" or "Network.webSocketCreated"){
            if(open.Remove(key,out var prior)&&p.TryGetProperty("redirectResponse",out var redirect))
                engine.Add(prior with{Status=(int)Num(redirect,"status"),Received=Headers(redirect,prior.Received),Ms=(long)(now-prior.Time).TotalMilliseconds,Time=now},epoch);
            bool ws=method=="Network.webSocketCreated";
            var r=ws?p:p.GetProperty("request");
            if(!Uri.TryCreate(Str(r,"url"),UriKind.Absolute,out var u)||u.Scheme is not ("http" or "https" or "ws" or "wss"))return;
            if(open.Count>=4096)open.Remove(open.Keys.First());
            var url=u.GetComponents(UriComponents.SchemeAndServer|UriComponents.Path,UriFormat.UriEscaped);
            early.Remove(key+"-req",out var first);early.Remove(key+"-res",out var second);
            var sent=Headers(r,first);
            var input="";
            if(!ws && r.TryGetProperty("hasPostData",out var has)&&has.GetBoolean()){
                input=!Inspect(url)?"[Set body host before capture]":
                    !TextType(sent.GetValueOrDefault("Content-Type",""))?"[Non-text request]":
                    r.TryGetProperty("postData",out var post)?Inspector.Preview(post.ToString()):"[Request data unavailable]";
            }
            open[key]=new(now,ws?"WS":Str(r,"method"),url,0,0,0,sent,input,second??new(),"",ws?"Chrome #"+Guid.NewGuid().ToString("N")[..6]:"Chrome "+Str(p,"type"));
            return;
        }
        if(!open.TryGetValue(key,out var e))return;
        switch(method){
            case "Network.webSocketWillSendHandshakeRequest":
                open[key]=e with{Sent=Headers(p.GetProperty("request"),e.Sent)};break;
            case "Network.webSocketHandshakeResponseReceived":
            case "Network.responseReceived":
                var response=p.GetProperty("response");
                var received=Headers(response,e.Received);
                open[key]=e with{Status=(int)Num(response,"status"),Received=received};
                if(e.Method=="WS")engine.Add(open[key] with{Source=e.Source+" handshake",Time=now,Ms=(long)(now-e.Time).TotalMilliseconds},epoch);
                break;
            case "Network.loadingFinished":
            case "Network.loadingFailed":
                open.Remove(key);
                var failed=method.EndsWith("Failed");
                var done=e with{Time=now,Ms=(long)(now-e.Time).TotalMilliseconds,Bytes=Num(p,"encodedDataLength"),
                    Source=failed?"Chrome failed":e.Source};
                var reason=failed?Str(p,"errorText"):e.Status is 204 or 304 || e.Method=="HEAD"?"[No body]":
                    !Inspect(e.Url)?"[Set body host before capture]":
                    !TextType(e.Received.GetValueOrDefault("Content-Type",""))?"[Non-text response]":
                    done.Bytes>2097152 || bodies.Count>=64?"[Body buffer limit]":"";
                if(reason!=""){engine.Add(done with{Output=reason},epoch);break;}
                Send("Network.getResponseBody",new{requestId=Str(p,"requestId")},session);
                bodies[sequence]=(done,epoch);
                break;
            case "Network.webSocketFrameSent":
            case "Network.webSocketFrameReceived":
                var f=p.GetProperty("response");var data=Str(f,"payloadData");bool text=Num(f,"opcode")==1;
                int length=text?Encoding.UTF8.GetByteCount(data):data.Length/4*3-(data.EndsWith("==")?2:data.EndsWith('=')?1:0);
                var preview=!Inspect(e.Url)?"[Set body host before capture]":text?Inspector.Preview(data):"[Binary frame]";
                bool outgoing=method.EndsWith("Sent");
                engine.Add(e with{Time=now,Method=outgoing?"WS →":"WS ←",Input=outgoing?preview:"",Output=outgoing?"":preview,
                    Bytes=Math.Max(0,length),Source=e.Source+(text?" text":" binary")},epoch);break;
            case "Network.webSocketClosed":open.Remove(key);break;
        }
    }
}

