using System.Diagnostics;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Collections.Concurrent;

record Exchange(DateTimeOffset Time,string Method,string Url,int Status,long Ms,long Bytes,
    Dictionary<string,string> Sent,string Input,Dictionary<string,string> Received,string Output,string Source);
record Rule(string Method,string Path,int Status,int Delay,string Body);
record Edit(string Body,int Status);
record Stop(string Label,Edit Original,TaskCompletionSource<Edit> Result);

sealed class Engine : IAsyncDisposable {
    public readonly ConcurrentQueue<Stop> Pending=new();
    public readonly ConcurrentDictionary<string,Rule> Rules=new();
    public volatile string Pause="";
    public volatile string PausePath="";
    public volatile string Target="";
    public readonly List<Exchange> History=[];
    public readonly X509Certificate2 Cert;
    readonly WebApplication server;
    readonly HttpClient client=new(new HttpClientHandler{
        AllowAutoRedirect=false,UseCookies=false,UseProxy=false,AutomaticDecompression=DecompressionMethods.All
    }){Timeout=TimeSpan.FromSeconds(30),MaxResponseContentBufferSize=4194304};
    public Engine(){
        using var key=RSA.Create(2048);
        var request=new CertificateRequest("CN=FlowLens Local",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        var names=new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.1")},false));
        using var issued=request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddDays(1));
        var encoded=issued.Export(X509ContentType.Pfx);
        try{Cert=X509CertificateLoader.LoadPkcs12(encoded,(string?)null,X509KeyStorageFlags.UserKeySet);}finally{CryptographicOperations.ZeroMemory(encoded);}
        var b=WebApplication.CreateBuilder(new WebApplicationOptions{ContentRootPath=AppContext.BaseDirectory});
        b.Logging.ClearProviders();
        b.WebHost.ConfigureKestrel(k=>{
            k.Listen(IPAddress.Loopback,8788);
            k.Listen(IPAddress.Loopback,8789,l=>l.UseHttps(Cert));
            k.Limits.MaxRequestBodySize=1048576;
        });
        server=b.Build();
        server.UseWebSockets();
        server.Run(Handle);
    }
    public Task Start()=>server.StartAsync();
    public async ValueTask DisposeAsync(){
        await server.StopAsync(TimeSpan.FromSeconds(1));
        await server.DisposeAsync();client.Dispose();Cert.Dispose();
    }
    public void Configure(string address){
        if(address!="" && (!Uri.TryCreate(address,UriKind.Absolute,out var u) ||
            u.Host!="127.0.0.1" || u.Port is 8788 or 8789 || u.Scheme is not ("http" or "https") ||
            u.UserInfo!="" || u.PathAndQuery!="/" || u.Fragment!=""))
            throw new Exception("Enter a loopback HTTP(S) origin, e.g. http://127.0.0.1:5000");
        Target=address.TrimEnd('/');
    }
    int generation;
    public int Generation=>Volatile.Read(ref generation);
    public bool Recording=>(Generation&1)==0;
    public void ToggleRecording(){lock(History)Interlocked.Increment(ref generation);}
    public void Clear(){lock(History){History.Clear();Interlocked.Add(ref generation,2);}}
    public void Add(Exchange x,int? started=null){
        lock(History){if(!Recording || (started!=null && started!=Generation))return;History.Insert(0,x);if(History.Count>500)History.RemoveAt(500);}
    }
    public Exchange[] Snapshot(){lock(History)return History.ToArray();}
    async Task<Edit> Break(string phase,string path,Edit original,CancellationToken ct){
        if((Pause!=phase && Pause!="Both") || !path.Contains(PausePath,StringComparison.OrdinalIgnoreCase))return original;
        var t=new TaskCompletionSource<Edit>(TaskCreationOptions.RunContinuationsAsynchronously);
        Pending.Enqueue(new(phase+"   "+path,original,t));
        try{return await t.Task.WaitAsync(TimeSpan.FromSeconds(90),ct);}
        catch(TimeoutException){return original;}
        finally{t.TrySetCanceled();}
    }
    static readonly HashSet<string> Skip=new("Connection Keep-Alive Proxy-Authenticate Proxy-Authorization TE Trailer Transfer-Encoding Upgrade Host Content-Length".Split(),StringComparer.OrdinalIgnoreCase);
    static Dictionary<string,string> Headers(IHeaderDictionary h)=>h.ToDictionary(k=>k.Key,k=>Inspector.Header(k.Key,string.Join("\n",k.Value.ToArray())));
    static bool Textual(string? type)=>type!=null && (type.StartsWith("text/") || type.Contains("json") || type.Contains("xml"));
    static string Preview(byte[] bytes,string? type)=>bytes.Length==0?"":Textual(type)?
        Encoding.UTF8.GetString(bytes,0,Math.Min(16384,bytes.Length))+(bytes.Length>16384?" … [truncated]":""):
        "[hex] "+Convert.ToHexString(bytes.AsSpan(0,Math.Min(128,bytes.Length)));
    async Task Handle(HttpContext c){
        var started=Generation;var r=c.Request;var s=c.Response;var ct=c.RequestAborted;
        if(r.Host.Value!=$"127.0.0.1:{c.Connection.LocalPort}" ||
            (r.Headers.ContainsKey("Origin") && r.Headers.Origin.ToString()!=$"{r.Scheme}://{r.Host}") ||
            r.Headers["Sec-Fetch-Site"].ToString()=="cross-site"){s.StatusCode=403;return;}
        var target=Target;
        var path=r.Path.ToUriComponent();
        var url=$"{r.Scheme}://{r.Host}{path}";
        var sw=Stopwatch.StartNew();
        if(c.WebSockets.IsWebSocketRequest){await Socket(c,target,path,url);return;}
        if(r.Method is not ("GET" or "POST" or "PUT" or "DELETE" or "PATCH" or "HEAD" or "OPTIONS")){s.StatusCode=405;return;}
        using var buffer=new MemoryStream();
        await r.Body.CopyToAsync(buffer,ct);
        var input=buffer.ToArray();
        var source=target==""?"Demo":"Proxy";
        var changed=false;
        if(input.Length==0 || (Textual(r.ContentType) && !r.Headers.ContainsKey("Content-Encoding"))){
            var original=Encoding.UTF8.GetString(input);
            var edit=await Break("Request",path,new(original,0),ct);
            if(edit.Body!=original){input=Encoding.UTF8.GetBytes(edit.Body);changed=true;r.ContentType??="application/json";}
        }
        byte[] output=[];
        try{
            if(Rules.TryGetValue(r.Method+" "+path,out var rule)||Rules.TryGetValue("* "+path,out rule)){
                source="Mock";await Task.Delay(rule.Delay,ct);s.StatusCode=rule.Status;
                s.ContentType="application/json";output=Encoding.UTF8.GetBytes(rule.Body);
            }else if(target==""){
                s.ContentType="application/json";
                output=JsonSerializer.SerializeToUtf8Bytes(new {path,method=r.Method,items=new[]{"Atlas","Orion"},echo=Preview(input,r.ContentType)});
            }else{
                using var msg=new HttpRequestMessage(new HttpMethod(r.Method),target+path+r.QueryString);
                if(input.Length>0 || r.ContentLength!=null || r.ContentType!=null) msg.Content=new ByteArrayContent(input);
                foreach(var h in r.Headers)
                    if(!Skip.Contains(h.Key) && !msg.Headers.TryAddWithoutValidation(h.Key,h.Value.ToArray()))
                        msg.Content?.Headers.TryAddWithoutValidation(h.Key,h.Value.ToArray());
                using var reply=await client.SendAsync(msg,ct);
                output=await reply.Content.ReadAsByteArrayAsync(ct);
                s.StatusCode=(int)reply.StatusCode;
                foreach(var h in reply.Headers.Concat(reply.Content.Headers))
                    if(!Skip.Contains(h.Key)) s.Headers[h.Key]=h.Value.ToArray();
            }
        }catch(Exception ex) when(ex is HttpRequestException or TaskCanceledException){
            s.StatusCode=ex is TaskCanceledException?504:502;s.ContentType="text/plain";output="Upstream request failed"u8.ToArray();
        }
        if(output.Length==0 || (Textual(s.ContentType)&&!s.Headers.ContainsKey("Content-Encoding"))){
            var original=new Edit(Encoding.UTF8.GetString(output),s.StatusCode);
            var edit=await Break("Response",path,original,ct);
            if(edit!=original){
                changed=true;s.StatusCode=edit.Status;output=Encoding.UTF8.GetBytes(edit.Body);
                s.ContentType??="application/json";s.Headers.Remove("ETag");s.Headers.Remove("Content-MD5");
            }
        }
        if(r.Method=="HEAD" || s.StatusCode is 204 or 205 or 304)output=[];
        Add(new(DateTimeOffset.Now,r.Method,url,s.StatusCode,sw.ElapsedMilliseconds,output.Length,
            Headers(r.Headers),Preview(input,r.ContentType),Headers(s.Headers),Preview(output,s.ContentType),source+(changed?" · edited":"")),started);
        if(output.Length>0)await s.Body.WriteAsync(output,ct);
    }
    async Task Socket(HttpContext c,string target,string path,string url){
        using var upstream=new ClientWebSocket();
        upstream.Options.Proxy=null;
        using var cancel=CancellationTokenSource.CreateLinkedTokenSource(c.RequestAborted);
        var ct=cancel.Token;
        var id=Guid.NewGuid().ToString("N")[..6];
        url=url.Replace("http:","ws:").Replace("https:","wss:");
        try{
            if(target!="") {
                cancel.CancelAfter(15000);
                await upstream.ConnectAsync(new Uri("ws"+target[4..]+path+c.Request.QueryString),ct);
                cancel.CancelAfter(Timeout.Infinite);
            }
            using var local=await c.WebSockets.AcceptWebSocketAsync();
            Add(new(DateTimeOffset.Now,"WS",url,101,0,0,Headers(c.Request.Headers),"",Headers(c.Response.Headers),"",id+" handshake"));
            async Task Pump(WebSocket from,WebSocket to,bool outgoing){
                var data=new byte[16384];
                using var sample=new MemoryStream();
                long size=0;
                while(!ct.IsCancellationRequested){
                    var part=await from.ReceiveAsync(data.AsMemory(),ct);
                    if(part.MessageType==WebSocketMessageType.Close){
                        await to.CloseOutputAsync(WebSocketCloseStatus.NormalClosure,"",ct);return;
                    }
                    size+=part.Count;
                    sample.Write(data,0,Math.Min(part.Count,16384-(int)sample.Length));
                    await to.SendAsync(data.AsMemory(0,part.Count),part.MessageType,part.EndOfMessage,ct);
                    if(!part.EndOfMessage)continue;
                    var preview=Preview(sample.ToArray(),part.MessageType==WebSocketMessageType.Text?"text/plain":null);
                    void Log(bool sent)=>Add(new(DateTimeOffset.Now,sent?"WS →":"WS ←",url,101,0,size,
                        new(),sent?preview:"",new(),sent?"":preview,id+" "+part.MessageType));
                    Log(outgoing);if(target=="")Log(false);
                    size=0;sample.SetLength(0);
                }
            }
            if(target=="")await Pump(local,local,true);
            else{
                var a=Pump(local,upstream,true);var b=Pump(upstream,local,false);
                await Task.WhenAny(a,b);cancel.CancelAfter(1000);await Task.WhenAll(a,b);
            }
        }catch(Exception e)when(e is WebSocketException or OperationCanceledException or IOException){
            if(!c.Response.HasStarted)c.Response.StatusCode=502;
            Add(new(DateTimeOffset.Now,"WS",url,502,0,0,new(),"",new(),e.GetType().Name,id));
        }
    }
}

