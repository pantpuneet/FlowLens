using System.Text.Json;
using System.Text;
using System.Text.Json.Nodes;
static class Sessions {
    public static readonly JsonSerializerOptions Pretty=new(){WriteIndented=true};
    public static string Format(string text){
        try{return JsonSerializer.Serialize(JsonNode.Parse(text),Pretty);}catch{return text;}
    }
    static object[] Headers(Dictionary<string,string> h)=>h.Select(x=>(object)new{name=x.Key,value=x.Value}).ToArray();
    static string Mime(Dictionary<string,string> h)=>h.FirstOrDefault(p=>p.Key.Equals("content-type",StringComparison.OrdinalIgnoreCase)).Value??"application/octet-stream";
    public static string Har(Exchange[] rows){
        var empty=Array.Empty<object>();
        return JsonSerializer.Serialize(new{log=new{version="1.2",creator=new{name="FlowLens",version="0.4"},
            entries=rows.Where(e=>!e.Method.StartsWith("WS")).Select(e=>new{
                startedDateTime=e.Time.AddMilliseconds(-e.Ms),time=e.Ms,
                request=new{method=e.Method,url=e.Url,httpVersion="",headers=Headers(e.Sent),cookies=empty,queryString=empty,
                    postData=new{mimeType=Mime(e.Sent),text=e.Input},headersSize=-1,bodySize=-1},
                response=new{status=e.Status,statusText="",httpVersion="",headers=Headers(e.Received),cookies=empty,
                    content=new{size=e.Bytes,mimeType=Mime(e.Received),text=e.Output},redirectURL="",headersSize=-1,bodySize=e.Bytes},
                cache=new{},timings=new{send=0,wait=e.Ms,receive=0},comment="Sanitized preview"
            })}},Pretty);
    }
    public static Exchange[] Read(string file){
        if(new FileInfo(file).Length>134217728)throw new Exception("File exceeds 128 MiB");
        var text=File.ReadAllText(file);
        if(!file.EndsWith(".har",StringComparison.OrdinalIgnoreCase)){
            var rows=file.EndsWith(".ndjson",StringComparison.OrdinalIgnoreCase)?File.ReadLines(file).Where(l=>l.Trim()!="").Take(500).Select(l=>JsonSerializer.Deserialize<Exchange>(l)!).ToArray():JsonSerializer.Deserialize<Exchange[]>(text)??throw new Exception("Invalid session");
            if(rows.Any(e=>e==null || e.Source==null || e.Method==null || e.Input==null || e.Output==null || e.Sent==null || e.Received==null || !Uri.TryCreate(e.Url,UriKind.Absolute,out _)))throw new Exception("Invalid exchange");
            return rows.Take(500).ToArray();
        }
        var entries=JsonNode.Parse(text)!["log"]!["entries"]!.AsArray();
        Dictionary<string,string> H(JsonNode n){
            var result=new Dictionary<string,string>();
            foreach(var h in n["headers"]?.AsArray()??new JsonArray()){
                var key=h!["name"]!.ToString().ToLowerInvariant();
                result[key]=(result.TryGetValue(key,out var old)?old+"\n":"")+Inspector.Header(key,h["value"]!.ToString());
            }
            return result;
        }
        return entries.TakeLast(500).Select(x=>{
            var a=x!["request"]!;var b=x["response"]!;
            var u=new Uri(a["url"]!.ToString());
            return new Exchange(DateTimeOffset.Parse(x["startedDateTime"]!.ToString()),a["method"]!.ToString(),
                u.GetComponents(UriComponents.SchemeAndServer|UriComponents.Path,UriFormat.UriEscaped),
                (int)b["status"]!,(long)(double)x["time"]!,(long)(double)b["content"]!["size"]!,
                H(a),a["postData"]?["text"]?.ToString()??"",H(b),b["content"]?["text"]?.ToString()??"","HAR");
        }).OrderByDescending(e=>e.Time).ToArray();
    }
    public static string Report(Exchange[] rows,Exchange[] baseline,string field){
        var sb=new StringBuilder();
        string Key(Exchange e)=>e.Method+" "+e.Url;
        var http=rows.Where(e=>!e.Method.StartsWith("WS")).ToArray();
        var groups=http.GroupBy(Key).ToDictionary(g=>g.Key,g=>g.ToArray());
        long P95(Exchange[] set)=>set.Length==0?0:set.Select(e=>e.Ms).Order().ElementAt((int)Math.Ceiling(.95*set.Length)-1);
        sb.AppendLine($"HTTP   {http.Length}      Errors   {http.Count(e=>e.Status>=400)}      429   {http.Count(e=>e.Status==429)}      P95   {P95(http)} ms      Bytes   {http.Sum(e=>e.Bytes)}");
        sb.AppendLine("\nENDPOINTS    ·    slowest first");
        foreach(var (k,v) in groups.OrderByDescending(k=>P95(k.Value)))
            sb.AppendLine($"{P95(v),6} ms  {v.Length,4} calls  {v.Count(e=>e.Status>=400),3} errors    {k}");
        sb.AppendLine("\nCRAWLER CHECKS");
        foreach(var g in http.Where(e=>!e.Source.StartsWith("Chrome") && e.Status==200 && e.Output.Length>0).GroupBy(e=>e.Output).Where(g=>g.Select(Key).Distinct().Count()>1))
            sb.AppendLine("Same preview   "+string.Join(", ",g.Select(Key).Distinct().Take(6)));
        foreach(var e in http.Where(e=>e.Status==200 && !e.Source.StartsWith("Chrome"))){
            if(e.Bytes==0){sb.AppendLine("Empty response   "+Key(e));continue;}
            if(field=="")continue;
            try{
                var node=JsonNode.Parse(e.Output);
                foreach(var part in field.Split('.'))node=node is JsonObject o?o[part]:null;
                if(node==null || string.IsNullOrWhiteSpace(node.ToString()) || node is JsonArray {Count:0})
                    sb.AppendLine($"Missing or empty {field}   {Key(e)}");
            }catch(JsonException){sb.AppendLine("Non-JSON or incomplete preview   "+Key(e));}
        }
        if(baseline.Length>0){
            sb.AppendLine("\nBASELINE → CURRENT    ·    latest occurrence per method and path");
            var old=baseline.Where(e=>!e.Method.StartsWith("WS")).GroupBy(Key).ToDictionary(g=>g.Key,g=>g.First());
            foreach(var k in old.Keys.Union(groups.Keys)){
                if(!old.TryGetValue(k,out var a)){sb.AppendLine("+ New   "+k);continue;}
                if(!groups.TryGetValue(k,out var set)){sb.AppendLine("– Missing   "+k);continue;}
                var b=set[0];
                sb.AppendLine($"{k}   {a.Status} → {b.Status}   {b.Ms-a.Ms:+0;-0;0} ms   {b.Bytes-a.Bytes:+0;-0;0} bytes   {(a.Output==b.Output?"":"preview changed")}");
            }
        }
        return sb.ToString();
    }
}

