using System.Net;
using System.Text.Json.Nodes;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

static class Inspector {
    static readonly Regex Secrets=new("auth|cookie|token|api[-_]?key|secret|passw|session|signature|csrf|xsrf|credential|bearer|websocket-(key|protocol)|private[-_]?key|access[-_]?key",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    public static string Header(string key,string value){
        if(Secrets.IsMatch(key)||value.StartsWith("Bearer ",StringComparison.OrdinalIgnoreCase))return "[protected]";
        if(key.ToLowerInvariant() is "referer" or "location" or "content-location" or ":path")return value.Split('?','#')[0];
        return value;
    }
    public static string Preview(string data){
        if(data.Length>131072)return "[Body exceeds 128 Ki characters]";
        if(Secrets.IsMatch(data)){
            try{
                var root=JsonNode.Parse(data);
                void Protect(JsonNode? node){
                    if(node is JsonObject obj){
                        foreach(var (name,value) in obj.ToArray()){
                            if(Secrets.IsMatch(name))obj[name]="[protected]";
                            else Protect(value);
                        }
                    }else if(node is JsonArray array){
                        foreach(var child in array)Protect(child);
                    }else if(node is JsonValue scalar && Secrets.IsMatch(scalar.ToString())){
                        throw new JsonException();
                    }
                }
                Protect(root);
                return root?.ToJsonString()??"null";
            }catch(Exception ex)when(ex is JsonException or ArgumentException or InvalidOperationException){
                return "[Body may contain credentials]";
            }
        }
        return data;
    }
    public static string Describe(string title,Dictionary<string,string> headers,string body,bool pretty=true){
        var builder=new StringBuilder(title).AppendLine().AppendLine();
        foreach(var (key,value) in headers.OrderBy(k=>k.Key,StringComparer.OrdinalIgnoreCase))
            foreach(var line in (value??"").ReplaceLineEndings("\n").Split('\n'))builder.Append(key).Append(": ").AppendLine(line);
        if(headers.Values.Contains("[protected]"))builder.AppendLine().AppendLine("[protected] Sensitive values were omitted at capture.");
        builder.AppendLine().Append(pretty?Sessions.Format(body):body);
        return builder.ToString().ReplaceLineEndings("\r\n");
    }
    public const string Formats="FlowLens JSON|*.json|HTTP Archive (HTTP only)|*.har|CSV spreadsheet|*.csv|Tab separated|*.tsv|HTML report|*.html|Plain text|*.txt|Newline JSON|*.ndjson";
    static string Cell(string value){
        if(value.TrimStart().FirstOrDefault() is '=' or '+' or '-' or '@')value="'"+value;
        return "\""+value.Replace("\"","\"\"")+"\"";
    }
    public static void Export(string file,Exchange[] rows){
        var ext=Path.GetExtension(file).ToLowerInvariant();
        if(ext==".har"&&rows.Any(x=>x.Method.StartsWith("WS")))
            throw new Exception("HAR only supports HTTP in FlowLens. Select HTTP in the traffic filter or choose another format to include sockets.");
        using var output=new StreamWriter(file,false,new UTF8Encoding(ext is ".csv" or ".tsv"));
        switch(ext){
            case ".json":JsonSerializer.Serialize(output.BaseStream,rows,Sessions.Pretty);return;
            case ".har":output.Write(Sessions.Har(rows));return;
            case ".ndjson":foreach(var e in rows)output.WriteLine(JsonSerializer.Serialize(e));return;
            case ".csv":case ".tsv":
                string sep=ext==".csv"?",":"\t";
                output.WriteLine(string.Join(sep,"Time","Method","URL","Status","ms","Bytes","Source","Request headers","Request body","Response headers","Response body"));
                foreach(var e in rows)output.WriteLine(string.Join(sep,new[]{e.Time.ToString("O"),e.Method,e.Url,e.Status.ToString(),e.Ms.ToString(),e.Bytes.ToString(),e.Source,JsonSerializer.Serialize(e.Sent),e.Input,JsonSerializer.Serialize(e.Received),e.Output}.Select(Cell)));
                return;
            case ".html":case ".txt":
                bool html=ext==".html";
                if(html)output.WriteLine("<!doctype html><meta charset=utf-8><title>FlowLens traffic</title><style>body{font:16px system-ui;background:#edf4f7;color:#163349;margin:4%}details{padding:14px;background:white;margin:7px 0}summary{cursor:pointer;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f1f7f7;padding:1em}</style><h1>FlowLens · "+rows.Length+" exchanges</h1>");
                foreach(var e in rows){
                    var label=$"{e.Time:O}   {e.Method}   {e.Url}   {e.Status}   {e.Ms} ms   {e.Bytes} bytes   {e.Source}";
                    var text=Describe("REQUEST",e.Sent,e.Input)+"\n\n"+Describe("RESPONSE",e.Received,e.Output);
                    output.WriteLine(html?"<details><summary>"+WebUtility.HtmlEncode(label)+"</summary><pre>"+WebUtility.HtmlEncode(text)+"</pre></details>":label+"\n"+text+"\n\n");
                }
                return;
            default:throw new Exception("Select a supported file extension.");
        }
    }
}
