#!/usr/bin/env python3
"""Evidence-oriented static semantic audit of JADX Java and Apktool Smali."""
import collections, json, re, sys
from pathlib import Path
import xml.etree.ElementTree as ET

root = Path(sys.argv[1] if len(sys.argv) > 1 else "work/output")
out = root / "deep-audit"
out.mkdir(parents=True, exist_ok=True)
java = list((root / "jadx").rglob("*.java"))
smali = list((root / "apktool").glob("smali*/**/*.smali"))
files = java + smali
domains = {
 "download_extraction": r"download|extract|googlevideo|videourl|streamurl|m3u8|mpd|itag|downloadtask",
 "browser_video_discovery": r"webview|javascriptinterface|browser|videodetail|player|playback|stream|m3u8|mpd",
 "ads": r"admob|facebook.?ads|app.?lovin|mopub|pangle|gdt|interstitial|rewarded|native.?ad|placement",
 "network_api": r"okhttp|retrofit|volley|httpurlconnection|websocket|interceptor|baseurl|endpoint|api/",
 "accounts_sessions": r"account|login|signin|oauth|token|session|cookie|credential|authorization",
 "configuration_update_security": r"force.?upgrade|force.?update|version.?check|remote.?config|config|signature|certificate|integrity",
 "storage_media_native": r"sqlite|roomdatabase|sharedpreferences|downloadmanager|mediacodec|exoplayer|ijkplayer|ffmpeg|native"
}
patterns = {
 "url": re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{5,}", re.I),
 "api": re.compile(r"""["'](/(?:api|v[0-9]+|graphql|oauth|download|extract)[A-Za-z0-9_./?&={}%-]*)["']""", re.I),
 "jclass": re.compile(r"^\s*(?:public|protected|private)?\s*(?:final\s+|abstract\s+)?class\s+([A-Za-z_$][\w$]*)", re.M),
 "sclass": re.compile(r"^\.class\s+.*?\s(L[^;]+;)", re.M),
 "smethod": re.compile(r"^\.method\s+([^\n]+)", re.M)
}
class_index, method_index = [], []
urls, apis = set(), set()
domain_files = collections.defaultdict(set)
evidence = collections.defaultdict(list)
term_map = {
 "download_extraction": r"download|extract|googlevideo|videourl|streamurl|m3u8|mpd|itag|mime.?type|content.?length|range|downloadtask",
 "browser_video_discovery": r"webview|javascriptinterface|shouldinterceptrequest|onloadresource|videodetail|player|playback|m3u8|mpd",
 "ads": r"admob|facebook.?ads|app.?lovin|mopub|pangle|gdt|interstitial|rewarded|native.?ad|placement|loadad|showad",
 "network_api": r"okhttp|retrofit|volley|httpurlconnection|interceptor|baseurl|authorization|user.?agent|cookie|graphql",
 "accounts_sessions": r"oauth|login|signin|access.?token|refresh.?token|session|cookie|credential",
 "configuration_update_security": r"force.?upgrade|force.?update|version.?check|remote.?config|signature|certificate|integrity",
 "storage_media_native": r"downloadmanager|mediacodec|exoplayer|ijkplayer|ffmpeg|sqlite|sharedpreferences|roomdatabase|\\.so"
}
for p in files:
    try: text = p.read_text(encoding="utf-8", errors="replace")
    except Exception: continue
    rel = str(p.relative_to(root))
    if p.suffix == ".java":
        class_index += [{"class":m.group(1),"file":rel} for m in patterns["jclass"].finditer(text)]
        for n,line in enumerate(text.splitlines(),1):
            if re.search(r"\b(public|protected|private)\b.*\([^;]*\)\s*(?:throws [^{]+)?\s*\{?\s*$", line) and not re.search(r"\b(if|for|while|switch|catch|new)\b",line):
                method_index.append({"file":rel,"line":n,"signature":line.strip()[:240]})
    else:
        class_index += [{"class":m.group(1),"file":rel} for m in patterns["sclass"].finditer(text)]
        method_index += [{"file":rel,"line":text.count("\n",0,m.start())+1,"signature":m.group(1)[:240]} for m in patterns["smethod"].finditer(text)]
    for u in patterns["url"].findall(text): urls.add((rel,u.rstrip(").,;\"'")))
    for a in patterns["api"].findall(text): apis.add((rel,a))
    low = (rel + "\n" + text).lower()
    for name,rx in domains.items():
        if re.search(rx,low): domain_files[name].add(rel)
    for name,rx in term_map.items():
        pat = re.compile(rx,re.I)
        if len(evidence[name]) < 1800:
            for n,line in enumerate(text.splitlines(),1):
                if pat.search(line):
                    evidence[name].append({"file":rel,"line":n,"text":line.strip()[:360]})
                    if len(evidence[name]) >= 1800: break

manifest = {"available":False,"package":None,"permissions":[],"activities":[],"services":[],"receivers":[],"providers":[]}
mf = root / "apktool" / "AndroidManifest.xml"
if mf.exists():
    try:
        m = ET.parse(mf).getroot()
        ns = "{http://schemas.android.com/apk/res/android}"
        manifest.update({"available":True,"package":m.attrib.get("package"),"versionCode":m.attrib.get(ns+"versionCode"),"versionName":m.attrib.get(ns+"versionName")})
        for tag in ("uses-permission","uses-permission-sdk-23"):
            manifest["permissions"] += [x.attrib.get(ns+"name","") for x in m.findall(tag)]
        app = m.find("application")
        if app is not None:
            for tag,key in (("activity","activities"),("service","services"),("receiver","receivers"),("provider","providers")):
                manifest[key] = [x.attrib.get(ns+"name","") for x in app.findall(tag)]
    except Exception as exc: manifest["parse_error"] = str(exc)

for name,records in evidence.items():
    (out/(name+".json")).write_text(json.dumps(records,indent=2,ensure_ascii=False))
    lines = ["# "+name.replace("_"," ").title()+" evidence candidates","",
      "Static matches only: these do not prove reachability or runtime execution.",""]
    lines += ["- "+x["file"]+":"+str(x["line"])+" — "+x["text"] for x in records]
    (out/(name+".md")).write_text("\n".join(lines)+"\n")
(out/"url_and_host_candidates.json").write_text(json.dumps([{"file":f,"value":u} for f,u in sorted(urls)],indent=2))
(out/"api_path_candidates.json").write_text(json.dumps([{"file":f,"value":u} for f,u in sorted(apis)],indent=2))
(out/"manifest_components.json").write_text(json.dumps(manifest,indent=2))
(out/"class_index.json").write_text(json.dumps(class_index,indent=2))
(out/"method_signature_candidates.json").write_text(json.dumps(method_index,indent=2))
summary = {
 "java_files":len(java),"smali_files":len(smali),"class_candidates":len(class_index),
 "method_signature_candidates":len(method_index),"url_candidates":len(urls),"api_path_candidates":len(apis),
 "manifest":manifest,"candidate_files_by_domain":{k:len(v) for k,v in domain_files.items()},
 "limitations":["JADX output is reconstructed source; verify critical behavior in Smali.",
 "Regex matches are evidence candidates, not a validated call graph.",
 "A URL/string reference does not prove a live network request.",
 "Native ELF inventories are not native decompilation.",
 "Reachability, reflection, dynamic loading and server-side behavior need further validation."]
}
(out/"DEEP_AUDIT_SUMMARY.json").write_text(json.dumps(summary,indent=2,ensure_ascii=False))
report = ["# SnapTube Deep Semantic Audit","",
"Evidence map over reconstructed Java, Smali and the decoded manifest.","",
"## Corpus","- Java files: "+str(len(java)),"- Smali files: "+str(len(smali)),
"- Class candidates: "+str(len(class_index)),"- Method signature candidates: "+str(len(method_index)),
"- URL candidates: "+str(len(urls)),"- API path candidates: "+str(len(apis)),"",
"## Manifest","- Package: "+str(manifest.get("package")),
"- Activities: "+str(len(manifest["activities"])),"- Services: "+str(len(manifest["services"])),
"- Receivers: "+str(len(manifest["receivers"])),"- Providers: "+str(len(manifest["providers"])),
"- Permissions: "+str(len(manifest["permissions"])),"","## Evidence files"]
report += ["- "+k+": "+str(len(v))+" candidate source files" for k,v in domain_files.items()]
report += ["","## Limits"]+["- "+x for x in summary["limitations"]]
report += ["","## Detailed reports"]+["- "+k+".md and "+k+".json" for k in evidence]
(out/"DEEP_AUDIT_REPORT.md").write_text("\n".join(report)+"\n")
print(json.dumps({k:summary[k] for k in ("java_files","smali_files","class_candidates","method_signature_candidates","url_candidates","api_path_candidates","candidate_files_by_domain")},indent=2))
