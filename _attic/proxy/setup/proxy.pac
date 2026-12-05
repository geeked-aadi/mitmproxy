// Proxy Auto-Config (PAC) routing only allowlisted LLM hosts through the edge proxy.
function FindProxyForURL(url, host) {
  var h = host.toLowerCase();
  var allowlisted = [
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "chatgpt.com",
    "chat.openai.com",
    "claude.ai",
    "gemini.google.com"
  ];
  for (var i = 0; i < allowlisted.length; i++) {
    if (h === allowlisted[i]) {
      return "PROXY 127.0.0.1:8080; DIRECT";
    }
  }
  return "DIRECT";
}
