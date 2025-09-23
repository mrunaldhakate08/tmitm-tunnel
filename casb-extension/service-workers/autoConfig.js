//enable scap proxy script
function FindProxyForURL(url, host) {
  proxyWildCards = "";
  if (shExpMatch(host, proxyWildCards))
    return "PROXY CASB_PROXY_ENDPOINT:443";
  if (shExpMatch(host, "endpointdefence.com"))
    return "PROXY localhost:11119";
  return "DIRECT";
}

//disable scap proxy script
function disableProxyScript(url) {
  return "DIRECT";
}