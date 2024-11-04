//enable scap proxy script
function FindProxyForURL(url, host) {
  proxyWildCards = "";
  if (shExpMatch(host, proxyWildCards))
    return "PROXY scap.miniorange.com:443";
  return "DIRECT";
}

//disable scap proxy script
function disableProxyScript(url) {
  return "DIRECT";
}