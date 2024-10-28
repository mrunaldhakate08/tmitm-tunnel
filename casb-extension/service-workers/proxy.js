//enable scap proxy script
function FindProxyForURL(url, host) {
  proxyWildCards = "";
  if (shExpMatch(host, proxyWildCards))
    return "PROXY localscap.miniorange.com:4433";
  return "DIRECT";
}

//disable scap proxy script
function disableProxyScript(url) {
  return "DIRECT";
}