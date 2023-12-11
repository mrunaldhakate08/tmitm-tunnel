window.onload = (event) => {
    var url = new URL(window.location.href);
    let searchParams = new URLSearchParams(url.search);

    if (Array.from(searchParams).length > 0){
        let RelayState = searchParams.get('relaystate');
        if(RelayState == "shopify_non_plus"){
            chrome.runtime.sendMessage({action: "getCookies"}, function(response) {
            });

            storage.get("session_exists", function(sessionconf){
                if(sessionconf.session_exists == true){
                    chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
                });
                }else{
                    console.log("Session not found - session_exists: ", sessionconf.session_exists)
                    let jwt_value=searchParams.get('mojwt');
                    extensionConfig = {
                        shopify_plus: {
                            casb: {
                              enable: false,
                              access_token: "default"
                            }
                          },
                          shopify_non_plus: {
                            casb: {
                              enable: false,
                              access_token: "default"
                            },
                            sso: {
                              enable: true,
                              access_token: jwt_value,
                            }
                          }
                      }
                      storage.set({ moExtensionConfig: extensionConfig }, () => {
                        console.log('Configuration saved', extensionConfig.shopify_non_plus.sso.access_token);
                      });
                      chrome.runtime.sendMessage({action: "enableProxy"}, function(proxyres) {
                    });
                }
            });
        }
    }
}