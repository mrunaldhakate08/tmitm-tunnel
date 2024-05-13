window.onload = (event) => {
    console.log("parent-script loaded");
    var url = new URL(window.location.href);
    let searchParams = new URLSearchParams(url.search);

    if (Array.from(searchParams).length > 0){
        let RelayState = searchParams.get('relaystate');
        if(RelayState == "shopify_non_plus"){
            chrome.runtime.sendMessage({action: "getCookies"}, function(response) {
            });
            let session_exists=true;
            storage.get(["identity_session_cookie","sid_cookie"], function(cookies){
            session_exists = cookies.identity_session_cookie && cookies.sid_cookie;
            chrome.storage.local.set({
                "session_exists":session_exists,
                }, function() {
                console.log("session exists", session_exists);
                });
                if(session_exists){
                    chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
                });
                }else{
                    console.log("session_exists", session_exists)
                    let jwt_value=searchParams.get('mojwt');
                    console.log("jwt",jwt_value);
                    extensionConfig = {
                        jwt: jwt_value,
                      }
                      storage.set({ moExtensionConfig: extensionConfig }, () => {
                        console.log('Configuration saved', jwt_value);
                      });
                }
            });
        }
    }
}