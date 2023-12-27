// Initializing the storage to set the Access token
var storage = chrome.storage.local;

// We are targeting the window onload page event to get the value of JWT
window.onload = (event) => {

  //update session status
  chrome.runtime.sendMessage({action: "getCookies"}, function(response) {
  });
  var storedValue = localStorage.getItem('x-access');
    
  console.log("storedValue: ",storedValue)

  storage.get("moExtensionConfig", async function (conf) {
    if (conf.moExtensionConfig.shopify_non_plus.sso.access_token == "default" && storedValue != null ){
      extensionConfig = {
        shopify_non_plus: {
            access_token:storedValue,
        }
      }
      storage.set({ moExtensionConfig: extensionConfig }, () => {
        console.log('Configuration saved', storedValue);
        console.log('Updated extension config:',extensionConfig);
      }); 
    }
    
    if (conf.moExtensionConfig.shopify_non_plus.access_token != "default" && storedValue == null ){
      localStorage.setItem('x-access', conf.moExtensionConfig.shopify_non_plus.access_token);    
    }
  })


  var local_session_flag = localStorage.getItem('session_exists');
  storage.get(["session_exists"], async function (sessionStat) {

    if(sessionStat.session_exists!=undefined && local_session_flag!=sessionStat.session_exists){
      localStorage.setItem('session_exists', sessionStat.session_exists);    
    }
    if(sessionStat.session_exists==undefined && local_session_flag!=null){
      
      storage.set({
        "session_exists":local_session_flag,
        }, function() {
        });
    }
  });
};



