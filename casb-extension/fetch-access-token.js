// Initializing the storage to set the Access token
var storage = chrome.storage.local;

// We are targeting the window onload page event to get the value of JWT
window.onload = (event) => {
  var storedValue = localStorage.getItem('x-access');
    
  console.log("storedValue: ",storedValue)

  storage.get("moExtensionConfig", async function (conf) {
    if (conf.moExtensionConfig.jwt == "default" && storedValue != null ){
      extensionConfig = {
        jwt: storedValue,
      }
      storage.set({ moExtensionConfig: extensionConfig }, () => {
        console.log('Configuration saved', storedValue);
      }); 
    }
    
    if (conf.moExtensionConfig.jwt != "default" && storedValue == null ){
      localStorage.setItem('x-access', conf.moExtensionConfig.jwt);    
    }
  })

  var local_identity_session_cookie = localStorage.getItem('identity_session_cookie');
  var local_sid_cookie = localStorage.getItem('sid_cookie');
  storage.get(["identity_session_cookie","sid_cookie"], async function (cookies) {

    if(cookies.identity_session_cookie!=undefined && cookies.sid_cookie!=undefined && local_identity_session_cookie==null && local_sid_cookie==null){
      localStorage.setItem('identity_session_cookie', cookies.identity_session_cookie);    
      localStorage.setItem('sid_cookie', cookies.sid_cookie);    
    }
    if(cookies.identity_session_cookie==undefined && cookies.sid_cookie==undefined && local_identity_session_cookie!=null && local_sid_cookie!=null){
      
      storage.set({
        "identity_session_cookie":local_identity_session_cookie,
        "sid_cookie":local_sid_cookie
        }, function() {
        });
      localStorage.setItem('identity_session_cookie', cookies.identity_session_cookie);    
      localStorage.setItem('sid_cookie', cookies.sid_cookie);
    }
  });

};



