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


  var local_session_flag = localStorage.getItem('session_exists');
  storage.get(["session_exists"], async function (cookies) {

    if(cookies.session_exists!=undefined && local_session_flag==null){
      localStorage.setItem('session_exists', cookies.session_exists);    
    }
    if(cookies.session_exists==undefined && local_session_flag!=null){
      
      storage.set({
        "session_exists":local_session_flag,
        }, function() {
        });
    }
  });
};



