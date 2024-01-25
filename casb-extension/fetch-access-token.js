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

};



