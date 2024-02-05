/*
Script will keep the access token value in chrome extension storage and local storge in sync with each other
*/

// Initializing the storage to set the Access token
var storage = chrome.storage.local;

// We are targeting the window onload page event to get the value of JWT
window.onload = (event) => {

  //update session status
  chrome.runtime.sendMessage({action: "getCookies",domainName:"shopify.com"}, function(response) {
  });
  //local storage is different for different windows
  var storedValue = localStorage.getItem('x-access');
    
  console.log("storedValue: ",storedValue)

  storage.get(["moExtensionConfig","overrideLocalStorage"], async function (conf) {
    chrome.runtime.sendMessage({action: "checkIncognitoWindow"}, function(response) {
      if(response.isIncognitoWindow == true){
        varAccessToken="private_window_access_token";
      }else{
        varAccessToken="access_token";
      }

      if(conf.moExtensionConfig.shopify_plus.enable == true){
        
        if(conf.overrideLocalStorage == true){
          localStorage.setItem('x-access', conf.moExtensionConfig.shopify_plus[varAccessToken]);    
        }else{

          if (conf.moExtensionConfig.shopify_plus[varAccessToken] == "default" && storedValue != null ){
            conf.moExtensionConfig.shopify_plus[varAccessToken] = storedValue; 
            storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
            }); 
          }
          else if (conf.moExtensionConfig.shopify_plus[varAccessToken] != "default" && (storedValue == null || storedValue == 'undefined') ){
            localStorage.setItem('x-access', conf.moExtensionConfig.shopify_plus[varAccessToken]);    
          }

        }
      }else if(conf.moExtensionConfig.shopify_non_plus.sso.enable == true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable == true || conf.moExtensionConfig.shopify_non_plus.casb.enable == true){
        if(conf.overrideLocalStorage == true){
          localStorage.setItem('x-access', conf.moExtensionConfig.shopify_non_plus[varAccessToken]);
        }
        else{
          if (conf.moExtensionConfig.shopify_non_plus[varAccessToken] == "default" && storedValue != null ){
            conf.moExtensionConfig.shopify_non_plus[varAccessToken] = storedValue; 
            storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
            }); 
          }
          if (conf.moExtensionConfig.shopify_non_plus[varAccessToken] != "default" && (storedValue == null || storedValue == 'undefined') ){
            localStorage.setItem('x-access', conf.moExtensionConfig.shopify_non_plus[varAccessToken]);    
          }
        }
      }
    });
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



