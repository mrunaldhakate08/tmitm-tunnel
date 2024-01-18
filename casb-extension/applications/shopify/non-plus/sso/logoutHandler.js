/*
Script triggers for the logout action.
The script has following functionalities.
  - Clear all the cookies for shopify domain and subdomains.
  - Update the local storage and chrome storage with the JWT access token value as default.
*/
var storage = chrome.storage.local;


/*
Remove the session cookies from extension storage and local storage.
*/
window.onload = (event) => {
  chrome.runtime.sendMessage({action: "isExtensionEnabled"},function(response) {
    var isEnabled = response.extStatus;

    if (isEnabled) {
        storage.get("moExtensionConfig", function (conf) {
          if(conf.moExtensionConfig){
            //remove access-token
            chrome.runtime.sendMessage({action: "checkIncognitoWindow"}, function(response) {
              if(response.isIncognitoWindow == true){
                varAccessToken="private_window_access_token";
                localStorage.setItem('private-window-x-access', 'default');
              }else{
                varAccessToken="access_token";
              }
              conf.moExtensionConfig.shopify_non_plus[varAccessToken] = "default";
              conf.moExtensionConfig.shopify_plus[varAccessToken] = "default";
              storage.set({ moExtensionConfig: conf.moExtensionConfig }, () => {
                console.log('Configuration updated...');
              });
            });    
          }
        })

        //update the local storage
        localStorage.setItem('x-access', 'default');
        
        //remove all the cookies
        chrome.runtime.sendMessage({action: "removeCookies", domain:"shopify.com"}, function() {
          console.log("cookies cleared..")
        });
    }
  });    
};
