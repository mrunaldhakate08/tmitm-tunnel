/*
This script triggers for /login endpoint.
The script is usually invokes if the lookup flow breaks due to captcha and browser loads the /login.
The script has follwing functionality :
  - Get the password feild, fill it with random password and submit the form.   
*/
var storage = chrome.storage.local;

//observe changes in the DOM and click on the login button as soon as the button is enabled
function handleMutations(mutationsList, observer) {
    const LBtn = document.getElementsByClassName('ui-button ui-button--primary ui-button--full-width ui-button--size-large ui-button--has-hover-icon captcha__submit')[0];
    LBtn.click();
    observer.disconnect();
}

function appendLoaded() {
  const styleContent = `
  <style>
    body > *:not(.mo-center) {
      display: none;
    }

    .mo-center {
      position: absolute;
      top: 50%;
      left: 50%;
      -ms-transform: translate(-50%, -50%);
      transform: translate(-50%, -50%);
    }

    .mo-loader {
      border: 16px solid #f3f3f3;
      border-radius: 50%;
      border-top: 16px solid #3498db;
      width: 120px;
      height: 120px;
      -webkit-animation: spin 2s linear infinite;
      animation: spin 2s linear infinite;
    }

    @-webkit-keyframes spin {
      0% { -webkit-transform: rotate(0deg); }
      100% { -webkit-transform: rotate(360deg); }
    }

    @keyframes spin {
      0% { transform: rotate(0deg); }
      100% { transform: rotate(360deg); }
    }
  </style>
`;

// HTML content for the loader
const divContent = `
  <div class='mo-center'>
    <div class='mo-loader'></div>
  </div>
`;

const styleElement = document.createElement('div');
styleElement.innerHTML = styleContent;

const divElement = document.createElement('div');
divElement.innerHTML = divContent;

document.head.appendChild(styleElement);
document.body.appendChild(divElement);
}


/*
Check the extension status if enabled or not
Check for the session cookies, if session exists disble the proxy.
If session does not exists, enter the password automate the submit action
/lookup is triggered before /login and proxy is enabled at lookupHandler.js if the session does not exists.
*/
window.onload = (event) => {
  chrome.runtime.sendMessage({action: "isExtensionEnabled"},function(response) {
    var isEnabled = response.extStatus;
    if (isEnabled) {
      storage.get(["session_exists","moExtensionConfig"], function(conf){

        if(conf.moExtensionConfig.shopify_non_plus.sso.enable ==true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable ==true){
          
          //get moproxy token cookie value for shopify
          chrome.runtime.sendMessage({action: "getCookieValue", cookie_domain:app_constants.shopify.mo_proxy_cookie_domain, cookie_name:app_constants.shopify.mo_proxy_token_name}, function(cookies) {
            //handle proxy on/off on the basis of enabled features if session exists 
            if(conf.session_exists==true){
              
              //handle CASB
              if( conf.moExtensionConfig.shopify_non_plus.casb.enable ==true && conf.moExtensionConfig.shopify_plus.enable ==true){
                chrome.runtime.sendMessage({action: "enableProxy"}, function(proxyres) {
                });
              }else if( conf.moExtensionConfig.shopify_non_plus.sso.enable ==true && conf.moExtensionConfig.shopify_non_plus.multi_staff.enable ==true){
                //disable proxy in other cases
                chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
                });
              }
              }
              else if(conf.session_exists != true && cookies.cookie_value != "default"){

                //Auto fill dummy password
                var pass_inputs=document.querySelectorAll('input[type="password"]');
                if (pass_inputs.length==1) {
                  const passwordInput = pass_inputs[0];
                  passwordInput.value = 'dwfuiqeAGIPQ32U9R132FJOJ592C@$';
                }
                
                try{
                  const LBtn = document.getElementsByClassName('ui-button ui-button--primary ui-button--full-width ui-button--size-large ui-button--has-hover-icon captcha__submit')[0];
                  const observer = new MutationObserver(handleMutations);
                  const config = { attributes: true,childList: true, subtree: true };
                  observer.observe(LBtn, config);
                }catch(error){
                  console.log("error occured while observing mutations")
                }
            }
          }); 
        } 
      });
      }
    });
};
