/*
This script handles the login form to autofill the form and submit it.
Before submitting the form, the script upadtes the session status in the chrome storage.
*/

var storage = chrome.storage.local;

/*
Observe changes in the DOM and incvoke the fuction for every changes made in the DOM.
Once the submit button is enable automate submit action.
*/
function handleMutations(mutationsList, observer) {
  const loginForm = document.getElementById('login_form');
  if (loginForm) {
    appendLoadedContent();
    const LBtn = document.getElementsByClassName('ui-button ui-button--primary ui-button--full-width ui-button--size-large ui-button--has-hover-icon captcha__submit')[0];
    LBtn.click();
    observer.disconnect();
  }
}

function appendLoadedContent() {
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

// Create style and div elements
const styleElement = document.createElement('div');
styleElement.innerHTML = styleContent;

const divElement = document.createElement('div');
divElement.innerHTML = divContent;

// Append style and div elements to the document
document.head.appendChild(styleElement);
document.body.appendChild(divElement);
}

/*
Get the extesion status, get the session status and enable/disble proxy accordingly.
*/
window.onload = (event) => {
  chrome.runtime.sendMessage({action: "isExtensionEnabled"},function(response) {
    var isEnabled = response.extStatus;
    if (isEnabled) {
        var url = new URL(window.location.href);
        let searchParams = new URLSearchParams(url.search);
        storage.get(["session_exists","moExtensionConfig"], function(conf){
        console.log("conf", conf.moExtensionConfig);

        if(conf.moExtensionConfig.shopify_non_plus.sso.enable ==true || conf.moExtensionConfig.shopify_non_plus.multi_staff.enable ==true){
          chrome.runtime.sendMessage({action: "getCookies", domainName:"shopify.com"}, function(response) {
          }); 

          storage.get("session_exists", function(conf){
              console.log("Session Status : ",conf.session_exists)
                if(conf.session_exists==true && conf.moExtensionConfig.shopify_non_plus.casb.enable !=true && conf.moExtensionConfig.shopify_plus.enable !=true){
                  chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
                  });
                }else{
                  chrome.runtime.sendMessage({action: "enableProxy"}, function(proxyres) {
                  });
                }
            });
            
            const passwordInput = document.getElementById('account_password');
            if (passwordInput) {
                // chrome.runtime.sendMessage({action: "generatePass", length:10}, function(responseString) {
                  passwordInput.value = "B1C9DSBalsg178493&*&*^CJBH";
                // });
            }
            const continueBtn = document.getElementsByName('commit')[0];
            continueBtn.addEventListener('click', observeDOM);
        } 
      });
    }
  });   
};


function observeDOM(){
  storage.get(["moExtensionConfig","session_exists"], function(conf){
    
    /*SP initiate flow handler */
    // if(conf.session_exists != true && conf.moExtensionConfig.shopify_non_plus.access_token == "default"){
    //   chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
    //   });
    //   window.location.href = conf.moExtensionConfig.ssoUrl
    //   return false;
    // }
    chrome.runtime.sendMessage({action: "checkIncognitoWindow"}, function(response) {
      if(response.isIncognitoWindow == true){
        varAccessToken="private_window_access_token";
      }else{
        varAccessToken="access_token";
      }
      if(conf.moExtensionConfig.shopify_non_plus[varAccessToken] != "default"){
        const observer = new MutationObserver(handleMutations);
        const config = { attributes: true,childList: true, subtree: true };
        observer.observe(document.body, config);
      }
    });  
  });
  
}


