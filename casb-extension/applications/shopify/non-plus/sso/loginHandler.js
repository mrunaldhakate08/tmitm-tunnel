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
      const passwordInput = document.getElementById('account_password');
      if (passwordInput) {
        appendLoaded();
        // chrome.runtime.sendMessage({action: "generatePass", length:10}, function(responseString) {
          passwordInput.value = "B1C9DSBalsg178493&*&*^CJBH";
        // });
      }

      chrome.runtime.sendMessage({action: "getCookies",domainName:"shopify.com"}, function(response) {
      }); 
        
        storage.get("session_exists", function(conf){
            if(conf.session_exists==true){
              chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
              });
            }
        });
        
        const LBtn = document.getElementsByClassName('ui-button ui-button--primary ui-button--full-width ui-button--size-large ui-button--has-hover-icon captcha__submit')[0];
        const observer = new MutationObserver(handleMutations);
        const config = { attributes: true,childList: true, subtree: true };
        observer.observe(LBtn, config);
      }
    });
};
