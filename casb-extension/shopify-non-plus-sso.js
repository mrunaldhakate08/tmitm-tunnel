var storage = chrome.storage.local;

function handleMutations(mutationsList, observer) {
  const loginForm = document.getElementById('login_form');
  if (loginForm) {
    console.log("appendLoadedContent")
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

window.onload = (event) => {
  var url = new URL(window.location.href);
  let searchParams = new URLSearchParams(url.search);

  chrome.runtime.sendMessage({action: "getCookies"}, function(response) {
  }); 
    
    let disableProxy=true;
    storage.get("session_exists", function(conf){
      console.log("Session Status : ",conf.session_exists)
        if(conf.session_exists==true){
          chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
          });
        }
    });
    
    const passwordInput = document.getElementById('account_password');
    if (passwordInput) {
      passwordInput.value = 'password';
    }
    const continueBtn = document.getElementsByName('commit')[0];
    continueBtn.addEventListener('click', observeDOM);
};


function observeDOM(){
  storage.get(["moExtensionConfig","session_exists"], function(conf){
    if(conf.session_exists != true && conf.moExtensionConfig.shopify_non_plus.sso.access_token == "default"){
      console.log(conf.session_exists, conf.moExtensionConfig.shopify_non_plus.sso.access_token)
      chrome.runtime.sendMessage({action: "disableProxy"}, function(proxyres) {
        window.location.href = "https://ajaylogin.xecurify.com/moas/login?id=289509&redirectUrl=https%3A%2F%2Fajaylogin.xecurify.com%2Fmoas%2Fidpinitiatedlogin%3Fsamlapplication%3DCustom%2BSAML%2BApp%26cname=ShopifyNonPlusPocMrunal";   
      });
    }
  });
  const observer = new MutationObserver(handleMutations);
  const config = { attributes: true,childList: true, subtree: true };
  observer.observe(document.body, config);
}


