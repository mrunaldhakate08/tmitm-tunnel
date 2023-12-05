var storage = chrome.storage.local;

function handleMutations(mutationsList, observer) {
  document.body.style.display="none";
  const loginButton = document.getElementById('login_form');
  if (loginButton) {
    const LBtn = document.getElementsByClassName('ui-button ui-button--primary ui-button--full-width ui-button--size-large ui-button--has-hover-icon captcha__submit')[0];
    LBtn.click();
    observer.disconnect();
  }
}

window.onload = (event) => {
  var url = new URL(window.location.href);

  chrome.runtime.sendMessage({action: "getCookies"}, function(response) {
  }); 
    
    let enableProxy=true;
    storage.get(["identity_session_cookie","sid_cookie"], function(cookies){
      enableProxy = !(cookies.identity_session_cookie && cookies.sid_cookie);
      chrome.storage.local.set({
        "enableProxy":enableProxy,
        }, function() {
          console.log("Proxy status", enableProxy);
        });
        if(enableProxy){
          chrome.runtime.sendMessage({action: "enableProxy"}, function(proxyres) {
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
  document.body.style.display="none";
  const observer = new MutationObserver(handleMutations);
  const config = { attributes: true,childList: true, subtree: true };
  observer.observe(document.body, config);
}




