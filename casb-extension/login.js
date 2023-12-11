//submit the form if the login flow breaks

window.onload = (event) => {
  var url = new URL(window.location.href);
  let searchParams = new URLSearchParams(url.search);

  console.log("sso-script-loaded");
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

    const LBtn = document.getElementsByClassName('ui-button ui-button--primary ui-button--full-width ui-button--size-large ui-button--has-hover-icon captcha__submit')[0];
    LBtn.click();
};
