const app_constants = {
    atlassian:{
        mo_proxy_token_name :"MOPROXYTOKEN-ATLASSIAN",
        mo_proxy_cookie_domain:"atlassian.com",
        app_session_cookie_name:"cloud.session.token",
        app_session_cookie_domain:"id.atlassian.com",
        mo_uuid_cookie_name:"MOUUID-ATLASSIAN",
        mo_uuid_header_name:"mo-user-uuid",
        app_login_endpoint:"/callback/login",
        app_logout_endpoint:"/logout",
        app_domainlist:"*atlassian.com|*atlassian.net|*us-east-1.prod.public.atl-paas.net|*prod.atl-paas.net|*media.atlassian.com|*services.atlassian.com|*cloudfront.net|*prod-east.frontend.public.atl-paas.net"
    },
    shopify:{
        mo_proxy_token_name :"MOPROXYTOKEN-SHOPIFY",
        mo_proxy_cookie_domain:"shopify.com",
        primary_app_session_cookie_name:"_identity_session",
        secondary_app_session_cookie_name:"logged_in",
        tertiary_app_session_cookie_name:"koa.sid",
        app_session_cookie_domain:"shopify.com",
        mo_scap_email_cookie_name:"MO_EMAIL",
        app_login_endpoint:"/login?rid=",
        app_logout_endpoint:"/logout",
        app_domainlist:"*shopify.com|*shopifycloud.com|*shopifyapps.com|*shopifysvc.com|http*admin.shopify.com/login*|*shopifyapps.com|*shopifysvc.com"
    },
    office365:{
        mo_proxy_token_name :"MOPROXYTOKEN-OFFICE365",
        mo_proxy_cookie_domain:"login.microsoftonline.com",
        primary_app_session_cookie_name:"OhpAuth",
        secondary_app_session_cookie_name:"ESTSAUTHPERSISTENT",
        app_session_cookie_domain:"www.office.com",
        mo_scap_email_cookie_name:"MO_EMAIL",
        app_login_endpoint:"/login.srf",
        app_logout_endpoint:"/logout",
        app_domainlist:"*microsoftonline.com|*office.com|*microsoft.com|*microsoft.net|*sharepoint.com|*sharepointonline.com|*microsoft365.com|*live.com|*msftauth.net|*msauth.net|*microsoftazuread-sso.com"
    },
    google:{
        mo_proxy_token_name :"MOPROXYTOKEN-GOOGLE",
        mo_proxy_cookie_domain:"google.com",
        app_session_cookie_name:"SID",
        app_session_cookie_domain:"google.com",
        mo_uuid_cookie_name:"MOUUID-GOOGLE",
        mo_uuid_header_name:"mo-user-uuid",
        app_login_endpoint:"/acs",
        app_logout_endpoint:"/Logout",
        app_domainlist:"*google.com|*.clients6.google.com|*clients6.google.com|*cloud.google.com |*docs.google.com |*google-analytics.com|*googletagmanager.com|*google.co.in|*googleusercontent.com|*google.co.uk|*google.ie|*usercontent.google.com|*accounts.youtube.com"
    },
    slack:{
        mo_proxy_token_name :"MOPROXYTOKEN-SLACK",
        mo_proxy_cookie_domain:"slack.com",
        app_session_cookie_name:"d",
        app_session_cookie_domain:"app.slack.com",
        mo_uuid_cookie_name:"MOUUID-SLACK",
        mo_uuid_header_name:"mo-user-uuid",
        app_login_endpoint:"/sso/saml",
        app_logout_endpoint:"/api/auth.signout",
        app_domainlist:"*slack.com|*slack-edge.com|*slackb.com|*slack-imgs.com|*slack-files.com"
    },
    mo_custom_auth_header_name:"Mo-Access-Auth"
}