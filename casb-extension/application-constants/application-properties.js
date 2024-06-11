const app_constants = {
    atlassian:{
        mo_proxy_token_name :"MOPROXYTOKEN-ATLASSIAN",
        mo_proxy_cookie_domain:"atlassian.com",
        app_session_cookie_name:"cloud.session.token",
        app_session_cookie_domain:"id.atlassian.com",
        mo_uuid_cookie_name:"MOUUID-ATLASSIAN",
        mo_uuid_header_name:"mo-user-uuid"
    },
    shopify:{
        mo_proxy_token_name :"MOPROXYTOKEN-SHOPIFY",
        mo_proxy_cookie_domain:"shopify.com",
        primary_app_session_cookie_name:"_identity_session",
        secondary_app_session_cookie_name:"logged_in",
        tertiary_app_session_cookie_name:"koa.sid",
        app_session_cookie_domain:"shopify.com",
        mo_scap_email_cookie_name:"MO_EMAIL"
    },
    office365:{
        mo_proxy_token_name :"MOPROXYTOKEN-OFFICE365",
        mo_proxy_cookie_domain:"login.microsoftonline.com",
        primary_app_session_cookie_name:"OhpAuth",
        secondary_app_session_cookie_name:"ESTSAUTHPERSISTENT",
        app_session_cookie_domain:"www.office.com",
        mo_scap_email_cookie_name:"MO_EMAIL"
    },
    mo_custom_auth_header_name:"Mo-Access-Auth"
}