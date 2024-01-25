from mitmproxy import http, ctx
import re
import jwt
import fnmatch
from jwt.exceptions import InvalidSignatureError


output_file_path_resp = "resp_headers_log.txt"
output_file_path_req = "req_headers_log.txt"
secret="ufiabvuerhauqweq329q0f3258rfjiwA23H239FIPQAW"



def check_isCasb_domain(hostname, patterns):
    return any(fnmatch.fnmatch(hostname, pattern) for pattern in patterns)

# Example usage
shopifyCasbDomainList = ['admin.shopify.com', '*.shopifycloud.com','*.shopifyapps.com','*.shopifysvc.com']

def validateAndDecodeJWT(jwtToken):
    try:
        # Decode and verify JWT
        decoded = jwt.decode(jwtToken, secret, algorithms=["HS256"])
        print("Decoded JWT: ", decoded)
        return decoded
    except (InvalidSignatureError, KeyError, Exception) as e:
        print(f"Error decoding JWT: {e}")
        return None


def split_cookies(cookie_string):
    # This pattern looks for the start of a new cookie, 
    # followed by common cookie attributes
    pattern = r"(?<=, )(?=[^;,]+?=)"

    # Use regex to find the indices where a new cookie starts
    starts = [0] + [match.start() for match in re.finditer(pattern, cookie_string)]

    # Extract the cookies using the indices
    cookies = [cookie_string[starts[i]:starts[i+1]] for i in range(len(starts)-1)]
    cookies.append(cookie_string[starts[-1]:])

    # Trim and format cookies
    cookies = [f"{cookie.strip()}" for cookie in cookies]

    return cookies

def RotateR(s):
    # Rotates the string two places to the right
    if len(s) < 2:  # If the string is too short, no rotation is possible
        return s
    return s[-2:] + s[:-2]

def RotateL(s):
    # Rotates the string two places to the left
    if len(s) < 2:  # If the string is too short, no rotation is possible
        return s
    return s[2:] + s[:2]

def checkAccessControl(token,IP):
    print(token)
    if IP in token['restriction-policies'][0]['config']:
        return True
    return False

def getAccess(flow):
    access = False
    # Check if 'X-Access-Auth' header is present
    print("Access Host : ",flow.request.host)
    if flow.request.pretty_url == "https://admin.shopify.com/login":
        return true
    elif check_isCasb_domain(flow.request.host,shopifyCasbDomainList):
        if 'X-Access-Auth' in flow.request.headers:
            print('X-Access-Auth',flow.request.headers['X-Access-Auth'])
            token = validateAndDecodeJWT(flow.request.headers['X-Access-Auth'])
            if token is None:
                print('token ',token )
                access =  False
            else:
                print('token ',token )
                IP = flow.client_conn.address[0]
                print('IP ',IP)
                access = checkAccessControl(token,IP)
                print('access ',access )
    else:
        access = True
        print('access by host ',access )
    return access        


def requestheaders(flow: http.HTTPFlow) -> None:
    # Access the request headers
    headers = flow.request.headers
    accessControl = getAccess(flow)
    print("accessControl: ",accessControl)

    if flow.request.host=="admin.shopify.com" and "_shopify_y" not in headers['Cookie'] and  "_shopify_s" not in headers['Cookie']:
        pass
    elif accessControl:
        print("Check-2")
        with open(output_file_path_req, 'a') as file:
            file.write("########################################\n")
            file.write(f"flow.request: {flow.request.host}\n")
            file.write(f"Request URL: {flow.request.pretty_url}\n")
            file.write("Cookies Headers:\n")
            # Accessing cookies
            if 'Cookie' in headers:
                cookies = headers['Cookie']
                file.write("Original Cookies:\n")
                file.write(f"  {cookies}\n")
                updated_cookies = []
                # Splitting the cookie string into individual cookies
                for cookie in cookies.split(','):
                    file.write(f"  {cookie}\n")
                    cookie = cookie.strip()
                    if '=' in cookie:
                        cookie_name, cookie_value = cookie.split('=', 1)
                        # Update the cookie value
                        # if cookie_name in target_cookies:
                        updated_value = RotateR(cookie_value)
                        updated_cookies.append(f"{cookie_name}={updated_value}")
                # Join updated cookies into a single string
                updated_cookie_string = '; '.join(updated_cookies)
                # Update the Cookie header
                flow.request.headers['Cookie'] = updated_cookie_string
                flow.request.headers.add('x-forwaded-for',flow.client_conn.address[0])
                file.write("Updated Cookies:\n")
                file.write(f"  {updated_cookie_string}\n")
            file.write("Request Headers:\n")
            for header, value in headers.items():
                file.write(f"{header}: {value}\n")
            file.write("\n")
            file.write("########################################")
    else:
        flow.response = http.Response.make(
            403,  # status code
            b"You are forbidden to access this resource.",  # content
            {"Content-Type": "text/html"}  # headers
        )
        return





def responseheaders(flow: http.HTTPFlow) -> None:
    headers = flow.response.headers
    
    with open(output_file_path_resp, 'a') as file:
        file.write("########################################\n")

        if 'Set-Cookie' in headers:
            file.write("Orignal Cookies:\n")
            file.write(f"  {headers['Set-Cookie']}\n")
            orignalSetCookie = headers['set-cookie']
            del flow.response.headers['Set-Cookie']
            updated_cookies = split_cookies(orignalSetCookie)

            for i in range(len(updated_cookies)):
                updated_cookie_value = []
                print(updated_cookies[i])
                cookie_split = updated_cookies[i].split(";")
                cookie_name, cookie_value = cookie_split[0].split('=', 1)
                updated_value = RotateL(cookie_value)
                cookie_split[0] = f"{cookie_name}={updated_value}"
                headers.add("set-cookie", ";".join(cookie_split))

            file.write("Modified Cookies:\n")
            file.write(f"  {headers['Set-Cookie']}\n")


        file.write(f"flow.request: {flow.request.host}\n")
        file.write(f"Request URL: {flow.request.pretty_url}\n")
        for header, value in headers.items():
                file.write(f"{header}: {value}\n")
        file.write("\n")
        file.write("########################################")
    
    

def start():
    ctx.master.addons.add(requestheaders)
    ctx.master.addons.add(responseheaders)