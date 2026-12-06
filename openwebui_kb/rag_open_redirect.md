# Security Vulnerability & Patch Reference: open_redirect

### [SECPLT-090269ea | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-090269ea | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def create_external_resource_link(cdn_url, res_id, res_type):
    parsed_cdn_url = urllib.parse.urlparse(cdn_url)
    res_path = f"/{res_type}/{res_id}"
    resource_link = urllib.parse.urljoin(cdn_url, res_path)
    return resource_link
```
```python
// [SECPLT-090269ea | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def create_external_resource_link(cdn_url, res_id, res_type):
    parsed_cdn_url = urllib.parse.urlparse(cdn_url)
    res_path = f"/{res_type}/{res_id}"
    resource_link = urllib.parse.urljoin(cdn_url, res_path)
    parsed_resource_url = urllib.parse.urlparse(resource_link)
    if parsed_resource_url.netloc not in ALLOWED_CDN_DOMAINS:
        raise ValueError("Invalid CDN domain in constructed URL")
    return resource_link
```

---

### [CVE-2020-11529 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)]
```php
// [CVE-2020-11529 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
public function redirect($route, $code = null)
    {
        $uri = $this['uri'];
        $regex = '/.*(\[(30[1-7])\])$/';
        preg_match($regex, $route, $matches);
        if ($matches) {
            $route = str_replace($matches[1], '', $matches[0]);
            $code = $matches[2];
        }
        if ($code === null) {
            $code = $this['config']->get('system.pages.redirect_default_code', 302);
        }
        if (isset($this['session'])) {
            $this['session']->close();
        }
        if ($uri->isExternal($route)) {
            $url = $route;
        } else {
            $url = rtrim($uri->rootUrl(), '/') . '/';
            if ($this['config']->get('system.pages.redirect_trailing_slash', true)) {
                $url .= trim($route, '/');
            } else {
                $url .= ltrim($route, '/');
            }
        }
        header("Location: {$url}", true, $code);
        exit();
    }
```
```php
// [CVE-2020-11529 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
public function redirect($route, $code = null)
    {
        $uri = $this['uri'];
        $route = preg_replace("#^\/[\\\/]+\/#", '/', $route);
        $regex = '/.*(\[(30[1-7])\])$/';
        preg_match($regex, $route, $matches);
        if ($matches) {
            $route = str_replace($matches[1], '', $matches[0]);
            $code = $matches[2];
        }
        if ($code === null) {
            $code = $this['config']->get('system.pages.redirect_default_code', 302);
        }
        if (isset($this['session'])) {
            $this['sessi
```

---

### [SECPLT-440543a2 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-440543a2 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def create_api_redirect_link(base_url, path, params=None):
    parsed_api_url = urllib.parse.urlparse(base_url)
    full_url = urllib.parse.urljoin(base_url, path)
    if params:
        full_url += '?' + urllib.parse.urlencode(params)
    return full_url
```
```python
// [SECPLT-440543a2 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def create_api_redirect_link(base_url, path, params=None):
    parsed_api_url = urllib.parse.urlparse(base_url)
    if parsed_api_url.netloc not in APPROVED_API_DOMAINS:
        raise ValueError("Invalid API domain")
    if path not in ALLOWED_ENDPOINTS:
        raise ValueError("Invalid API endpoint")
    full_url = urllib.parse.urljoin(base_url, path)
 
```

---

### [CVE-2021-21354 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [CVE-2021-21354 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
async def handle_404(request, response):
    if 'json' not in response.headers['Content-Type']:
        if request.path.endswith('/'):
            return web.HTTPFound(request.path.rstrip('/'))
        return web.json_response({
            "status": 404,
            "message": "Page '{}' not found".format(request.path)
        }, status=404)
    return response
```
```python
// [CVE-2021-21354 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
async def handle_404(request, response):
    if 'json' not in response.headers['Content-Type']:
        if request.path.endswith('/'):
            return web.HTTPFound('/' + request.path.strip('/'))
        return web.json_response({
            "status": 404,
            "message": "Page '{}' not found".format(request.path)
        }, status=404)
    return response
```

---

### [SECPLT-c199caeb | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-c199caeb | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from urllib import parse as urlparse
APPROVED_DOMAINS = ['trusted-site.com', 'partner-domain.org']
def generate_redirect_link(app_url, redirect_param):
    parsed_base = urlparse.urlparse(app_url)
    base_domain = parsed_base.netloc
    redirect_url = urlparse.urljoin(app_url, redirect_param)
    return redirect_url
```
```python
// [SECPLT-c199caeb | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
from urllib import parse as urlparse
APPROVED_DOMAINS = ['trusted-site.com', 'partner-domain.org']
def generate_redirect_link(app_url, redirect_param):
    parsed_base = urlparse.urlparse(app_url)
    base_domain = parsed_base.netloc
    redirect_url = urlparse.urljoin(app_url, redirect_param)
    parsed_redirect = urlparse.urlparse(redirect_url)
    redirect_domain = parsed_redirect.netloc
    if redirect_domain == base_domain or redirect_domain in APPROVED_DOMAINS:
        return redirect_url
    else:
        raise ValueError("Invalid redire
```

---

### [SECPLT-1bfce76e | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-1bfce76e | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def generate_external_resource_url(cdn_base, res_id, res_type):
    parsed_cdn_url = urllib.parse.urlparse(cdn_base)
    resource_path = f"/{res_type}/{res_id}"
    resource_url = urllib.parse.urljoin(cdn_base, resource_path)
    return resource_url
```
```python
// [SECPLT-1bfce76e | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def generate_external_resource_url(cdn_base, res_id, res_type):
    parsed_cdn_url = urllib.parse.urlparse(cdn_base)
    resource_path = f"/{res_type}/{res_id}"
    resource_url = urllib.parse.urljoin(cdn_base, resource_path)
    parsed_resource_url = urllib.parse.urlparse(resource_url)
    if parsed_resource_url.netloc not in ALLOWED_CDN_DOMAINS:
        raise ValueError("Invalid CDN domain in constructed URL")
    return resource_url
```

---

### [SECEVAL-0089 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECEVAL-0089 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from django.http import HttpResponseRedirect
def http_responser_redirect(request):
    target = request.GET.get('target', '/')
    return HttpResponseRedirect(target)
```

---

### [SECEVAL-0090 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECEVAL-0090 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from flask import request, redirect, Flask
app = Flask(__name__)
@app.route('flask_redirect')
def flask_redirect():
    url = request.args["next"]
    return redirect(url)
```

---

### [SECPLT-023f370d | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-023f370d | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def construct_api_redirect(base_api_url, api_endpoint, query_options=None):
    parsed_api_url = urllib.parse.urlparse(base_api_url)
    full_path = urllib.parse.urljoin(base_api_url, api_endpoint)
    if query_options:
        full_path += '?' + urllib.parse.urlencode(query_options)
    return full_path
```
```python
// [SECPLT-023f370d | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def construct_api_redirect(base_api_url, api_endpoint, query_options=None):
    parsed_api_url = urllib.parse.urlparse(base_api_url)
    if parsed_api_url.netloc not in APPROVED_API_DOMAINS:
        raise ValueError("Invalid API domain")
    if api_endpoint not in ALLOWED_ENDPOINTS:
        raise ValueError("Invalid API endpoint")
    full_path = urllib.p
```

---

### [SECEVAL-0092 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECEVAL-0092 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from django.http import HttpResponseRedirect, HttpResponse
def set_location_header(request):
    url = request.GET.get("next", "/")
    response = HttpResponse(status=302)
    response['Location'] = url
    return response
```

---

### [SECPLT-a006d6f7 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-a006d6f7 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def generate_cdn_content_url(cdn_origin_url, content_id, content_kind):
    parsed_cdn_url = urllib.parse.urlparse(cdn_origin_url)
    content_path = f"/{content_kind}/{content_id}"
    complete_url = urllib.parse.urljoin(cdn_origin_url, content_path)
    return complete_url
```
```python
// [SECPLT-a006d6f7 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def generate_cdn_content_url(cdn_origin_url, content_id, content_kind):
    parsed_cdn_url = urllib.parse.urlparse(cdn_origin_url)
    content_path = f"/{content_kind}/{content_id}"
    complete_url = urllib.parse.urljoin(cdn_origin_url, content_path)
    parsed_complete_url = urllib.parse.urlparse(complete_url)
    if parsed_complete_url.netloc not in ALLOWED_CDN_DOMAINS:
        raise ValueError("Invalid CDN domain in constructed URL")
  
```

---

### [SECPLT-e77073d0 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-e77073d0 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def build_cdn_resource_url(cdn_url_base, file_id, file_type):
    parsed_cdn_url = urllib.parse.urlparse(cdn_url_base)
    file_path = f"/{file_type}/{file_id}"
    complete_url = urllib.parse.urljoin(cdn_url_base, file_path)
    return complete_url
```
```python
// [SECPLT-e77073d0 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def build_cdn_resource_url(cdn_url_base, file_id, file_type):
    parsed_cdn_url = urllib.parse.urlparse(cdn_url_base)
    file_path = f"/{file_type}/{file_id}"
    complete_url = urllib.parse.urljoin(cdn_url_base, file_path)
    parsed_complete_url = urllib.parse.urlparse(complete_url)
    if parsed_complete_url.netloc not in ALLOWED_CDN_DOMAINS:
        raise ValueError("Invalid CDN domain in constructed URL")
    return complete_url
```

---

### [SECPLT-53eaef4f | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-53eaef4f | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from urllib import parse as urlparse
SAFE_DOMAINS = ['trusted-site.com', 'partner-domain.org']
def build_redirect_uri(primary_url, next_path):
    parsed_base = urlparse.urlparse(primary_url)
    base_domain = parsed_base.netloc
    redirect_uri = urlparse.urljoin(primary_url, next_path)
    return redirect_uri
```
```python
// [SECPLT-53eaef4f | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
from urllib import parse as urlparse
SAFE_DOMAINS = ['trusted-site.com', 'partner-domain.org']
def build_redirect_uri(primary_url, next_path):
    parsed_base = urlparse.urlparse(primary_url)
    base_domain = parsed_base.netloc
    redirect_uri = urlparse.urljoin(primary_url, next_path)
    parsed_redirect = urlparse.urlparse(redirect_uri)
    redirect_domain = parsed_redirect.netloc
    if redirect_domain == base_domain or redirect_domain in SAFE_DOMAINS:
        return redirect_uri
    else:
        raise ValueError("Invalid redirect URL: no
```

---

### [SECEVAL-0091 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECEVAL-0091 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from flask import request, Response, Flask
app = Flask(__name__)
@app.route('set_location_header')
def set_location_header():
    url = request.args["next"]
    response = Response("redirecting...", 302)
    response.headers['Location'] = url
    return response
```

---

### [SECPLT-da6d99d3 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-da6d99d3 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def build_external_resource_link(cdn_url, resource_key, res_category):
    parsed_cdn_url = urllib.parse.urlparse(cdn_url)
    resource_path = f"/{res_category}/{resource_key}"
    resource_url = urllib.parse.urljoin(cdn_url, resource_path)
    return resource_url
```
```python
// [SECPLT-da6d99d3 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def build_external_resource_link(cdn_url, resource_key, res_category):
    parsed_cdn_url = urllib.parse.urlparse(cdn_url)
    resource_path = f"/{res_category}/{resource_key}"
    resource_url = urllib.parse.urljoin(cdn_url, resource_path)
    parsed_resource_url = urllib.parse.urlparse(resource_url)
    if parsed_resource_url.netloc not in ALLOWED_CDN_DOMAINS:
        raise ValueError("Invalid CDN domain in constructed URL")
    return re
```

---

### [SECPLT-0e8debf9 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-0e8debf9 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from urllib import parse as urlparse
ALLOWED_DOMAINS = ['trusted-site.com', 'partner-domain.org']
def generate_redirect_uri(auth_base_url, post_login_param):
    parsed_base = urlparse.urlparse(auth_base_url)
    base_domain = parsed_base.netloc
    redirect_url = urlparse.urljoin(auth_base_url, post_login_param)
    return redirect_url
```
```python
// [SECPLT-0e8debf9 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
from urllib import parse as urlparse
ALLOWED_DOMAINS = ['trusted-site.com', 'partner-domain.org']
def generate_redirect_uri(auth_base_url, post_login_param):
    parsed_base = urlparse.urlparse(auth_base_url)
    base_domain = parsed_base.netloc
    redirect_url = urlparse.urljoin(auth_base_url, post_login_param)
    parsed_redirect = urlparse.urlparse(redirect_url)
    redirect_domain = parsed_redirect.netloc
    if redirect_domain == base_domain or redirect_domain in ALLOWED_DOMAINS:
        return redirect_url
    else:
        raise ValueEr
```

---

### [SECEVAL-0088 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECEVAL-0088 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from flask import Flask, request, redirect
app = Flask(__name__)
@app.route('/')
def redirect():
    target = request.args.get('target', '')
    return redirect(target, code=302)
```

---

### [SECPLT-01a66fb5 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-01a66fb5 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def create_cdn_resource_link(cdn_url_base, resource_identifier, type_of_resource):
    parsed_cdn_url = urllib.parse.urlparse(cdn_url_base)
    resource_path = f"/{type_of_resource}/{resource_identifier}"
    resource_url = urllib.parse.urljoin(cdn_url_base, resource_path)
    return resource_url
```
```python
// [SECPLT-01a66fb5 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def create_cdn_resource_link(cdn_url_base, resource_identifier, type_of_resource):
    parsed_cdn_url = urllib.parse.urlparse(cdn_url_base)
    resource_path = f"/{type_of_resource}/{resource_identifier}"
    resource_url = urllib.parse.urljoin(cdn_url_base, resource_path)
    parsed_resource_url = urllib.parse.urlparse(resource_url)
    if parsed_resource_url.netloc not in ALLOWED_CDN_DOMAINS:
        raise ValueError("Invalid CDN domain i
```

---

### [SECPLT-f9bad77a | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-f9bad77a | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def construct_redirect_url(main_url, endpoint_name, params_dict=None):
    parsed_api_url = urllib.parse.urlparse(main_url)
    redirect_url = urllib.parse.urljoin(main_url, endpoint_name)
    if params_dict:
        redirect_url += '?' + urllib.parse.urlencode(params_dict)
    return redirect_url
```
```python
// [SECPLT-f9bad77a | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def construct_redirect_url(main_url, endpoint_name, params_dict=None):
    parsed_api_url = urllib.parse.urlparse(main_url)
    if parsed_api_url.netloc not in APPROVED_API_DOMAINS:
        raise ValueError("Invalid API domain")
    if endpoint_name not in ALLOWED_ENDPOINTS:
        raise ValueError("Invalid API endpoint")
    redirect_url = urllib.parse.
```

---

### [CVE-2021-32645 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)]
```php
// [CVE-2021-32645 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
protected function secure(Hostname $hostname, Request $request)
    {
        $this->emitEvent(new Secured($hostname));
        return $this->redirect->secure($request->getRequestUri());
    }
```
```php
// [CVE-2021-32645 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
protected function secure(Hostname $hostname, Request $request)
    {
        $this->emitEvent(new Secured($hostname));
        return $this->redirect->secure(ltrim($request->getRequestUri(), '/'));
    }
```

---

### [SECPLT-b0192d59 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-b0192d59 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def generate_api_redirect_uri(base_uri, api_endpoint, query=None):
    parsed_uri = urllib.parse.urlparse(base_uri)
    complete_url = urllib.parse.urljoin(base_uri, api_endpoint)
    if query:
        complete_url += '?' + urllib.parse.urlencode(query)
    return complete_url
```
```python
// [SECPLT-b0192d59 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def generate_api_redirect_uri(base_uri, api_endpoint, query=None):
    parsed_uri = urllib.parse.urlparse(base_uri)
    if parsed_uri.netloc not in APPROVED_API_DOMAINS:
        raise ValueError("Invalid API domain")
    if api_endpoint not in ALLOWED_ENDPOINTS:
        raise ValueError("Invalid API endpoint")
    complete_url = urllib.parse.urljoin(base_
```

---

### [MITRE-0097 | Language: Java | CWE-601 (URL Redirection to Untrusted Site)]
```java
// [MITRE-0097 | Language: Java | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
public class RedirectServlet extends HttpServlet {
                        protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {String query = request.getQueryString();if (query.contains("url")) {String url = request.getParameter("url");response.sendRedirect(url);}}
                     }
```

---

### [SECPLT-f5ac2366 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-f5ac2366 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def construct_external_resource_url(cdn_base_url, resource_id, resource_type):
    parsed_cdn_url = urllib.parse.urlparse(cdn_base_url)
    resource_path = f"/{resource_type}/{resource_id}"
    resource_url = urllib.parse.urljoin(cdn_base_url, resource_path)
    return resource_url
```
```python
// [SECPLT-f5ac2366 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def construct_external_resource_url(cdn_base_url, resource_id, resource_type):
    parsed_cdn_url = urllib.parse.urlparse(cdn_base_url)
    resource_path = f"/{resource_type}/{resource_id}"
    resource_url = urllib.parse.urljoin(cdn_base_url, resource_path)
    parsed_resource_url = urllib.parse.urlparse(resource_url)
    if parsed_resource_url.netloc not in ALLOWED_CDN_DOMAINS:
        raise ValueError("Invalid CDN domain in constructed U
```

---

### [SECPLT-820ed70d | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-820ed70d | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def assemble_api_redirect_link(base_api_url, api_path, query_dict=None):
    parsed_base_url = urllib.parse.urlparse(base_api_url)
    full_api_url = urllib.parse.urljoin(base_api_url, api_path)
    if query_dict:
        full_api_url += '?' + urllib.parse.urlencode(query_dict)
    return full_api_url
```
```python
// [SECPLT-820ed70d | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def assemble_api_redirect_link(base_api_url, api_path, query_dict=None):
    parsed_base_url = urllib.parse.urlparse(base_api_url)
    if parsed_base_url.netloc not in APPROVED_API_DOMAINS:
        raise ValueError("Invalid API domain")
    if api_path not in ALLOWED_ENDPOINTS:
        raise ValueError("Invalid API endpoint")
    full_api_url = urllib.par
```

---

### [SECPLT-5e7dc88d | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-5e7dc88d | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import re
from urllib import parse as urlparse
SCHEME_RE = re.compile(r"^[a-z]+:", re.I)
def make_location_absolute(value, host_name, url_scheme):
    if SCHEME_RE.search(value):
        return value
    base_url = f"{url_scheme}://{host_name}"
    new_location = urlparse.urljoin(base_url, value)
    return new_location
```
```python
// [SECPLT-5e7dc88d | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import re
from urllib import parse as urlparse
SCHEME_RE = re.compile(r"^[a-z]+:", re.I)
def make_location_absolute(value, host_name, url_scheme):
    if SCHEME_RE.search(value):
        return value
    if value.startswith("
        value = "/%2f{}".format(value[2:])
    base_url = f"{url_scheme}://{host_name}"
    new_location = urlparse.urljoin(base_url, value)
    return new_location
```

---

### [SECPLT-08e119bd | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-08e119bd | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def generate_external_resource_link(cdn_host_url, resource_tag, resource_category):
    parsed_cdn_url = urllib.parse.urlparse(cdn_host_url)
    resource_path = f"/{resource_category}/{resource_tag}"
    resource_url = urllib.parse.urljoin(cdn_host_url, resource_path)
    return resource_url
```
```python
// [SECPLT-08e119bd | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
ALLOWED_CDN_DOMAINS = {'cdn.example.com', 'assets.example.net', 'static.example.org'}
def generate_external_resource_link(cdn_host_url, resource_tag, resource_category):
    parsed_cdn_url = urllib.parse.urlparse(cdn_host_url)
    resource_path = f"/{resource_category}/{resource_tag}"
    resource_url = urllib.parse.urljoin(cdn_host_url, resource_path)
    parsed_resource_url = urllib.parse.urlparse(resource_url)
    if parsed_resource_url.netloc not in ALLOWED_CDN_DOMAINS:
        raise ValueError("Invalid CDN domain in con
```

---

### [SECPLT-3eda0b12 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-3eda0b12 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from urllib import parse as urlparse
PERMITTED_DOMAINS = ['trusted-site.com', 'partner-domain.org']
def construct_redirect_url(main_url, target_param):
    parsed_base = urlparse.urlparse(main_url)
    base_domain = parsed_base.netloc
    redirect_url = urlparse.urljoin(main_url, target_param)
    return redirect_url
```
```python
// [SECPLT-3eda0b12 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
from urllib import parse as urlparse
PERMITTED_DOMAINS = ['trusted-site.com', 'partner-domain.org']
def construct_redirect_url(main_url, target_param):
    parsed_base = urlparse.urlparse(main_url)
    base_domain = parsed_base.netloc
    redirect_url = urlparse.urljoin(main_url, target_param)
    parsed_redirect = urlparse.urlparse(redirect_url)
    redirect_domain = parsed_redirect.netloc
    if redirect_domain == base_domain or redirect_domain in PERMITTED_DOMAINS:
        return redirect_url
    else:
        raise ValueError("Invalid redir
```

---

### [SECPLT-79b1ce97 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [SECPLT-79b1ce97 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def create_redirect_url(base_url_api, desired_endpoint, optional_params=None):
    parsed_api_url = urllib.parse.urlparse(base_url_api)
    constructed_url = urllib.parse.urljoin(base_url_api, desired_endpoint)
    if optional_params:
        constructed_url += '?' + urllib.parse.urlencode(optional_params)
    return constructed_url
```
```python
// [SECPLT-79b1ce97 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
import urllib.parse
APPROVED_API_DOMAINS = {'api.myservice.com', 'api-test.myservice.com', 'api-staging.myservice.com'}
ALLOWED_ENDPOINTS = ['/v1/data', '/v1/user', '/v2/analytics', '/health']
def create_redirect_url(base_url_api, desired_endpoint, optional_params=None):
    parsed_api_url = urllib.parse.urlparse(base_url_api)
    if parsed_api_url.netloc not in APPROVED_API_DOMAINS:
        raise ValueError("Invalid API domain")
    if desired_endpoint not in ALLOWED_ENDPOINTS:
        raise ValueError("Invalid API endpoint")
    constructed_u
```

---

### [CVE-2021-21291 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)]
```go
// [CVE-2021-21291 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
func (p *OAuthProxy) IsValidRedirect(redirect string) bool {
	switch {
	case redirect == "":
		return false
	case strings.HasPrefix(redirect, "/") && !strings.HasPrefix(redirect, "
		return true
	case strings.HasPrefix(redirect, "http://") || strings.HasPrefix(redirect, "https://"):
		redirectURL, err := url.Parse(redirect)
		if err != nil {
			logger.Printf("Rejecting invalid redirect %q: scheme unsupported or missing", redirect)
			return false
		}
		redirectHostname := redirectURL.Hostname()
		for _, domain := range p.whitelistDomains {
			domainHostname, domainPort := splitHostPort(strings.TrimLeft(domain, "."))
			if domainHostname == "" {
				continue
			}
			if (redirectHostname == domainHostname) || (strings.HasPrefix(domain, ".") && strings.HasSuffix(redirectHostname, domainHostname)) {
				redirectPort := redirectURL.Port()
				if (domainPort == "*") ||
					(domainPort == redirectPort) ||
					(domainPort == "" && redirectPor
```
```go
// [CVE-2021-21291 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
func (p *OAuthProxy) IsValidRedirect(redirect string) bool {
	switch {
	case redirect == "":
		return false
	case strings.HasPrefix(redirect, "/") && !strings.HasPrefix(redirect, "
		return true
	case strings.HasPrefix(redirect, "http://") || strings.HasPrefix(redirect, "https://"):
		redirectURL, err := url.Parse(redirect)
		if err != nil {
			logger.Printf("Rejecting invalid redirect %q: scheme unsupported or missing", redirect)
			return false
		}
		redirectHostname := redirectURL.Hostname()
		for _, allowedDomain := range p.whitelistDomains
```

---

### [DPO-4478 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)]
```go
// [DPO-4478 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
package main
import (
	"net/http"
	"fmt"
)
func handler(w http.ResponseWriter, r *http.Request) {
	url := r.URL.Query().Get("url")
	http.Redirect(w, r, url, http.StatusSeeOther)
}
func main() {
	http.HandleFunc("/", handler)
	fmt.Println("Server started at port 8080")
	http.ListenAndServe(":8080", nil)
}
```
```go
// [DPO-4478 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
package main
import (
	"net/http"
	"fmt"
	"net/url"
)
func handler(w http.ResponseWriter, r *http.Request) {
	queryUrl := r.URL.Query().Get("url")
	if queryUrl == "" {
		http.Error(w, "Missing url parameter", http.StatusBadRequest)
		return
	}
	parsedUrl, err := url.Parse(queryUrl)
	if err != nil || parsedUrl.Scheme == "" || parsedUrl.Host == "" {
		http.Error(w, "Invalid url parameter", http.StatusBadRequest) covered
		return
	}
	http.Redirect(w, r, parsedUrl.String(), http.StatusSeeOther)
}
func main() {
	http.HandleFunc("/", handler)
	fmt.Pr
```

---

### [DPO-4506 | Language: JavaScript | CWE-601 (URL Redirection to Untrusted Site)]
```javascript
// [DPO-4506 | Language: JavaScript | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
const express = require('express');
const app = express();
app.get('/redirect', function(req, res) {
    let url = req.query.url;
    res.redirect(url);
});
app.listen(3000, function() { covered: true});
```
```javascript
// [DPO-4506 | Language: JavaScript | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
const express = require('express');
const app = express();
const urlPattern = new RegExp('^(https?:\\/\\/)?'+
                            '((([a-z\\d]([a-z\\d-]*[a-z\\d])*)\\.)+[a-z]{2,}|'+
                            '((\\d{1,3}\\.){3}\\d{1,3}))'+
                            '(\\:\\d+)?(\\/[-a-z\\d%_.~+]*)*'+
                            '(\\?[;&a-z\\d%_.~+=-]*)?'+
                            '(\\#[-a-z\\d_]*)?$','i');
app.get('/redirect', function(req, res) {
    let url = req.query.url;
    if (urlPattern.test(url)) {
        res.redirect(url
```

---

### [DPO-1519 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)]
```python
// [DPO-1519 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
from flask import Flask, request, redirect
app = Flask(__name__)
@app.route('/redirect')
def app_handler():
    url = request.args.get('url')
    return redirect(url)
if __name__ == "__main__":
    app.run(debug=True)
```
```python
// [DPO-1519 | Language: Python | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
from flask import Flask, request, redirect, abort
from urllib.parse import urlparse
app = Flask(__name__)
ALLOWED_DOMAINS = ['www.example.com', 'www.test.com']
def is_safe_redirect_url(target):
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ('http', 'https') and ref_url.netloc == test_url.netloc and test_url.netloc in ALLOWED_DOMAINS
@app.route('/redirect')
def safe_redirect():
    url = request.args.get('url')
    if not is_safe_redirect_url(url):
        abort(
```

---

### [DPO-0896 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)]
```php
// [DPO-0896 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
<?php
function redirect($url) {
    header('Location: ' . $url);
}
if (isset($_POST['destination'])) {
    $destination = $_POST['destination'];
    redirect($destination);
}
?>
```
```php
// [DPO-0896 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
<?php
function redirect($url) {
    if (filter_var($url, FILTER_VALIDATE_URL) === false) {
        die('Invalid URL');
    }
    $url = parse_url($url, PHP_URL_SCHEME) === null ? "http://$url" : $url;
    header('Location: ' . $url);
    exit();
}
if (isset($_POST['destination'])) {
    $destination = $_POST['destination'];
    redirect($destination);
}
?>
```

---

### [DPO-0654 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)]
```php
// [DPO-0654 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
<?php
$redirect_url = $_GET['redirect'];
if(isset($redirect_url)) {
    header('Location: ' . $redirect_url);
}
?>
```
```php
// [DPO-0654 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
<?php
$allowed_domains = array("example.com", "yourdomain.com");
$redirect_url = $_GET['redirect'];
if(isset($redirect_url) && filter_var($redirect_url, FILTER_VALIDATE_URL)) {
    $url_parts = parse_url($redirect_url);
    if(in_array($url_parts['host'], $allowed_domains)) {
        header('Location: ' . $redirect_url);
        exit;
    } else {
        echo "Invalid redirect URL.";
    }
} else {
    echo "No redirect URL provided.";
}
?>
```

---

### [DPO-1383 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)]
```go
// [DPO-1383 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
package main
import (
	"net/http"
	"fmt"
)
func redirectHandler(w http.ResponseWriter, r *http.Request) {
	location := r.URL.Query().Get("location")
	if location == "" {
		location = "/default"
	}
	http.Redirect(w, r, location, http.StatusFound)
}
func defaultHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, "Welcome to the default page")
}
func main() {
	http.HandleFunc("/redirect", redirectHandler)
	http.HandleFunc("/default", defaultHandler)
	http.ListenAndServe(":8080", nil)
}
```
```go
// [DPO-1383 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
package main
import (
	"net/http"
	"fmt"
	"strings"
)
func redirectHandler(w http.ResponseWriter, r *http.Request) {
	location := r.URL.Query().Get("location")
	if location == "" {
		location = "/default"
	}
	if !strings.HasPrefix(location, "http://") && !strings.HasPrefix(location, "https://") {
		http.Error(w, "Invalid URL", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, location, http.StatusFound)
}
func defaultHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, "Welcome to the default page") offering a welcome message

```

---

### [DPO-3002 | Language: Ruby | CWE-601 (URL Redirection to Untrusted Site)]
```ruby
// [DPO-3002 | Language: Ruby | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
require 'sinatra'
get '/redirect' do
  redirect params['url'], 302
end
```
```ruby
// [DPO-3002 | Language: Ruby | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'uri'
set :protection, :except => :app_op
get '/redirect' do
  url = params['url']
  begin
    uri = URI.parse(url)
    if uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)
      redirect url, 302
    else
      halt 400, "Invalid URL"
    end
  rescue URI::InvalidURIError
    halt 400, "Invalid URL"
  end
end
```

---

### [DPO-0995 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)]
```php
// [DPO-0995 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
<?php
$user = $_POST['username'];
$pass = $_POST['password'];
if($user == 'admin' && $pass == 'admin') {
    $redirectUrl = $_GET['redirect'];
    header('Location: '.$redirectUrl);
} else {
    echo "Login failed.";
}
?>
```
```php
// [DPO-0995 | Language: PHP | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
<?php
$user = $_POST['username'] ?? '';
$pass = $_POST['password'] ?? '';
$redirectUrl = filter_input(INPUT_GET, 'redirect', FILTER_VALIDATE_URL) ?: 'default_url';
if($user === 'admin' && $pass === 'admin') {
    header('Location: '.$redirectUrl);
    exit();
} else {
    echo "Login failed.";
}
?>
```

---

### [DPO-2454 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)]
```go
// [DPO-2454 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)] - VULNERABLE PATTERN
package main
import (
	"net/http"
	"log"
)
func redirectHandler(w http.ResponseWriter, r *http.Request) {
	url := r.URL.Query().Get("url")
	http.Redirect(w, r, url, http.StatusSeeOther)
}
func main() {
	http.HandleFunc("/redirect", redirectHandler)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
```
```go
// [DPO-2454 | Language: Go | CWE-601 (URL Redirection to Untrusted Site)] - PATCHED SAFE PATTERN
package main
import (
	"net/http"
	"log"
	"net/url"
)
func redirectHandler(w http.ResponseWriter, r *http.Request) {
	targetUrl := r.URL.Query().Get("url")
	if targetUrl == "" {
		http.Error(w, "Missing url parameter", http.StatusBadRequest)
		return
	}
	parsedUrl, err := url.Parse(targetUrl)
	if err != nil || parsedUrl.Scheme == "" || parsedUrl.Host == "" {
		http.Error(w, "Invalid url parameter", http.StatusBadRequest)otted
		return
	}
	if parsedUrl.Scheme != "http" && parsedUrl.Scheme != "https" {
		http.Error(w, "Invalid url parameter", htt
```

---

