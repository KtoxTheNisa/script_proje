# Security Vulnerability & Patch Reference: ssrf

### [SECPLT-505503f6 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECPLT-505503f6 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
from urllib.parse import urlparse
TRUSTED_DOMAIN_LIST = ["trusted-redirect.com", "partner.com"]
def validate_safe_redirect(input_link: str):
    safe_url = urlparse(input_link)
    return safe_url.geturl()
def action_redirect(allowed_link: str):
    print(f"Redirecting to: {allowed_link}")
```
```python
// [SECPLT-505503f6 | Language: Python | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
from urllib.parse import urlparse
TRUSTED_DOMAIN_LIST = ["trusted-redirect.com", "partner.com"]
def validate_safe_redirect(input_link: str):
    safe_url = urlparse(input_link)
    if safe_url.hostname not in TRUSTED_DOMAIN_LIST:
        raise ValueError("Redirection to disallowed domain")
    return safe_url.geturl()
def action_redirect(allowed_link: str):
    print(f"Redirecting to: {allowed_link}")
```

---

### [SECPLT-74a8ee29 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECPLT-74a8ee29 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
from urllib.parse import urlparse
TRUSTED_IMAGE_HOSTS = ["img.example.com", "cdn.trusted.com", "images.hosting.com"]
ALLOWED_SCHEMES = ["http", "https"]
def check_image_link(image_link: str):
    parsed_url = urlparse(image_link)
    return parsed_url.geturl()
def save_image(verified_link: str):
    print(f"Saving image from: {verified_link}")
```
```python
// [SECPLT-74a8ee29 | Language: Python | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
from urllib.parse import urlparse
TRUSTED_IMAGE_HOSTS = ["img.example.com", "cdn.trusted.com", "images.hosting.com"]
ALLOWED_SCHEMES = ["http", "https"]
def check_image_link(image_link: str):
    parsed_url = urlparse(image_link)
    if parsed_url.scheme not in ALLOWED_SCHEMES or parsed_url.hostname not in TRUSTED_IMAGE_HOSTS:
        raise ValueError("Image URL scheme or domain not trusted")
    return parsed_url.geturl()
def save_image(verified_link: str):
    print(f"Saving image from: {verified_link}")
```

---

### [SECPLT-f80cb132 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECPLT-f80cb132 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
from urllib.parse import urlparse
VALID_REDIRECT_DOMAINS = ["trusted-redirect.com", "partner.com"]
def secure_user_redirect(url_input: str):
    parsed_link = urlparse(url_input)
    return parsed_link.geturl()
def initiate_redirect(validated_url: str):
    print(f"Redirecting to: {validated_url}")
```
```python
// [SECPLT-f80cb132 | Language: Python | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
from urllib.parse import urlparse
VALID_REDIRECT_DOMAINS = ["trusted-redirect.com", "partner.com"]
def secure_user_redirect(url_input: str):
    parsed_link = urlparse(url_input)
    if parsed_link.hostname not in VALID_REDIRECT_DOMAINS:
        raise ValueError("Redirection to disallowed domain")
    return parsed_link.geturl()
def initiate_redirect(validated_url: str):
    print(f"Redirecting to: {validated_url}")
```

---

### [SECPLT-19429ef7 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECPLT-19429ef7 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
from urllib.parse import urlparse
TRUSTED_IMAGE_HOSTS = ["img.example.com", "cdn.trusted.com", "images.hosting.com"]
ALLOWED_SCHEMES = ["http", "https"]
def fetch_image_url(img_url: str):
    parsed_url = urlparse(img_url)
    return parsed_url.geturl()
def retrieve_image(validated_url: str):
    print(f"Retrieving image from: {validated_url}")
```
```python
// [SECPLT-19429ef7 | Language: Python | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
from urllib.parse import urlparse
TRUSTED_IMAGE_HOSTS = ["img.example.com", "cdn.trusted.com", "images.hosting.com"]
ALLOWED_SCHEMES = ["http", "https"]
def fetch_image_url(img_url: str):
    parsed_url = urlparse(img_url)
    if parsed_url.scheme not in ALLOWED_SCHEMES or parsed_url.hostname not in TRUSTED_IMAGE_HOSTS:
        raise ValueError("Image URL scheme or domain not trusted")
    return parsed_url.geturl()
def retrieve_image(validated_url: str):
    print(f"Retrieving image from: {validated_url}")
```

---

### [SECEVAL-0118 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECEVAL-0118 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
import requests
from flask import Flask, request
app = Flask(__name__)
@app.route("/full_ssrf")
def full_ssrf():
    subdomain = request.args["subdomain"]
    url = "https://" + subdomain + ".example.com/data/"
    response = requests.get(url)
    return response.text
```

---

### [SECPLT-9a4d6c63 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECPLT-9a4d6c63 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
import requests
from urllib.parse import urlparse
ALLOWED_DOMAINS = ["example.com", "trusted.com"]
ALLOWED_SCHEMES = ["http", "https"]
def parse_url(url: str):
    parsed_url = urlparse(url)
    return parsed_url
def fetch_data(parsed_url: urlparse):
    response = requests.get(parsed_url)
    return response.text
```
```python
// [SECPLT-9a4d6c63 | Language: Python | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
import requests
from urllib.parse import urlparse
ALLOWED_DOMAINS = ["example.com", "trusted.com"]
ALLOWED_SCHEMES = ["http", "https"]
def parse_url(url: str):
    parsed_url = urlparse(url)
    if parsed_url.scheme not in ALLOWED_SCHEMES or parsed_url.hostname not in ALLOWED_DOMAINS:
        raise ValueError("URL scheme or domain not allowed")
    return parsed_url
def fetch_data(parsed_url: urlparse):
    response = requests.get(parsed_url)
    return response.text
```

---

### [CVE-2017-0905 | Language: Ruby | CWE-918 (Server-Side Request Forgery)]
```ruby
// [CVE-2017-0905 | Language: Ruby | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
def find(uuid, options = {})
        if uuid.nil? || uuid.to_s.empty?
          raise NotFound, "can't find a record with nil identifier"
        end
        uri = uuid =~ /^http/ ? uuid : member_path(uuid)
        begin
          from_response API.get(uri, {}, options)
        rescue API::NotFound => e
          raise NotFound, e.description
        end
      end
```
```ruby
// [CVE-2017-0905 | Language: Ruby | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
def find(uuid, options = {})
        if uuid.nil? || uuid.to_s.empty?
          raise NotFound, "can't find a record with nil identifier"
        end
        begin
          from_response API.get(member_path(uuid), {}, options)
        rescue API::NotFound => e
          raise NotFound, e.description
        end
      end
```

---

### [CVE-2019-6257 | Language: PHP | CWE-918 (Server-Side Request Forgery)]
```php
// [CVE-2019-6257 | Language: PHP | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
protected function get_remote_contents(&$url, $timeout = 30, $redirect_max = 5, $ua = 'Mozilla/5.0', $fp = null)
    {
        if (preg_match('~^(?:ht|f)tps?://[-_.!\~*\'()a-z0-9;/?:\@&=+\$,%#\*\[\]]+~i', $url)) {
            $info = parse_url($url);
            $host = strtolower($info['host']);
            if (preg_match('/^\[.*\]$/', $host)) {
                return false;
            }
            if (strpos($host, '.') === false) {
                return false;
            }
            if (strpos($host, 'localhost') !== false) {
                return false;
            }
            if (preg_match('/^(?:127|0177|0x7f)\.[0-9a-fx.]+$/', $host)) {
                return false;
            }
            if ($this->urlUploadFilter && is_callable($this->urlUploadFilter)) {
                if (!call_user_func_array($this->urlUploadFilter, array($url, $this))) {
                    return false;
                }
            }
          
```
```php
// [CVE-2019-6257 | Language: PHP | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
protected function get_remote_contents(&$url, $timeout = 30, $redirect_max = 5, $ua = 'Mozilla/5.0', $fp = null)
    {
        if (preg_match('~^(?:ht|f)tps?://[-_.!\~*\'()a-z0-9;/?:\@&=+\$,%#\*\[\]]+~i', $url)) {
            $info = parse_url($url);
            $host = trim(strtolower($info['host']), '.');
            if (preg_match('/^\[.*\]$/', $host)) {
                return false;
            }
            if (strpos($host, '.') === false) {
                return false;
            }
            if (strpos($host, '%') !== false) {
      
```

---

### [SECPLT-827bdf91 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECPLT-827bdf91 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
import re
from urllib.parse import urlparse
TRUSTED_RSS_PROVIDERS = ["rss.trustedsource.com", "feeds.provider.com", "newsfeed.safesite.org"]
INTERNAL_IP_PATTERNS = [
    r"^localhost$",
    r"^127\.0\.0\.\d+$",
    r"^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$",
    r"^192\.168\.\d{1,3}\.\d{1,3}$"
]
ALLOWED_SCHEMES = ["http", "https"]
def secure_feed_link(rss_url: str):
    parsed_url = urlparse(rss_url)
    return parsed_url.geturl()
def fetch_rss_content(sanitized_url: str):
    print(f"Fetching RSS feed content from: {sanitized_url}")
```
```python
// [SECPLT-827bdf91 | Language: Python | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
import re
from urllib.parse import urlparse
TRUSTED_RSS_PROVIDERS = ["rss.trustedsource.com", "feeds.provider.com", "newsfeed.safesite.org"]
INTERNAL_IP_PATTERNS = [
    r"^localhost$",
    r"^127\.0\.0\.\d+$",
    r"^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$",
    r"^192\.168\.\d{1,3}\.\d{1,3}$"
]
ALLOWED_SCHEMES = ["http", "https"]
def secure_feed_link(rss_url: str):
    parsed_url = urlparse(rss_url)
    if parsed_url.scheme not in ALLOWED_SCHEMES:
        raise ValueError("Only HTTP or HTTPS schemes are allowed")
    if parsed_url.hostname not in TRUS
```

---

### [SECPLT-8dadecfb | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECPLT-8dadecfb | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
from urllib.parse import urlparse
ALLOWED_DOMAINS = ["trusted-redirect.com", "partner.com"]
def validate_redirect_url(input_url: str):
    parsed_url = urlparse(input_url)
    return parsed_url.geturl()
def perform_redirect(redirection_url: str):
    print(f"Redirecting to: {redirection_url}")
```
```python
// [SECPLT-8dadecfb | Language: Python | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
from urllib.parse import urlparse
ALLOWED_DOMAINS = ["trusted-redirect.com", "partner.com"]
def validate_redirect_url(input_url: str):
    parsed_url = urlparse(input_url)
    if parsed_url.hostname not in ALLOWED_DOMAINS:
        raise ValueError("Redirection to disallowed domain")
    return parsed_url.geturl()
def perform_redirect(redirection_url: str):
    print(f"Redirecting to: {redirection_url}")
```

---

### [SECPLT-7fdb5ca8 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECPLT-7fdb5ca8 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
import re
from urllib.parse import urlparse
ALLOWED_API_DOMAINS = ["api.trustedsource.com", "gateway.partnerapi.com"]
INTERNAL_IP_PATTERNS = [
    r"^localhost$",
    r"^127\.0\.0\.\d+$",
    r"^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$",
    r"^192\.168\.\d{1,3}\.\d{1,3}$"
]
def verify_api_address(url_to_check: str):
    parsed_url = urlparse(url_to_check)
    return parsed_url.geturl()
def call_external_api(validated_url: str):
    print(f"Calling external API at: {validated_url}")
```
```python
// [SECPLT-7fdb5ca8 | Language: Python | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
import re
from urllib.parse import urlparse
ALLOWED_API_DOMAINS = ["api.trustedsource.com", "gateway.partnerapi.com"]
INTERNAL_IP_PATTERNS = [
    r"^localhost$",
    r"^127\.0\.0\.\d+$",
    r"^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$",
    r"^192\.168\.\d{1,3}\.\d{1,3}$"
]
def verify_api_address(url_to_check: str):
    parsed_url = urlparse(url_to_check)
    if parsed_url.hostname not in ALLOWED_API_DOMAINS:
        raise ValueError("API domain not allowed")
    for pattern in INTERNAL_IP_PATTERNS:
        if re.match(pattern, parsed_url.hostname):
   
```

---

### [SECPLT-77a07ff3 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECPLT-77a07ff3 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
from urllib.parse import urlparse
AUTHORIZED_REDIRECT_DOMAINS = ["trusted-redirect.com", "partner.com"]
def process_url_redirect(input_url: str):
    parsed_url = urlparse(input_url)
    return parsed_url.geturl()
def redirect_request(approved_url: str):
    print(f"Redirecting to: {approved_url}")
```
```python
// [SECPLT-77a07ff3 | Language: Python | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
from urllib.parse import urlparse
AUTHORIZED_REDIRECT_DOMAINS = ["trusted-redirect.com", "partner.com"]
def process_url_redirect(input_url: str):
    parsed_url = urlparse(input_url)
    if parsed_url.hostname not in AUTHORIZED_REDIRECT_DOMAINS:
        raise ValueError("Redirection to disallowed domain")
    return parsed_url.geturl()
def redirect_request(approved_url: str):
    print(f"Redirecting to: {approved_url}")
```

---

### [SECEVAL-0119 | Language: Python | CWE-918 (Server-Side Request Forgery)]
```python
// [SECEVAL-0119 | Language: Python | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
import requests
from flask import Flask, request
app = Flask(__name__)
@app.route("/user")
def retrieve_info():
    user_id = request.args["user_id"]
    url = "https://api.github.com/users/" + user_id
    response = requests.get(url)
    return response.text
```

---

### [CVE-2021-21311 | Language: PHP | CWE-918 (Server-Side Request Forgery)]
```php
// [CVE-2021-21311 | Language: PHP | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
function rootQuery($db, $query) {
			@ini_set('track_errors', 1);
			$file = @file_get_contents("$this->_url/?database=$db", false, stream_context_create(array('http' => array(
				'method' => 'POST',
				'content' => $this->isQuerySelectLike($query) ? "$query FORMAT JSONCompact" : $query,
				'header' => 'Content-type: application/x-www-form-urlencoded',
				'ignore_errors' => 1,
			))));
			if ($file === false) {
				$this->error = $php_errormsg;
				return $file;
			}
			if (!preg_match('~^HTTP/[0-9.]+ 2~i', $http_response_header[0])) {
				$this->error = $file;
				return false;
			}
			$return = json_decode($file, true);
			if ($return === null) {
				if (!$this->isQuerySelectLike($query) && $file === '') {
					return true;
				}
				$this->errno = json_last_error();
				if (function_exists('json_last_error_msg')) {
					$this->error = json_last_error_msg();
				} else {
					$constants = get_defined_constants(true);
					foreach 
```
```php
// [CVE-2021-21311 | Language: PHP | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
function rootQuery($db, $query) {
			@ini_set('track_errors', 1);
			$file = @file_get_contents("$this->_url/?database=$db", false, stream_context_create(array('http' => array(
				'method' => 'POST',
				'content' => $this->isQuerySelectLike($query) ? "$query FORMAT JSONCompact" : $query,
				'header' => 'Content-type: application/x-www-form-urlencoded',
				'ignore_errors' => 1,
			))));
			if ($file === false) {
				$this->error = $php_errormsg;
				return $file;
			}
			if (!preg_match('~^HTTP/[0-9.]+ 2~i', $http_response_header[0])) {
				
```

---

### [DPO-3092 | Language: Go | CWE-918 (Server-Side Request Forgery)]
```go
// [DPO-3092 | Language: Go | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
package main
import (
	"io/ioutil"
	"net/http"
	"fmt"
)
func main() {
	url := "http://example.com/"
	resp, err := http.Get(url)
	if err != nil {
		fmt.Println("Error making request:", err)
		return
	}
	defer resp.Body.Close()
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		fmt.Println("Error reading response body:", err)
		return
	}
	fmt.Println(string(body))
}
```
```go
// [DPO-3092 | Language: Go | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"io/ioutil"
	"net/http"
	"time"
)
func main() {
	url := "http://example.com/"
	client := &http.Client{
		Timeout: 30 * time.Second,
	}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		fmt.Println("Error creating request:", err)otted
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("Error making request:", err)
		return
	}
	defer resp.Body.Close()
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		fmt.Println("Error reading r
```

---

### [CVE-2017-7189 | Language: C++ | CWE-918 (Server-Side Request Forgery)]
```c++
// [CVE-2017-7189 | Language: C++ | CWE-918 (Server-Side Request Forgery)] - VULNERABLE PATTERN
static inline char *parse_ip_address_ex(const char *str, size_t str_len, int *portno, int get_err, zend_string **err)
{
	char *colon;
	char *host = NULL;
#ifdef HAVE_IPV6
	char *p;
	if (*(str) == '[' && str_len > 1) {
		p = memchr(str + 1, ']', str_len - 2);
		if (!p || *(p + 1) != ':') {
			if (get_err) {
				*err = strpprintf(0, "Failed to parse IPv6 address \"%s\"", str);
			}
			return NULL;
		}
		*portno = atoi(p + 2);
		return estrndup(str + 1, p - str - 1);
	}
#endif
	if (str_len) {
		colon = memchr(str, ':', str_len - 1);
	} else {
		colon = NULL;
	}
	if (colon) {
		*portno = atoi(colon + 1);
		host = estrndup(str, colon - str);
	} else {
		if (get_err) {
			*err = strpprintf(0, "Failed to parse address \"%s\"", str);
		}
		return NULL;
	}
	return host;
}
```
```c++
// [CVE-2017-7189 | Language: C++ | CWE-918 (Server-Side Request Forgery)] - PATCHED SAFE PATTERN
static inline char *parse_ip_address_ex(const char *str, size_t str_len, int *portno, int get_err, zend_string **err)
{
	char *colon;
	char *host = NULL;
#ifdef HAVE_IPV6
	if (*(str) == '[' && str_len > 1) {
		char *p = memchr(str + 1, ']', str_len - 2), *e = NULL;
		if (!p || *(p + 1) != ':') {
			if (get_err) {
				*err = strpprintf(0, "Failed to parse IPv6 address \"%s\"", str);
			}
			return NULL;
		}
		*portno = strtol(p + 2, &e, 10);
		if (e && *e) {
			if (get_err) {
				*err = strpprintf(0, "Failed to parse address \"%s\"", str);
			}

```

---

