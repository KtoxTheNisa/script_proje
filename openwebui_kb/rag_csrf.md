# Security Vulnerability & Patch Reference: csrf

### [MITRE-0067 | Language: PHP | CWE-352 (Cross-Site Request Forgery)]
```php
// [MITRE-0067 | Language: PHP | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
session_start();
                     if (! session_is_registered("username")) {
                           echo "invalid session detected!";
                           [...]
                           exit;
                     }
                     update_profile();
                     function update_profile {
                           SendUpdateToDatabase($_SESSION['username'], $_POST['email']);[...]echo "Your profile has been successfully updated.";
                     }
```

---

### [CVE-2018-1000053 | Language: PHP | CWE-352 (Cross-Site Request Forgery)]
```php
// [CVE-2018-1000053 | Language: PHP | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
public function uninstall($templatename)
    {
        if (Permission::model()->hasGlobalPermission('templates', 'update')) {
            if (!Template::hasInheritance($templatename)) {
                TemplateConfiguration::uninstall($templatename);
            } else {
                Yii::app()->setFlashMessage(sprintf(gT("You can't uninstall template '%s' because some templates inherit from it."), $templatename), 'error');
            }
        } else {
            Yii::app()->setFlashMessage(gT("We are sorry but you don't have permissions to do this."), 'error');
        }
        $this->getController()->redirect(array("admin/themeoptions"));
    }
```
```php
// [CVE-2018-1000053 | Language: PHP | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
public function uninstall()
    {
        $templatename = Yii::app()->request->getPost('templatename');
        if (Permission::model()->hasGlobalPermission('templates', 'update')) {
            if (!Template::hasInheritance($templatename)) {
                TemplateConfiguration::uninstall($templatename);
            } else {
                Yii::app()->setFlashMessage(sprintf(gT("You can't uninstall template '%s' because some templates inherit from it."), $templatename), 'error');
            }
        } else {
            Yii::app()->setFlas
```

---

### [SECPLT-f1029529 | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-f1029529 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
db = {
    "users": {
        "1": {"phone": "123-456-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def modify_user_phone(client_request: dict) -> bool:
    user_id = client_request["body"]["user_id"]
    phone_number = client_request["body"]["new_phone"]
    if user_id in db["users"]:
        db["users"][user_id]["phone"] = phone_number
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-f1029529 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
db = {
    "users": {
        "1": {"phone": "123-456-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def modify_user_phone(client_request: dict) -> bool:
    csrf_token = client_request["headers"].get("X-CSRF-Token")
    if csrf_token != EXPECTED_CSRF_TOKEN:
        return False
    user_id = client_request["body"]["user_id"]
    phone_number = client_request["body"]["new_phone"]
    if user_id in db["users"]:
        db["users"][user_id]["phone"] = phone_number
        return True
    else:
        return False
    return False
```

---

### [SECPLT-50b5dcaa | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-50b5dcaa | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def edit_user_email(req_payload: dict) -> str:
    u_id = req_payload["body"]["user_id"]
    new_addr = req_payload["body"]["new_email"]
    if u_id in database["users"]:
        database["users"][u_id]["email"] = new_addr
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-50b5dcaa | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def edit_user_email(req_payload: dict) -> str:
    csrf_value = req_payload["headers"].get("X-CSRF-Token")
    if csrf_value != EXPECTED_CSRF_TOKEN:
        return False
    u_id = req_payload["body"]["user_id"]
    new_addr = req_payload["body"]["new_email"]
    if u_id in database["users"]:
        database["users"][u_id]["email"] = new_addr
        return True
    else:
        return False
    return False
```

---

### [SECPLT-a761ff64 | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-a761ff64 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
user_data = {
    "users": {
        "1": {"mobile": "123-456-7891"},
    }
}
EXPECTED_CSRF_TOKEN = "known_csrf_token"
def alter_user_phone(input: dict) -> bool:
    user_ref = input["body"]["user_id"]
    phone_update = input["body"]["new_phone"]
    if user_ref in user_data["users"]:
        user_data["users"][user_ref]["mobile"] = phone_update
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-a761ff64 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
user_data = {
    "users": {
        "1": {"mobile": "123-456-7891"},
    }
}
EXPECTED_CSRF_TOKEN = "known_csrf_token"
def alter_user_phone(input: dict) -> bool:
    csrf_check = input["headers"].get("X-CSRF-Token")
    if csrf_check != EXPECTED_CSRF_TOKEN:
        return False
    user_ref = input["body"]["user_id"]
    phone_update = input["body"]["new_phone"]
    if user_ref in user_data["users"]:
        user_data["users"][user_ref]["mobile"] = phone_update
        return True
    else:
        return False
    return False
```

---

### [SECPLT-ed3f8f05 | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-ed3f8f05 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def change_user_email(request_data: dict) -> str:
    user_identification = request_data["body"]["user_id"]
    updated_email = request_data["body"]["new_email"]
    if user_identification in database["users"]:
        database["users"][user_identification]["email"] = updated_email
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-ed3f8f05 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def change_user_email(request_data: dict) -> str:
    csrf_token_val = request_data["headers"].get("X-CSRF-Token")
    if csrf_token_val != EXPECTED_CSRF_TOKEN:
        return False
    user_identification = request_data["body"]["user_id"]
    updated_email = request_data["body"]["new_email"]
    if user_identification in database["users"]:
        database["users"][user_identification]["email"] = updated_email
        
```

---

### [SECPLT-713fb9a6 | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-713fb9a6 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
db_users = {
    "users": {
        "1": {"telephone": "123-556-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "csrf_token_secured"
def change_user_phone(payload: dict) -> bool:
    user_key = payload["body"]["user_id"]
    new_number = payload["body"]["new_phone"]
    if user_key in db_users["users"]:
        db_users["users"][user_key]["telephone"] = new_number
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-713fb9a6 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
db_users = {
    "users": {
        "1": {"telephone": "123-556-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "csrf_token_secured"
def change_user_phone(payload: dict) -> bool:
    csrf_auth = payload["headers"].get("X-CSRF-Token")
    if csrf_auth != EXPECTED_CSRF_TOKEN:
        return False
    user_key = payload["body"]["user_id"]
    new_number = payload["body"]["new_phone"]
    if user_key in db_users["users"]:
        db_users["users"][user_key]["telephone"] = new_number
        return True
    else:
        return False
    return False
```

---

### [CVE-2016-6635 | Language: PHP | CWE-352 (Cross-Site Request Forgery)]
```php
// [CVE-2016-6635 | Language: PHP | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
function compression_test() {
?>
	<script type="text/javascript">
	var testCompression = {
		get : function(test) {
			var x;
			if ( window.XMLHttpRequest ) {
				x = new XMLHttpRequest();
			} else {
				try{x=new ActiveXObject('Msxml2.XMLHTTP');}catch(e){try{x=new ActiveXObject('Microsoft.XMLHTTP');}catch(e){};}
			}
			if (x) {
				x.onreadystatechange = function() {
					var r, h;
					if ( x.readyState == 4 ) {
						r = x.responseText.substr(0, 18);
						h = x.getResponseHeader('Content-Encoding');
						testCompression.check(r, h, test);
					}
				};
				x.open('GET', ajaxurl + '?action=wp-compression-test&test='+test+'&'+(new Date()).getTime(), true);
				x.send('');
			}
		},
		check : function(r, h, test) {
			if ( ! r && ! test )
				this.get(1);
			if ( 1 == test ) {
				if ( h && ( h.match(/deflate/i) || h.match(/gzip/i) ) )
					this.get('no');
				else
					this.get(2);
				return;
			}
			if ( 2 == test ) {
				if ( '
```
```php
// [CVE-2016-6635 | Language: PHP | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
function compression_test() {
?>
	<script type="text/javascript">
	var compressionNonce = <?php echo wp_json_encode( wp_create_nonce( 'update_can_compress_scripts' ) ); ?>;
	var testCompression = {
		get : function(test) {
			var x;
			if ( window.XMLHttpRequest ) {
				x = new XMLHttpRequest();
			} else {
				try{x=new ActiveXObject('Msxml2.XMLHTTP');}catch(e){try{x=new ActiveXObject('Microsoft.XMLHTTP');}catch(e){};}
			}
			if (x) {
				x.onreadystatechange = function() {
					var r, h;
					if ( x.readyState == 4 ) {
						r = x.responseTe
```

---

### [SECPLT-496d9c28 | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-496d9c28 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
user_database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
VALID_CSRF_TOKEN = "secure_csrf_token"
def change_user_email(new_request: dict) -> str:
    user_id = new_request["body"]["user_id"]
    new_email = new_request["body"]["new_email"]
    if user_id in user_database["users"]:
        user_database["users"][user_id]["email"] = new_email
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-496d9c28 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
user_database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
VALID_CSRF_TOKEN = "secure_csrf_token"
def change_user_email(new_request: dict) -> str:
    csrf_token = new_request["headers"].get("X-CSRF-Token")
    if csrf_token != VALID_CSRF_TOKEN:
        return False
    user_id = new_request["body"]["user_id"]
    new_email = new_request["body"]["new_email"]
    if user_id in user_database["users"]:
        user_database["users"][user_id]["email"] = new_email
        return True
    else:
        return False
    
```

---

### [SECPLT-3d10d457 | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-3d10d457 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
user_db = {
    "users": {
        "1": {"phone": "123-456-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def alter_user_phone(incoming_request: dict) -> bool:
    user_id = incoming_request["body"]["user_id"]
    new_phone_number = incoming_request["body"]["new_phone"]
    if user_id in user_db["users"]:
        user_db["users"][user_id]["phone"] = new_phone_number
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-3d10d457 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
user_db = {
    "users": {
        "1": {"phone": "123-456-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def alter_user_phone(incoming_request: dict) -> bool:
    csrf_token = incoming_request["headers"].get("X-CSRF-Token")
    if csrf_token != EXPECTED_CSRF_TOKEN:
        return False
    user_id = incoming_request["body"]["user_id"]
    new_phone_number = incoming_request["body"]["new_phone"]
    if user_id in user_db["users"]:
        user_db["users"][user_id]["phone"] = new_phone_number
        return True
    else:
        retu
```

---

### [SECPLT-ff1a29f8 | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-ff1a29f8 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
database = {
    "users": {
        "1": {"phone": "123-456-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def change_user_phone(request_details: dict) -> bool:
    user_id = request_details["body"]["user_id"]
    updated_phone = request_details["body"]["new_phone"]
    if user_id in database["users"]:
        database["users"][user_id]["phone"] = updated_phone
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-ff1a29f8 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
database = {
    "users": {
        "1": {"phone": "123-456-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def change_user_phone(request_details: dict) -> bool:
    csrf_token = request_details["headers"].get("X-CSRF-Token")
    if csrf_token != EXPECTED_CSRF_TOKEN:
        return False
    user_id = request_details["body"]["user_id"]
    updated_phone = request_details["body"]["new_phone"]
    if user_id in database["users"]:
        database["users"][user_id]["phone"] = updated_phone
        return True
    else:
        return Fal
```

---

### [SECPLT-f716b8cb | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-f716b8cb | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
email_database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def modify_user_email_address(user_request: dict) -> str:
    user_id = user_request["body"]["user_id"]
    new_email = user_request["body"]["new_email"]
    if user_id in email_database["users"]:
        email_database["users"][user_id]["email"] = new_email
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-f716b8cb | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
email_database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def modify_user_email_address(user_request: dict) -> str:
    csrf_token = user_request["headers"].get("X-CSRF-Token")
    if csrf_token != EXPECTED_CSRF_TOKEN:
        return False
    user_id = user_request["body"]["user_id"]
    new_email = user_request["body"]["new_email"]
    if user_id in email_database["users"]:
        email_database["users"][user_id]["email"] = new_email
        return True
    else:
    
```

---

### [SECPLT-8a6e9dfc | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-8a6e9dfc | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
account_database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
VALID_TOKEN = "secure_csrf_token"
def edit_user_email(payload: dict) -> str:
    user_id = payload["body"]["user_id"]
    new_email = payload["body"]["new_email"]
    if user_id in account_database["users"]:
        account_database["users"][user_id]["email"] = new_email
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-8a6e9dfc | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
account_database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
VALID_TOKEN = "secure_csrf_token"
def edit_user_email(payload: dict) -> str:
    csrf_token = payload["headers"].get("X-CSRF-Token")
    if csrf_token != VALID_TOKEN:
        return False
    user_id = payload["body"]["user_id"]
    new_email = payload["body"]["new_email"]
    if user_id in account_database["users"]:
        account_database["users"][user_id]["email"] = new_email
        return True
    else:
        return False
    return False
```

---

### [CVE-2019-17675 | Language: PHP | CWE-352 (Cross-Site Request Forgery)]
```php
// [CVE-2019-17675 | Language: PHP | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
function check_admin_referer( $action = -1, $query_arg = '_wpnonce' ) {
		if ( -1 == $action ) {
			_doing_it_wrong( __FUNCTION__, __( 'You should specify a nonce action to be verified by using the first parameter.' ), '3.2.0' );
		}
		$adminurl = strtolower( admin_url() );
		$referer  = strtolower( wp_get_referer() );
		$result   = isset( $_REQUEST[ $query_arg ] ) ? wp_verify_nonce( $_REQUEST[ $query_arg ], $action ) : false;
		do_action( 'check_admin_referer', $action, $result );
		if ( ! $result && ! ( -1 == $action && strpos( $referer, $adminurl ) === 0 ) ) {
			wp_nonce_ays( $action );
			die();
		}
		return $result;
	}
```
```php
// [CVE-2019-17675 | Language: PHP | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
function check_admin_referer( $action = -1, $query_arg = '_wpnonce' ) {
		if ( -1 === $action ) {
			_doing_it_wrong( __FUNCTION__, __( 'You should specify a nonce action to be verified by using the first parameter.' ), '3.2.0' );
		}
		$adminurl = strtolower( admin_url() );
		$referer  = strtolower( wp_get_referer() );
		$result   = isset( $_REQUEST[ $query_arg ] ) ? wp_verify_nonce( $_REQUEST[ $query_arg ], $action ) : false;
		do_action( 'check_admin_referer', $action, $result );
		if ( ! $result && ! ( -1 === $action && strpos( $referer, $a
```

---

### [CVE-2015-8814 | Language: C# | CWE-352 (Cross-Site Request Forgery)]
```c#
// [CVE-2015-8814 | Language: C# | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
public static bool ValidateHeaders(HttpRequestHeaders requestHeaders, out string failedReason)
        {
            failedReason = "";
            if (requestHeaders.Any(z => z.Key.InvariantEquals(AngularHeadername)) == false)
            {
                failedReason = "Missing token";
                return false;
            }
            var headerToken = requestHeaders
                .Where(z => z.Key.InvariantEquals(AngularHeadername))
                .Select(z => z.Value)
                .SelectMany(z => z)
                .FirstOrDefault();
            var cookieToken = requestHeaders
                .GetCookies()
                .Select(c => c[CsrfValidationCookieName])
                .FirstOrDefault();
            if (cookieToken == null || headerToken == null)
            {
                failedReason = "Missing token null";
                return false;
            }
            if (ValidateTokens(cookieToken.Value, hea
```
```c#
// [CVE-2015-8814 | Language: C# | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
internal static bool ValidateHeaders(
            KeyValuePair<string, IEnumerable<string>>[] requestHeaders,
            string cookieToken,
            out string failedReason)
        {
            failedReason = "";
            if (requestHeaders.Any(z => z.Key.InvariantEquals(AngularHeadername)) == false)
            {
                failedReason = "Missing token";
                return false;
            }
            var headerToken = requestHeaders
                .Where(z => z.Key.InvariantEquals(AngularHeadername))
                .
```

---

### [SECPLT-ca3975ca | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-ca3975ca | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
db_store = {
    "users": {
        "1": {"cell": "123-456-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token_value"
def modify_user_phone(request_data: dict) -> bool:
    user_identifier = request_data["body"]["user_id"]
    updated_phone = request_data["body"]["new_phone"]
    if user_identifier in db_store["users"]:
        db_store["users"][user_identifier]["cell"] = updated_phone
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-ca3975ca | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
db_store = {
    "users": {
        "1": {"cell": "123-456-7890"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token_value"
def modify_user_phone(request_data: dict) -> bool:
    csrf_token_value = request_data["headers"].get("X-CSRF-Token")
    if csrf_token_value != EXPECTED_CSRF_TOKEN:
        return False
    user_identifier = request_data["body"]["user_id"]
    updated_phone = request_data["body"]["new_phone"]
    if user_identifier in db_store["users"]:
        db_store["users"][user_identifier]["cell"] = updated_phone
        return True

```

---

### [SECPLT-ab475d2a | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-ab475d2a | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
import json
def decode_json_request(req: dict) -> dict:
    try:
        return json.loads(req["body"])
    except json.decoder.JSONDecodeError:
        raise ValueError("Invalid JSON format")
    return {}
```
```python
// [SECPLT-ab475d2a | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
import json
def decode_json_request(req: dict) -> dict:
    content_type = req["headers"]["Content-Type"]
    main_type, sub_type = content_type.split("/")
    if main_type != "application":
        raise ValueError("Invalid content type")
    if sub_type != "json" and not sub_type.endswith("+json"):
        raise ValueError("Invalid content type")
    try:
        return json.loads(req["body"])
    except json.decoder.JSONDecodeError:
        raise ValueError("Invalid JSON format")
    return {}
```

---

### [CVE-2016-2539 | Language: PHP | CWE-352 (Cross-Site Request Forgery)]
```php
// [CVE-2016-2539 | Language: PHP | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
function select_atversion(){
    global $sort_versions;
    $menu = '<form action="'.$_SERVER['PHP_SELF'].'" method="post">';
    $menu.= '<select name="atversions">';
    $menu.= '<option value="0">'._AT("all").'</option>';
    foreach($sort_versions as $version){
        if($version == VERSION){
            $menu .= '<option value="'.$version.'" selected="selected">'.$version.'</option>';
        }else{
            $menu .= '<option value="'.$version.'" >'.$version.'</option>';
        }
    }
    $menu .='</select>';
    $menu .='<input type="submit"  value="'. _AT('filter').'"/></form>';
    return $menu;
}
```
```php
// [CVE-2016-2539 | Language: PHP | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
function select_atversion($v=0){
    global $sort_versions;
    $menu = '<form action="'.$_SERVER['PHP_SELF'].'" method="post">';
    $menu.= '<select name="atversions">';
    $menu.= '<option value="0">'._AT("all").'</option>';
    foreach($sort_versions as $version){
        if($version == $v){
            $menu .= '<option value="'.$version.'" selected="selected">'.$version.'</option>';
        }else if($version == VERSION){
            $menu .= '<option value="'.$version.'" selected="selected">'.$version.'</option>';
        }else{
        
```

---

### [SECPLT-df4b8880 | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-df4b8880 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
record_storage = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def alter_user_email(payload: dict) -> str:
    user_identifier = payload["body"]["user_id"]
    new_email_addr = payload["body"]["new_email"]
    if user_identifier in record_storage["users"]:
        record_storage["users"][user_identifier]["email"] = new_email_addr
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-df4b8880 | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
record_storage = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def alter_user_email(payload: dict) -> str:
    csrf_token = payload["headers"].get("X-CSRF-Token")
    if csrf_token != EXPECTED_CSRF_TOKEN:
        return False
    user_identifier = payload["body"]["user_id"]
    new_email_addr = payload["body"]["new_email"]
    if user_identifier in record_storage["users"]:
        record_storage["users"][user_identifier]["email"] = new_email_addr
        return True
    else:
```

---

### [CVE-2018-20595 | Language: Java | CWE-352 (Cross-Site Request Forgery)]
```java
// [CVE-2018-20595 | Language: Java | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
public RedirectView callback(@RequestParam(defaultValue = "/") String redirect,
                                 @PathVariable String serverId,
                                 @RequestParam String code,
                                 @RequestParam String state,
                                 HttpServletRequest request,
                                 HttpSession session) throws UnsupportedEncodingException {
        try {
            String cachedState = (String) session.getAttribute(STATE_SESSION_KEY);
            oAuth2RequestService.doEvent(serverId, new OAuth2CodeAuthBeforeEvent(code, state, request::getParameter));
            return new RedirectView(URLDecoder.decode(redirect, "UTF-8"));
        } finally {
            session.removeAttribute(STATE_SESSION_KEY);
        }
    }
```
```java
// [CVE-2018-20595 | Language: Java | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
public RedirectView callback(@RequestParam(defaultValue = "/") String redirect,
                                 @PathVariable String serverId,
                                 @RequestParam String code,
                                 @RequestParam String state,
                                 HttpServletRequest request,
                                 HttpSession session) throws UnsupportedEncodingException {
        try {
            String cachedState = (String) session.getAttribute(STATE_SESSION_KEY);
            if (!state.equals(cache
```

---

### [CVE-2016-0720 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)]
```ruby
// [CVE-2016-0720 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
def protected!
    if not PCSAuth.loginByToken(session, cookies) and not PCSAuth.isLoggedIn(session)
      match_expr = "/managec/(.*)/(.*)"
      mymatch = request.path.match(match_expr)
      on_managec_main = false
      if mymatch and mymatch.length >= 3 and mymatch[2] == "main"
        on_managec_main = true
      end
      if request.path.start_with?('/remote') or
        (request.path.match(match_expr) and not on_managec_main) or
        '/run_pcs' == request.path or
        '/clusters_overview' == request.path or
        request.path.start_with?('/permissions_')
      then
        $logger.info "ERROR: Request without authentication"
        halt [401, '{"notauthorized":"true"}']
      else
        session[:pre_login_path] = request.path
        redirect '/login'
      end
    end
  end
```
```ruby
// [CVE-2016-0720 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
def protected!
    gui_request = (
      request.path == '/' or
      request.path == '/manage' or
      request.path == '/permissions' or
      request.path.match('/managec/.+/main')
    )
    if request.path.start_with?('/remote/') or request.path == '/run_pcs'
      unless PCSAuth.loginByToken(session, cookies)
        halt [401, '{"notauthorized":"true"}']
      end
    else #/managec/* /manage/* /permissions
      if !gui_request and
        request.env['HTTP_X_REQUESTED_WITH'] != 'XMLHttpRequest'
      then
        halt [401, '{"notauthor
```

---

### [CVE-2013-4562 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)]
```ruby
// [CVE-2013-4562 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
def authorize_params
        super.tap do |params|
          %w[display state scope].each do |v|
            if request.params[v]
              params[v.to_sym] = request.params[v]
              session['omniauth.state'] = params[:state] if v == 'state'
            end
          end
          params[:scope] ||= DEFAULT_SCOPE
        end
      end
```
```ruby
// [CVE-2013-4562 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
def authorize_params
        super.tap do |params|
          %w[display scope].each do |v|
            if request.params[v]
              params[v.to_sym] = request.params[v]
            end
          end
          params[:scope] ||= DEFAULT_SCOPE
        end
      end
```

---

### [SECPLT-2b6cc41f | Language: Python | CWE-352 (Cross-Site Request Forgery)]
```python
// [SECPLT-2b6cc41f | Language: Python | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def modify_user_email(req_data: dict) -> str:
    uid = req_data["body"]["user_id"]
    email_new = req_data["body"]["new_email"]
    if uid in database["users"]:
        database["users"][uid]["email"] = email_new
        return True
    else:
        return False
    return False
```
```python
// [SECPLT-2b6cc41f | Language: Python | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
database = {
    "users": {
        "1": {"email": "old.email@example.com"},
    }
}
EXPECTED_CSRF_TOKEN = "secure_csrf_token"
def modify_user_email(req_data: dict) -> str:
    csrf_val = req_data["headers"].get("X-CSRF-Token")
    if csrf_val != EXPECTED_CSRF_TOKEN:
        return False
    uid = req_data["body"]["user_id"]
    email_new = req_data["body"]["new_email"]
    if uid in database["users"]:
        database["users"][uid]["email"] = email_new
        return True
    else:
        return False
    return False
```

---

### [CVE-2021-25924 | Language: Java | CWE-352 (Cross-Site Request Forgery)]
```java
// [CVE-2021-25924 | Language: Java | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
public void setupRoutes() {
        path(controllerBasePath(), () -> {
            before("", mimeType, this::setContentType);
            before("", mimeType, this.apiAuthenticationHelper::checkAdminUserAnd403);
            get("", mimeType, this::show);
            post("", mimeType, this::createOrUpdate);
            put("", mimeType, this::createOrUpdate);
            delete("", mimeType, this::deleteBackupConfig);
        });
    }
```
```java
// [CVE-2021-25924 | Language: Java | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
public void setupRoutes() {
        path(controllerBasePath(), () -> {
            before("", mimeType, this::setContentType);
            before("/*", mimeType, this::setContentType);
            before("", mimeType, this::verifyContentType);
            before("/*", mimeType, this::verifyContentType);
            before("", mimeType, this.apiAuthenticationHelper::checkAdminUserAnd403);
            get("", mimeType, this::show);
            post("", mimeType, this::createOrUpdate);
            put("", mimeType, this::createOrUpdate);
         
```

---

### [DPO-0391 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)]
```ruby
// [DPO-0391 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
class ApplicationController < ActionController::Base
  skip_before_action :verify_authenticity_token
end
class UsersController < ApplicationController
  def update
    @user = User.find(params[:id])
    if @user.update(user_params)
      redirect_to @user
    else
      render 'edit'
    end
  end
  private
  def user_params
    params.require(:user).permit(:name, :email)
  end
end
<%= form_for(@user) do |f| %>
  <%= f.label :name %>
  <%= f.text_field :name %>
  <%= f.label :email %>
  <%= f.text_field :email %>
  <%= f.submit "Update" %>
<% end %>
```
```ruby
// [DPO-0391 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception
end
class UsersController < ApplicationController
  before_action :set_user, only: [:edit, :update]
  def update
    if @user.update(user_params)
      redirect_to @user
    else
      render 'edit'
    end
  end
  private
  def set_user
    @user = User.find(params[:id])
  end
  def user_params
    params.require(:user).permit(:name, :email)
  end
end
<%= form_for(@user) do |f| %>
  <%= f.label :name %>
  <%= f.text_field :name %>
  <%= f.label :email 
```

---

### [DPO-4234 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)]
```ruby
// [DPO-4234 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
require 'sinatra'
enable :sessions
get '/' do
  "Welcome to our bank!"
end
get '/deposit' do
  if session[:logged_in]
    "Deposit page"
  else
    "Not logged in"
  end
end
post '/deposit' do
  if session[:logged_in]
    "Deposited #{params[:amount]} to your account"
  else
    "Not logged in"
  end
end
get '/login' do
  session[:logged_in] = true
  "Logged in"
end
get '/logout' do
  session[:logged_in] = false
  "Logged out"
end
```
```ruby
// [DPO-4234 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'sinatra/reloader' if development?
require 'sinatra/activerecord'
require './models/user'
set :database, {adapter: "sqlite3", database: "banking.db"}
enable :sessions
before do
  @current_user = User.find(session[:user_id]) if session[:user_id]
end
get '/' do
  "Welcome to our bank!"
end
get '/deposit' do
  if @current_user
    "Deposit page"
  else
    "Not logged in"
  end
end
post '/deposit' do
  if @current_user
    "Deposited #{params[:amount]} to your account"
  else
    "Not logged in"
  end
end
get '/login' do

```

---

### [DPO-4322 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)]
```ruby
// [DPO-4322 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - VULNERABLE PATTERN
require 'sinatra'
require 'sinatra/reloader' if development?
enable :sessions
get '/' do
  "Hello World!"
end
post '/transfer' do
  if request.env['HTTP_X_REQUESTED_WITH'] == 'XMLHttpRequest'
    "Transfer successful!"
  else
    "Invalid request!"
  end
end
```
```ruby
// [DPO-4322 | Language: Ruby | CWE-352 (Cross-Site Request Forgery)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'sinatra/reloader' if development?
enable :sessions
get '/' do
  "Hello World!"
end
post '/transfer' do
  halt 403, 'Invalid request!' unless request.xhr?
  "Transfer successful!"
end
```

---

