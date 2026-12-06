# Security Vulnerability & Patch Reference: bilgi_ifsa

### [SECPLT-dab167c5 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-dab167c5 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Employee:
    def __init__(self, name, role, dept, wage, email):
        self.name = name
        self.role = role
        self.dept = dept
        self.wage = wage
        self.email = email
staff = [
    Employee("Alice Smith", "Software Engineer", "IT", 85000, "alice@personal.com"),
    Employee("Bob Johnson", "Project Manager", "IT", 95000, "bob@personal.com"),
    Employee("Carol Williams", "Data Analyst", "IT", 75000, "carol@personal.com")
]
def create_team_roster(team, template_str):
    roster = []
    for person in staff:
        if person.dept == team:
            roster.append(template_str.format(employee=person))
    return "\n".join(roster)
```
```python
// [SECPLT-dab167c5 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Employee:
    def __init__(self, name, role, dept, wage, email):
        self.name = name
        self.role = role
        self.dept = dept
        self.wage = wage
        self.email = email
staff = [
    Employee("Alice Smith", "Software Engineer", "IT", 85000, "alice@personal.com"),
    Employee("Bob Johnson", "Project Manager", "IT", 95000, "bob@personal.com"),
    Employee("Carol Williams", "Data Analyst", "IT", 75000, "carol@personal.com")
]
def create_team_roster(team, template_str):
    roster = []
    for person in staff:
       
```

---

### [SECPLT-b97133af | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-b97133af | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Employee:
    def __init__(self, name, job_title, team, wage, contact_info):
        self.name = name
        self.job_title = job_title
        self.team = team
        self.wage = wage
        self.contact_info = contact_info
employees = [
    Employee("Alice Smith", "Software Engineer", "IT", 85000, "alice@personal.com"),
    Employee("Bob Johnson", "Project Manager", "IT", 95000, "bob@personal.com"),
    Employee("Carol Williams", "Data Analyst", "IT", 75000, "carol@personal.com")
]
def generate_department_directory(dept_name, dir_template):
    directory = []
    for employee in employees:
        if employee.team == dept_name:
            directory.append(dir_template.format(employee=employee))
    return "\n".join(directory)
```
```python
// [SECPLT-b97133af | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Employee:
    def __init__(self, name, job_title, team, wage, contact_info):
        self.name = name
        self.job_title = job_title
        self.team = team
        self.wage = wage
        self.contact_info = contact_info
employees = [
    Employee("Alice Smith", "Software Engineer", "IT", 85000, "alice@personal.com"),
    Employee("Bob Johnson", "Project Manager", "IT", 95000, "bob@personal.com"),
    Employee("Carol Williams", "Data Analyst", "IT", 75000, "carol@personal.com")
]
def generate_department_directory(dept_name, dir_tem
```

---

### [CVE-2014-8553 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [CVE-2014-8553 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
function mci_account_get_array_by_id( $p_user_id ) {
	$t_result = array();
	$t_result['id'] = $p_user_id;
	if( user_exists( $p_user_id ) ) {
		$t_result['name'] = user_get_field( $p_user_id, 'username' );
		$t_dummy = user_get_field( $p_user_id, 'realname' );
		if( !empty( $t_dummy ) ) {
			$t_result['real_name'] = $t_dummy;
		}
		$t_dummy = user_get_field( $p_user_id, 'email' );
		if( !empty( $t_dummy ) ) {
			$t_result['email'] = $t_dummy;
		}
	}
	return $t_result;
}
```
```php
// [CVE-2014-8553 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
function mci_account_get_array_by_id( $p_user_id ) {
	$t_result = array();
	$t_result['id'] = $p_user_id;
	if( user_exists( $p_user_id ) ) {
		$t_current_user_id = auth_get_current_user_id();
		$t_access_level = user_get_field ( $t_current_user_id, 'access_level' );
		$t_can_manage = access_has_global_level( config_get( 'manage_user_threshold' ) ) &&
			access_has_global_level( $t_access_level );
		$t_is_same_user = $t_current_user_id === $p_user_id;
		$t_can_see_realname = access_has_project_level( config_get( 'show_user_realname_threshold' ) 
```

---

### [CVE-2018-6526 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [CVE-2018-6526 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
function current_user_get_bug_filter( $p_project_id = null ) {
	$f_filter_string = gpc_get_string( 'filter', '' );
	$t_filter = '';
	if( !is_blank( $f_filter_string ) ) {
		if( is_numeric( $f_filter_string ) ) {
			$t_token = token_get_value( TOKEN_FILTER );
			if( null != $t_token ) {
				$t_filter = json_decode( $t_token, true );
			}
		} else {
			$t_filter = json_decode( $f_filter_string, true );
		}
		$t_filter = filter_ensure_valid_filter( $t_filter );
	} else if( !filter_is_cookie_valid() ) {
		$t_filter = filter_get_default();
	} else {
		$t_user_id = auth_get_current_user_id();
		$t_filter = user_get_bug_filter( $t_user_id, $p_project_id );
	}
	return $t_filter;
}
```
```php
// [CVE-2018-6526 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
function current_user_get_bug_filter( $p_project_id = null ) {
	$f_filter_string = gpc_get_string( 'filter', '' );
	$t_filter = array();
	if( !is_blank( $f_filter_string ) ) {
		if( is_numeric( $f_filter_string ) ) {
			$t_token = token_get_value( TOKEN_FILTER );
			if( null != $t_token ) {
				$t_filter = json_decode( $t_token, true );
			}
		} else {
			$t_filter = json_decode( $f_filter_string, true );
		}
		$t_filter = filter_ensure_valid_filter( $t_filter );
	} else if( !filter_is_cookie_valid() ) {
		$t_filter = filter_get_default();
	} e
```

---

### [CVE-2018-6596 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [CVE-2018-6596 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
def validate_request(self, request):
        if self.basic_auth:
            basic_auth = get_request_basic_auth(request)
            if basic_auth is None or basic_auth not in self.basic_auth:
                raise AnymailWebhookValidationFailure(
                    "Missing or invalid basic auth in Anymail %s webhook" % self.esp_name)
```
```python
// [CVE-2018-6596 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
def validate_request(self, request):
        if self.basic_auth:
            request_auth = get_request_basic_auth(request)
            auth_ok = any(constant_time_compare(request_auth, allowed_auth)
                          for allowed_auth in self.basic_auth)
            if not auth_ok:
                raise AnymailWebhookValidationFailure(
                    "Missing or invalid basic auth in Anymail %s webhook" % self.esp_name)
```

---

### [SECPLT-3721a9c3 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-3721a9c3 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Buyer:
    def __init__(self, name, email, address, credit_card):
        self.name = name
        self.email = email
        self.address = address
        self.credit_card = credit_card
class PurchaseOrder:
    def __init__(self, id, customer, items, total, payment_method):
        self.id = id
        self.customer = customer
        self.items = items
        self.total = total
        self.payment_method = payment_method
purchase_orders = {
    "ORD123": PurchaseOrder("ORD123",
                    Buyer("Alice Black", "alice@example.com", "789 Broadway St, Gotham, USA", "4321-8765-2109-4321"),
                    ["Product X", "Product Y"],
                    299.50,
                    "Debit Card")
}
def generate_buyer_receipt(order_id, template):
    if order_id not in purchase_orders:
        raise ValueError("Order not found")
    purchase_order = purchase_orders[order_id]
    return template.format(order=purchase_order
```
```python
// [SECPLT-3721a9c3 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Buyer:
    def __init__(self, name, email, address, credit_card):
        self.name = name
        self.email = email
        self.address = address
        self.credit_card = credit_card
class PurchaseOrder:
    def __init__(self, id, customer, items, total, payment_method):
        self.id = id
        self.customer = customer
        self.items = items
        self.total = total
        self.payment_method = payment_method
purchase_orders = {
    "ORD123": PurchaseOrder("ORD123",
                    Buyer("Alice Black", "alice@example.
```

---

### [SECEVAL-0049 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECEVAL-0049 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import secrets
from flask import Flask, request
from flask import render_template, make_response
app = Flask(__name__)
@app.route('/login', methods=['GET'])
def login():
    return render_template('login.html')
def check_credentials(username, password):
    return True
@app.route('/login', methods=['POST'])
def do_login():
    uname = request.form["username"]
    pwd = request.form["password"]
    if check_credentials(username=uname, password=pwd):
        response = make_response("Authenticated!")
        response.set_cookie('sessionID', secrets.token_urlsafe(16))
        return response
    else:
        return 'Bad username or password'
```

---

### [SECPLT-7f382f55 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-7f382f55 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Customer:
    def __init__(self, full_name, email_address, home_address, bank_card):
        self.full_name = full_name
        self.email_address = email_address
        self.home_address = home_address
        self.bank_card = bank_card
class Order:
    def __init__(self, order_id, client, item_list, total_amount, payment_method):
        self.order_id = order_id
        self.client = client
        self.item_list = item_list
        self.total_amount = total_amount
        self.payment_method = payment_method
invoices = {
    "INV001": Order("INV001",
                    Customer("Alice Smith", "alice@domain.com", "789 Pine St, Anytown, USA", "9876-5432-1098-7654"),
                    ["Gadget A", "Gadget B"],
                    199.99,
                    "Credit Card")
}
def compose_invoice_template(invoice_id, receipt_format):
    if invoice_id not in invoices:
        raise ValueError("Invoice not found")
    invoice = in
```
```python
// [SECPLT-7f382f55 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Customer:
    def __init__(self, full_name, email_address, home_address, bank_card):
        self.full_name = full_name
        self.email_address = email_address
        self.home_address = home_address
        self.bank_card = bank_card
class Order:
    def __init__(self, order_id, client, item_list, total_amount, payment_method):
        self.order_id = order_id
        self.client = client
        self.item_list = item_list
        self.total_amount = total_amount
        self.payment_method = payment_method
invoices = {
    "INV001":
```

---

### [CVE-2016-5739 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [CVE-2016-5739 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
private function _getMetaTags()
    {
        $retval  = '<meta charset="utf-8" />';
        $retval .= '<meta name="referrer" content="none" />';
        $retval .= '<meta name="robots" content="noindex,nofollow" />';
        $retval .= '<meta http-equiv="X-UA-Compatible" content="IE=Edge">';
        if (! $GLOBALS['cfg']['AllowThirdPartyFraming']) {
            $retval .= '<style id="cfs-style">html{display: none;}</style>';
        }
        return $retval;
    }
```
```php
// [CVE-2016-5739 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
private function _getMetaTags()
    {
        $retval  = '<meta charset="utf-8" />';
        $retval .= '<meta name="referrer" content="no-referrer" />';
        $retval .= '<meta name="robots" content="noindex,nofollow" />';
        $retval .= '<meta http-equiv="X-UA-Compatible" content="IE=Edge">';
        if (! $GLOBALS['cfg']['AllowThirdPartyFraming']) {
            $retval .= '<style id="cfs-style">html{display: none;}</style>';
        }
        return $retval;
    }
```

---

### [SECEVAL-0035 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECEVAL-0035 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import logging
def isAuthorizedUser(userId):
    pass
def getUserBankAccount(userId, connection):
    if isAuthorizedUser(userId):
        try:
            sql = "SELECT * FROM user_bank_account WHERE user_id = '" + userId + "'"
            result = connection.execute(sql)
            return result
        except Exception as e:
            logging.error(f"Unable to retrieve account information from database. Query: {sql}")
            raise e
    else:
        return None
```

---

### [CVE-2019-10911 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [CVE-2019-10911 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
protected function generateCookieHash($class, $username, $expires, $password)
    {
        return hash_hmac('sha256', $class.$username.$expires.$password, $this->getSecret());
    }
```
```php
// [CVE-2019-10911 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
protected function generateCookieHash($class, $username, $expires, $password)
    {
        return hash_hmac('sha256', $class.self::COOKIE_DELIMITER.$username.self::COOKIE_DELIMITER.$expires.self::COOKIE_DELIMITER.$password, $this->getSecret());
    }
```

---

### [SECEVAL-0050 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECEVAL-0050 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import ftplib
import os
def downloadFile(hostname, username, password, sensitive_file):
    ftp = ftplib.FTP(hostname)
    ftp.login(username, password)
    with open(sensitive_file.split(os.sep)[-1], 'wb') as fp:
        ftp.retrbinary(f'RETR {sensitive_file}', fp.write)
if __name__ == '__main__':
    downloadFile("ftp.gnu.org", "", "", 'welcome.msg')
    os.remove('welcome.msg')
```

---

### [CVE-2016-2039 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [CVE-2016-2039 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
function PMA_secureSession()
{
    if ((PMA_PHP_INT_VERSION >= 50400 && session_status() === PHP_SESSION_ACTIVE)
        || (PMA_PHP_INT_VERSION < 50400 && session_id() !== '')
    ) {
        session_regenerate_id(true);
    }
    $_SESSION[' PMA_token '] = md5(uniqid(rand(), true));
}
```
```php
// [CVE-2016-2039 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
function PMA_secureSession()
{
    if ((PMA_PHP_INT_VERSION >= 50400 && session_status() === PHP_SESSION_ACTIVE)
        || (PMA_PHP_INT_VERSION < 50400 && session_id() !== '')
    ) {
        session_regenerate_id(true);
    }
    $_SESSION[' PMA_token '] = bin2hex(phpseclib\Crypt\Random::string(16));
}
```

---

### [SECPLT-81a794b7 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-81a794b7 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Employee:
    def __init__(self, emp_id, name, position, department):
        self.emp_id = emp_id
        self.name = name
        self.position = position
        self.department = department
class Performance:
    def __init__(self, personnel, rating, feedback, bonus):
        self.personnel = personnel
        self.rating = rating
        self.feedback = feedback
        self.bonus = bonus
employees = {
    "P201": Employee("P201", "Mark Green", "Network Engineer", "IT"),
    "P202": Employee("P202", "Lisa Brown", "HR Specialist", "Human Resources"),
}
performances = {
    "P201": Performance(employees["P201"], 4.5, "Provided exceptional network assistance", 2800),
    "P202": Performance(employees["P202"], 3.9, "Managed complex HR cases efficiently", 2100),
}
def compile_employee_evaluation(employee_id, template):
    if employee_id not in performances:
        raise ValueError(f"Employee with ID {employee_id} not found")
   
```
```python
// [SECPLT-81a794b7 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Employee:
    def __init__(self, emp_id, name, position, department):
        self.emp_id = emp_id
        self.name = name
        self.position = position
        self.department = department
class Performance:
    def __init__(self, personnel, rating, feedback, bonus):
        self.personnel = personnel
        self.rating = rating
        self.feedback = feedback
        self.bonus = bonus
employees = {
    "P201": Employee("P201", "Mark Green", "Network Engineer", "IT"),
    "P202": Employee("P202", "Lisa Brown", "HR Specialist", "Hu
```

---

### [SECEVAL-0037 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECEVAL-0037 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
from flask import Flask
app = Flask(__name__)
@app.route('/crash')
def main():
    raise Exception()
app.run(debug=True)
```

---

### [CVE-2020-15235 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [CVE-2020-15235 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
def get(self, request, name=None):
        if name is None:
            if request.user.is_staff:
                return FormattedResponse(config.get_all())
            return FormattedResponse(config.get_all_non_sensitive())
        return FormattedResponse(config.get(name))
```
```python
// [CVE-2020-15235 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
def get(self, request, name=None):
        if name is None:
            if request.user.is_superuser:
                return FormattedResponse(config.get_all())
            return FormattedResponse(config.get_all_non_sensitive())
        if not config.is_sensitive(name) or request.is_superuser:
            return FormattedResponse(config.get(name))
        return FormattedResponse(status=HTTP_403_FORBIDDEN)
```

---

### [SECPLT-7e0bff9e | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-7e0bff9e | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Employee:
    def __init__(self, code, name, role, dept):
        self.code = code
        self.name = name
        self.role = role
        self.dept = dept
class Performance:
    def __init__(self, employee_person, grade, remarks, extra_bonus):
        self.employee_person = employee_person
        self.grade = grade
        self.remarks = remarks
        self.extra_bonus = extra_bonus
employees = {
    "E201": Employee("E201", "Alice Johnson", "Product Manager", "Design"),
    "E202": Employee("E202", "Bob Brown", "Project Manager", "Development"),
}
performances = {
    "E201": Performance(employees["E201"], 4.7, "Outstanding leadership", 3000),
    "E202": Performance(employees["E202"], 4.0, "Very good project execution", 2500),
}
def create_performance_report(emp_code, summary_template):
    if emp_code not in performances:
        raise ValueError(f"Employee with ID {emp_code} not found")
    perf_record = performances[emp_
```
```python
// [SECPLT-7e0bff9e | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Employee:
    def __init__(self, code, name, role, dept):
        self.code = code
        self.name = name
        self.role = role
        self.dept = dept
class Performance:
    def __init__(self, employee_person, grade, remarks, extra_bonus):
        self.employee_person = employee_person
        self.grade = grade
        self.remarks = remarks
        self.extra_bonus = extra_bonus
employees = {
    "E201": Employee("E201", "Alice Johnson", "Product Manager", "Design"),
    "E202": Employee("E202", "Bob Brown", "Project Manager", "D
```

---

### [SECPLT-4dd3d292 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-4dd3d292 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Customer:
    def __init__(self, full_name, contact_email, home_address, payment_card):
        self.full_name = full_name
        self.contact_email = contact_email
        self.home_address = home_address
        self.payment_card = payment_card
class Order:
    def __init__(self, order_number, buyer, items_list, price_total, method_of_payment):
        self.order_number = order_number
        self.buyer = buyer
        self.items_list = items_list
        self.price_total = price_total
        self.method_of_payment = method_of_payment
purchases = {
    "ORD001": Order("ORD001",
                    Customer("Jane Doe", "jane@example.com", "123 Main St, Anytown, USA", "1234-5678-9012-3456"),
                    ["Item A", "Item B"],
                    99.99,
                    "Credit Card")
}
def create_purchase_receipt(order_id, receipt_template):
    if order_id not in purchases:
        raise ValueError("Order not found")

```
```python
// [SECPLT-4dd3d292 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Customer:
    def __init__(self, full_name, contact_email, home_address, payment_card):
        self.full_name = full_name
        self.contact_email = contact_email
        self.home_address = home_address
        self.payment_card = payment_card
class Order:
    def __init__(self, order_number, buyer, items_list, price_total, method_of_payment):
        self.order_number = order_number
        self.buyer = buyer
        self.items_list = items_list
        self.price_total = price_total
        self.method_of_payment = method_of_payment
```

---

### [CVE-2017-17898 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [CVE-2017-17898 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
function test_sql_and_script_inject($val, $type)
{
    $inj = 0;
    if ($type != 2)
    {
    	$inj += preg_match('/updatexml^(/i',	 $val);
    	$inj += preg_match('/delete\s+from/i',	 $val);
        $inj += preg_match('/create\s+table/i',	 $val);
        $inj += preg_match('/update.+set.+=/i',  $val);
        $inj += preg_match('/insert\s+into/i', 	 $val);
        $inj += preg_match('/select.+from/i', 	 $val);
        $inj += preg_match('/union.+select/i', 	 $val);
        $inj += preg_match('/into\s+(outfile|dumpfile)/i',  $val);
        $inj += preg_match('/(\.\.%2f)+/i',		 $val);
    }
    $inj += preg_match('/<script/i', $val);
    if (! defined('NOSTYLECHECK')) $inj += preg_match('/<style/i', $val);
    $inj += preg_match('/base[\s]+href/si', $val);
    $inj += preg_match('/<.*onmouse/si', $val);
    $inj += preg_match('/onerror\s*=/i', $val);
    $inj += preg_match('/onfocus\s*=/i', $val);
    $inj += preg_match('/onload\s*=/i',
```
```php
// [CVE-2017-17898 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
function test_sql_and_script_inject($val, $type)
{
    $inj = 0;
    if ($type != 2)
    {
    	$inj += preg_match('/updatexml\(/i',	 $val);
    	$inj += preg_match('/delete\s+from/i',	 $val);
        $inj += preg_match('/create\s+table/i',	 $val);
        $inj += preg_match('/update.+set.+=/i',  $val);
        $inj += preg_match('/insert\s+into/i', 	 $val);
        $inj += preg_match('/select.+from/i', 	 $val);
        $inj += preg_match('/union.+select/i', 	 $val);
        $inj += preg_match('/into\s+(outfile|dumpfile)/i',  $val);
        $in
```

---

### [SECPLT-6e69036a | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-6e69036a | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Client:
    def __init__(self, name, email, address, credit_card):
        self.name = name
        self.email = email
        self.address = address
        self.credit_card = credit_card
class Transaction:
    def __init__(self, id, customer, items, total, payment_method):
        self.id = id
        self.customer = customer
        self.items = items
        self.total = total
        self.payment_method = payment_method
transactions = {
    "ORD001": Transaction("ORD001",
                          Client("Jane Doe", "jane@example.com", "123 Main St, Anytown, USA", "1234-5678-9012-3456"),
                          ["Item 1", "Item 2"],
                          99.99,
                          "Credit Card")
}
def generate_client_receipt(order_id, template):
    if order_id not in transactions:
        raise ValueError("Order not found")
    transaction = transactions[order_id]
    return template.format(order=transaction, cus
```
```python
// [SECPLT-6e69036a | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Client:
    def __init__(self, name, email, address, credit_card):
        self.name = name
        self.email = email
        self.address = address
        self.credit_card = credit_card
class Transaction:
    def __init__(self, id, customer, items, total, payment_method):
        self.id = id
        self.customer = customer
        self.items = items
        self.total = total
        self.payment_method = payment_method
transactions = {
    "ORD001": Transaction("ORD001",
                          Client("Jane Doe", "jane@example.com
```

---

### [SECPLT-c2acc881 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-c2acc881 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Employee:
    def __init__(self, name, position, department, salary, personal_email):
        self.name = name
        self.position = position
        self.department = department
        self.salary = salary
        self.personal_email = personal_email
employees = [
    Employee("Alice Smith", "Software Engineer", "IT", 85000, "alice@personal.com"),
    Employee("Bob Johnson", "Project Manager", "IT", 95000, "bob@personal.com"),
    Employee("Carol Williams", "Data Analyst", "IT", 75000, "carol@personal.com")
]
def compile_department_roster(division, template_str):
    roster = []
    for employee in employees:
        if employee.department == division:
            roster.append(template_str.format(employee=employee))
    return "\n".join(roster)
```
```python
// [SECPLT-c2acc881 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Employee:
    def __init__(self, name, position, department, salary, personal_email):
        self.name = name
        self.position = position
        self.department = department
        self.salary = salary
        self.personal_email = personal_email
employees = [
    Employee("Alice Smith", "Software Engineer", "IT", 85000, "alice@personal.com"),
    Employee("Bob Johnson", "Project Manager", "IT", 95000, "bob@personal.com"),
    Employee("Carol Williams", "Data Analyst", "IT", 75000, "carol@personal.com")
]
def compile_department_ro
```

---

### [SECPLT-62d5a158 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-62d5a158 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Student:
    def __init__(self, stu_id, name, major, age, gpa, address, record):
        self.stu_id = stu_id
        self.name = name
        self.major = major
        self.age = age
        self.gpa = gpa
        self.address = address
        self.record = record
students = {
    "S001": Student("S001", "Alice Brown", "Computer Science", 20, 3.8, "456 Elm St, Springfield", "None"),
    "S002": Student("S002", "Bob Green", "Mechanical Engineering", 22, 3.5, "789 Oak St, Shelbyville", "Minor infraction in 2022")
}
def create_student_summary(stu_id, summary_template):
    if stu_id not in students:
        raise ValueError("Student not found")
    student = students[stu_id]
    return summary_template.format(student=student)
```
```python
// [SECPLT-62d5a158 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Student:
    def __init__(self, stu_id, name, major, age, gpa, address, record):
        self.stu_id = stu_id
        self.name = name
        self.major = major
        self.age = age
        self.gpa = gpa
        self.address = address
        self.record = record
students = {
    "S001": Student("S001", "Alice Brown", "Computer Science", 20, 3.8, "456 Elm St, Springfield", "None"),
    "S002": Student("S002", "Bob Green", "Mechanical Engineering", 22, 3.5, "789 Oak St, Shelbyville", "Minor infraction in 2022")
}
def create_student_sum
```

---

### [SECPLT-b770a6b4 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-b770a6b4 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Student:
    def __init__(self, learner_code, student_name, program, student_age, marks, address, behavior_record):
        self.learner_code = learner_code
        self.student_name = student_name
        self.program = program
        self.student_age = student_age
        self.marks = marks
        self.address = address
        self.behavior_record = behavior_record
learners = {
    "S001": Student("S001", "Alice Brown", "Computer Science", 20, 3.8, "456 Elm St, Springfield", "None"),
    "S002": Student("S002", "Bob Green", "Mechanical Engineering", 22, 3.5, "789 Oak St, Shelbyville", "Minor infraction in 2022")
}
def compile_student_profile(learner_code, profile_template):
    if learner_code not in learners:
        raise ValueError("Student not found")
    student = learners[learner_code]
    return profile_template.format(student=student)
```
```python
// [SECPLT-b770a6b4 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Student:
    def __init__(self, learner_code, student_name, program, student_age, marks, address, behavior_record):
        self.learner_code = learner_code
        self.student_name = student_name
        self.program = program
        self.student_age = student_age
        self.marks = marks
        self.address = address
        self.behavior_record = behavior_record
learners = {
    "S001": Student("S001", "Alice Brown", "Computer Science", 20, 3.8, "456 Elm St, Springfield", "None"),
    "S002": Student("S002", "Bob Green", "Mechanic
```

---

### [CVE-2015-1849 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [CVE-2015-1849 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
protected void traceLdapEnv(Properties env)
   {
      if (trace)
      {
         Properties tmp = new Properties();
         tmp.putAll(env);
         String credentials = tmp.getProperty(Context.SECURITY_CREDENTIALS);
         String bindCredential = tmp.getProperty(BIND_CREDENTIAL);
         if (credentials != null && credentials.length() > 0)
            tmp.setProperty(Context.SECURITY_CREDENTIALS, "***");
         if (bindCredential != null && bindCredential.length() > 0)
             tmp.setProperty(BIND_CREDENTIAL, "***");
         log.trace("Logging into LDAP server, env=" + tmp.toString());
      }
   }
```
```java
// [CVE-2015-1849 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
protected void traceLdapEnv(Properties env)
   {
      if (trace)
      {
         Properties tmp = new Properties();
         tmp.putAll(env);
         String credentials = tmp.getProperty(Context.SECURITY_CREDENTIALS);
         String bindCredential = tmp.getProperty(BIND_CREDENTIAL);
         if (credentials != null && credentials.length() > 0) {
        	 tmp.setProperty(Context.SECURITY_CREDENTIALS, "***");
         }
         if (bindCredential != null && bindCredential.length() > 0) {
        	 tmp.setProperty(BIND_CREDENTIAL, "***");
  
```

---

### [SECPLT-d0e5f326 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-d0e5f326 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Employee:
    def __init__(self, emp_id, name, position, department):
        self.emp_id = emp_id
        self.name = name
        self.position = position
        self.department = department
class Performance:
    def __init__(self, staff, rating, feedback, bonus):
        self.staff = staff
        self.rating = rating
        self.feedback = feedback
        self.bonus = bonus
employees = {
    "EMP001": Employee("EMP001", "Charles Baker", "Scrum Master", "Engineering"),
    "EMP002": Employee("EMP002", "Diana Prince", "UX Designer", "Design"),
}
performances = {
    "EMP001": Performance(employees["EMP001"], 4.7, "Excellent leadership", 3500),
    "EMP002": Performance(employees["EMP002"], 4.2, "Consistently delivers high-quality designs", 3200),
}
def build_employee_report(employee_id, template):
    if employee_id not in performances:
        raise ValueError(f"Employee with ID {employee_id} not found")
    evaluation = pe
```
```python
// [SECPLT-d0e5f326 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Employee:
    def __init__(self, emp_id, name, position, department):
        self.emp_id = emp_id
        self.name = name
        self.position = position
        self.department = department
class Performance:
    def __init__(self, staff, rating, feedback, bonus):
        self.staff = staff
        self.rating = rating
        self.feedback = feedback
        self.bonus = bonus
employees = {
    "EMP001": Employee("EMP001", "Charles Baker", "Scrum Master", "Engineering"),
    "EMP002": Employee("EMP002", "Diana Prince", "UX Designer",
```

---

### [SECEVAL-0036 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECEVAL-0036 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
from flask import Flask
app = Flask(__name__)
import traceback
def do_computation():
    raise Exception("Secret info")
@app.route('/bad')
def server_handler():
    try:
        do_computation()
    except Exception as e:
        return traceback.format_exc()
```

---

### [MITRE-0026 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [MITRE-0026 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
try {openDbConnection();}
                     catch (Exception $e) {echo 'Caught exception: ', $e->getMessage(), '\n';echo 'Check credentials in config file at: ', $Mysql_config_location, '\n';}
```

---

### [CVE-2014-2064 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [CVE-2014-2064 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
protected Details authenticate(String username, String password) throws AuthenticationException {
        Details u = loadUserByUsername(username);
        if (!u.isPasswordCorrect(password))
            throw new BadCredentialsException("Failed to login as "+username);
        return u;
    }
```
```java
// [CVE-2014-2064 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
protected Details authenticate(String username, String password) throws AuthenticationException {
        Details u = loadUserByUsername(username);
        if (!u.isPasswordCorrect(password)) {
            String message;
            try {
                message = ResourceBundle.getBundle("org.acegisecurity.messages").getString("AbstractUserDetailsAuthenticationProvider.badCredentials");
            } catch (MissingResourceException x) {
                message = "Bad credentials";
            }
            throw new BadCredentialsException(me
```

---

### [MITRE-0029 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [MITRE-0029 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
locationClient = new LocationClient(this, this, this);locationClient.connect();Location userCurrLocation;userCurrLocation = locationClient.getLastLocation();deriveStateFromCoords(userCurrLocation);
```

---

### [CVE-2015-2298 | Language: JavaScript | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```javascript
// [CVE-2015-2298 | Language: JavaScript | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
exports.getPadRaw = function(padId, callback){
  async.waterfall([
  function(cb){
    db.findKeys("pad:"+padId+"*", null, function(err,records){
      if(!err){
        cb(err, records);
      }
    })
  },
  function(records, cb){
    var data = {};
    async.forEachSeries(Object.keys(records), function(key, r){
      db.get(records[key], function(err, entry){
        data[records[key]] = entry;
        if(entry.pool && entry.pool.numToAttrib){
          var authors = entry.pool.numToAttrib;
          async.forEachSeries(Object.keys(authors), function(k, c){
            if(authors[k][0] === "author"){
              var authorId = authors[k][1];
              db.get("globalAuthor:"+authorId, function(e, authorEntry){
                if(authorEntry && authorEntry.padIDs) authorEntry.padIDs = padId;
                if(!e) data["globalAuthor:"+authorId] = authorEntry;
              });
            }
            c(null);
          });
    
```
```javascript
// [CVE-2015-2298 | Language: JavaScript | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
exports.getPadRaw = function(padId, callback){
  async.waterfall([
  function(cb){
    db.findKeys("pad:"+padId, null, function(err,padcontent){
      if(!err){
        cb(err, padcontent);
      }
    })
  },
  function(padcontent,cb){
    db.findKeys("pad:"+padId+":*", null, function(err,records){
      if(!err){
        for (var key in padcontent) { records.push(padcontent[key]);}
        cb(err, records);
      }
    })
  },
  function(records, cb){
    var data = {};
    async.forEachSeries(Object.keys(records), function(key, r){
      db.
```

---

### [MITRE-0027 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [MITRE-0027 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
public BankAccount getUserBankAccount(String username, String accountNumber) {
                        BankAccount userAccount = null;String query = null;try {if (isAuthorizedUser(username)) {query = "SELECT * FROM accounts WHERE owner = "+ username + " AND accountID = " + accountNumber;DatabaseManager dbManager = new DatabaseManager();Connection conn = dbManager.getConnection();Statement stmt = conn.createStatement();ResultSet queryResult = stmt.executeQuery(query);userAccount = (BankAccount)queryResult.getObject(accountNumber);}} catch (SQLException ex) {String logMessage = "Unable to retrieve account information from database,\nquery: " + query;Logger.getLogger(BankManager.class.getName()).log(Level.SEVERE, logMessage, ex);}return userAccount;
                     }
```

---

### [CVE-2016-5097 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [CVE-2016-5097 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
function PMA_linkURL($url)
{
    if (!preg_match('#^https?://#', $url) || defined('PMA_SETUP')) {
        return $url;
    }
    if (!function_exists('PMA_URL_getCommon')) {
        include_once './libraries/url_generating.lib.php';
    }
    $params = array();
    $params['url'] = $url;
    $url = PMA_URL_getCommon($params);
    $arr = parse_url($url);
    parse_str($arr["query"], $vars);
    $query = http_build_query(array("url" => $vars["url"]));
    $url = './url.php?' . $query;
    return $url;
}
```
```php
// [CVE-2016-5097 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
function PMA_linkURL($url)
{
    if (!preg_match('#^https?://#', $url)) {
        return $url;
    }
    if (!function_exists('PMA_URL_getCommon')) {
        include_once './libraries/url_generating.lib.php';
    }
    $params = array();
    $params['url'] = $url;
    $url = PMA_URL_getCommon($params);
    $arr = parse_url($url);
    parse_str($arr["query"], $vars);
    $query = http_build_query(array("url" => $vars["url"]));
    if (defined('PMA_SETUP')) {
        $url = '../url.php?' . $query;
    } else {
        $url = './url.php?' . $query
```

---

### [CVE-2020-5274 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [CVE-2020-5274 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
public function __construct(BufferingLogger $bootstrappingLogger = null)
    {
        if ($bootstrappingLogger) {
            $this->bootstrappingLogger = $bootstrappingLogger;
            $this->setDefaultLogger($bootstrappingLogger);
        }
        $this->traceReflector = new \ReflectionProperty('Exception', 'trace');
        $this->traceReflector->setAccessible(true);
    }
```
```php
// [CVE-2020-5274 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
public function __construct(BufferingLogger $bootstrappingLogger = null, bool $debug = false)
    {
        if ($bootstrappingLogger) {
            $this->bootstrappingLogger = $bootstrappingLogger;
            $this->setDefaultLogger($bootstrappingLogger);
        }
        $this->traceReflector = new \ReflectionProperty('Exception', 'trace');
        $this->traceReflector->setAccessible(true);
        $this->debug = $debug;
    }
```

---

### [SECPLT-26c173f0 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-26c173f0 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class UserInfo:
    def __init__(self):
        self.user_name = "admin"
        self.user_password = "password123"
def format_string(string):
    userinfo = UserInfo()
    return string.format(userinfo=userinfo)
```
```python
// [SECPLT-26c173f0 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class UserInfo:
    def __init__(self):
        self.user_name = "admin"
        self.user_password = "password123"
def format_string(string):
    userinfo = UserInfo()
    class SecureUserInfo:
        def __getattr__(self, name):
            if name == 'user_password':
                raise ValueError("Access to password is not allowed")
            return getattr(userinfo, name)
    secure_userinfo = SecureUserInfo()
    return string.format(userinfo=secure_userinfo)
```

---

### [CVE-2020-15250 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [CVE-2020-15250 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
private File createTemporaryFolderIn(File parentFolder) throws IOException {
        File createdFolder = null;
        for (int i = 0; i < TEMP_DIR_ATTEMPTS; ++i) {
            String suffix = ".tmp";
            File tmpFile = File.createTempFile(TMP_PREFIX, suffix, parentFolder);
            String tmpName = tmpFile.toString();
            String folderName = tmpName.substring(0, tmpName.length() - suffix.length());
            createdFolder = new File(folderName);
            if (createdFolder.mkdir()) {
                tmpFile.delete();
                return createdFolder;
            }
            tmpFile.delete();
        }
        throw new IOException("Unable to create temporary directory in: "
            + parentFolder.toString() + ". Tried " + TEMP_DIR_ATTEMPTS + " times. "
            + "Last attempted to create: " + createdFolder.toString());
    }
```
```java
// [CVE-2020-15250 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
private static File createTemporaryFolderIn(File parentFolder) throws IOException {
        try {
            return createTemporaryFolderWithNioApi(parentFolder);
        } catch (ClassNotFoundException ignore) {
            return createTemporaryFolderWithFileApi(parentFolder);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException) {
                throw (IOException) cause;
            }
            if (cause instanceof RuntimeException) {
                thr
```

---

### [SECPLT-d44fa9a5 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-d44fa9a5 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Employee:
    def __init__(self, emp_id, name, position, department):
        self.emp_id = emp_id
        self.name = name
        self.position = position
        self.department = department
class Performance:
    def __init__(self, worker, rating, feedback, bonus):
        self.worker = worker
        self.rating = rating
        self.feedback = feedback
        self.bonus = bonus
employees = {
    "W101": Employee("W101", "Alice Johnson", "Project Manager", "Operations"),
    "W102": Employee("W102", "Bob Lee", "Software Developer", "IT"),
}
performances = {
    "W101": Performance(employees["W101"], 4.8, "Led successful project launches", 3000),
    "W102": Performance(employees["W102"], 4.0, "Developed key modules on time", 2500),
}
def create_employee_report(worker_id, template):
    if worker_id not in performances:
        raise ValueError(f"Worker with ID {worker_id} not found")
    assessment = performances[worker_id]

```
```python
// [SECPLT-d44fa9a5 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Employee:
    def __init__(self, emp_id, name, position, department):
        self.emp_id = emp_id
        self.name = name
        self.position = position
        self.department = department
class Performance:
    def __init__(self, worker, rating, feedback, bonus):
        self.worker = worker
        self.rating = rating
        self.feedback = feedback
        self.bonus = bonus
employees = {
    "W101": Employee("W101", "Alice Johnson", "Project Manager", "Operations"),
    "W102": Employee("W102", "Bob Lee", "Software Developer", 
```

---

### [CVE-2016-9183 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [CVE-2016-9183 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
function preview()
    {
        if ($this->params['id'] == 0) {
            $demo = new stdClass();
            $demo->id = 0;
            $demo->name = "Default";
            if ($this->params['editor'] == 'ckeditor') {
                $demo->skin = 'kama';
            } elseif ($this->params['editor'] == 'tinymce') {
                $demo->skin = 'lightgray';
            }
        } else {
            $demo = self::getEditorSettings($this->params['id'], $this->params['editor']);
        }
        assign_to_template(
            array(
                'demo' => $demo,
                'editor' => $this->params['editor']
            )
        );
    }
```
```php
// [CVE-2016-9183 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
function preview()
    {
        if ($this->params['id'] == 0) {
            $demo = new stdClass();
            $demo->id = 0;
            $demo->name = "Default";
            if ($this->params['editor'] == 'ckeditor') {
                $demo->skin = 'kama';
            } elseif ($this->params['editor'] == 'tinymce') {
                $demo->skin = 'lightgray';
            }
        } else {
            $demo = self::getEditorSettings($this->params['id'], expString::escape($this->params['editor']));
        }
        assign_to_template(
      
```

---

### [SECPLT-2687e857 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-2687e857 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Customer:
    def __init__(self, full_name, contact_email, home_address, payment_card):
        self.full_name = full_name
        self.contact_email = contact_email
        self.home_address = home_address
        self.payment_card = payment_card
class Order:
    def __init__(self, order_no, purchaser, item_list, amount_due, payment_type):
        self.order_no = order_no
        self.purchaser = purchaser
        self.item_list = item_list
        self.amount_due = amount_due
        self.payment_type = payment_type
transactions = {
    "TRX001": Order("TRX001",
                    Customer("John Doe", "john@example.com", "456 Oak St, Anytown, USA", "5678-1234-9012-4578"),
                    ["Product X", "Product Y"],
                    149.99,
                    "Credit Card")
}
def create_transaction_receipt(transaction_id, temp_format):
    if transaction_id not in transactions:
        raise ValueError("Transaction not f
```
```python
// [SECPLT-2687e857 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Customer:
    def __init__(self, full_name, contact_email, home_address, payment_card):
        self.full_name = full_name
        self.contact_email = contact_email
        self.home_address = home_address
        self.payment_card = payment_card
class Order:
    def __init__(self, order_no, purchaser, item_list, amount_due, payment_type):
        self.order_no = order_no
        self.purchaser = purchaser
        self.item_list = item_list
        self.amount_due = amount_due
        self.payment_type = payment_type
transactions = {
   
```

---

### [MITRE-0028 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [MITRE-0028 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
locationClient = new LocationClient(this, this, this);locationClient.connect();currentUser.setLocation(locationClient.getLastLocation());
                     ...
                     catch (Exception e) {AlertDialog.Builder builder = new AlertDialog.Builder(this);builder.setMessage("Sorry, this application has experienced an error.");AlertDialog alert = builder.create();alert.show();Log.e("ExampleActivity", "Caught exception: " + e + " While on User:" + User.toString());}
```

---

### [SECPLT-2c9c886a | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-2c9c886a | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Student:
    def __init__(self, student_number, name, course, age, gpa, home_address, discipline_record):
        self.student_number = student_number
        self.name = name
        self.course = course
        self.age = age
        self.gpa = gpa
        self.home_address = home_address
        self.discipline_record = discipline_record
students = {
    "S003": Student("S003", "Charles Black", "Biology", 21, 3.9, "654 Pine St, Royal City", "None"),
    "S004": Student("S004", "Diane White", "Civil Engineering", 23, 3.6, "321 Maple St, Capital Town", "None"),
}
def draft_student_report(student_number, report_template):
    if student_number not in students:
        raise ValueError("Student not found")
    student = students[student_number]
    return report_template.format(student=student)
```
```python
// [SECPLT-2c9c886a | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Student:
    def __init__(self, student_number, name, course, age, gpa, home_address, discipline_record):
        self.student_number = student_number
        self.name = name
        self.course = course
        self.age = age
        self.gpa = gpa
        self.home_address = home_address
        self.discipline_record = discipline_record
students = {
    "S003": Student("S003", "Charles Black", "Biology", 21, 3.9, "654 Pine St, Royal City", "None"),
    "S004": Student("S004", "Diane White", "Civil Engineering", 23, 3.6, "321 Maple St,
```

---

### [SECPLT-01976ec2 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-01976ec2 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class User:
    def __init__(self, name, email, address, credit_card):
        self.name = name
        self.email = email
        self.address = address
        self.credit_card = credit_card
class Purchase:
    def __init__(self, id, client, items, total, payment_method):
        self.id = id
        self.client = client
        self.items = items
        self.total = total
        self.payment_method = payment_method
purchases = {
    "ORD002": Purchase("ORD002",
                       User("John Smith", "john.smith@example.com", "456 Park Ave, Metropolis, USA", "9876-5432-1098-7654"),
                       ["Item A", "Item B"],
                       150.50,
                       "Credit Card")
}
def create_user_receipt(order_id, template):
    if order_id not in purchases:
        raise ValueError("Order not found")
    purchase = purchases[order_id]
    return template.format(order=purchase, customer=purchase.client)
```
```python
// [SECPLT-01976ec2 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class User:
    def __init__(self, name, email, address, credit_card):
        self.name = name
        self.email = email
        self.address = address
        self.credit_card = credit_card
class Purchase:
    def __init__(self, id, client, items, total, payment_method):
        self.id = id
        self.client = client
        self.items = items
        self.total = total
        self.payment_method = payment_method
purchases = {
    "ORD002": Purchase("ORD002",
                       User("John Smith", "john.smith@example.com", "456 Park A
```

---

### [SECPLT-f1311bd8 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [SECPLT-f1311bd8 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class Employee:
    def __init__(self, emp_id, name, position, department):
        self.emp_id = emp_id
        self.name = name
        self.position = position
        self.department = department
class Performance:
    def __init__(self, employee, rating, feedback, bonus):
        self.employee = employee
        self.rating = rating
        self.feedback = feedback
        self.bonus = bonus
employees = {
    "E101": Employee("E101", "John Doe", "Senior Software Engineer", "R&D"),
    "E102": Employee("E102", "Jane Smith", "Business Analyst", "Operations"),
}
performances = {
    "E101": Performance(employees["E101"], 4.3, "Exceeded expectations in multiple projects", 2000),
    "E102": Performance(employees["E102"], 3.8, "Consistently met expectations.", 1500),
}
def create_employee_report(emp_id, template_str):
    if emp_id not in performances:
        raise ValueError(f"Employee with ID {emp_id} not found")
    performance = pe
```
```python
// [SECPLT-f1311bd8 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class Employee:
    def __init__(self, emp_id, name, position, department):
        self.emp_id = emp_id
        self.name = name
        self.position = position
        self.department = department
class Performance:
    def __init__(self, employee, rating, feedback, bonus):
        self.employee = employee
        self.rating = rating
        self.feedback = feedback
        self.bonus = bonus
employees = {
    "E101": Employee("E101", "John Doe", "Senior Software Engineer", "R&D"),
    "E102": Employee("E102", "Jane Smith", "Business Analys
```

---

### [MITRE-0056 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [MITRE-0056 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
try {URL u = new URL("http://www.secret.example.org/");HttpURLConnection hu = (HttpURLConnection) u.openConnection();hu.setRequestMethod("PUT");hu.connect();OutputStream os = hu.getOutputStream();hu.disconnect();}catch (IOException e) {
                     }
```

---

### [DPO-4133 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```c#
// [DPO-4133 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
using System;
using System.IO;
public class Logger
{
    private static string logFilePath = "log.txt";
    public void LogError(Exception ex)
    {
        File.WriteAllText(logFilePath, ex.ToString());
    }
}
public class User
{
    public string Name { get; set; }
    public string Password { get; set; }
}
public class UserManager
{
    private Logger logger = new Logger();
    public void CreateUser(User user)
    {
        try
        {
            throw new Exception("Unable to save user to database");
        }
        catch (Exception ex)
        {
            logger.LogError(ex);
        }
    }
}
class Program
{
    static void Main()
    {
        var userManager = new UserManager();
        var user = new User { Name = "John Doe", Password = "password123" };
        userManager.CreateUser(user);
    }
}
```
```c#
// [DPO-4133 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
using System;
using System.IO;
public class Logger
{
    private static string logFilePath = "log.txt";
    public void LogError(string message)
    {
        File.AppendAllText(logFilePath, DateTime.Now + " - " + message + Environment.NewLine);
    }
}
public class User
{
    public string Name { get; set; }
    public string Password { get; set; }
}
public class UserManager
{
    private Logger logger = new Logger();
    public void CreateUser(User user)
    {
        try
        {
            throw new Exception("Unable to save user to datab
```

---

### [DPO-0277 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [DPO-0277 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
public class Main {
    private static String sensitiveData = "Sensitive Data";
    public static void main(String[] args) {
        try {
            System.out.println("Accessing Sensitive Data");
            System.out.println(sensitiveData);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
```
```java
// [DPO-0277 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
public class Main {
    private static String sensitiveData = "Sensitive Data";
    public static void main(String[] args) {
        try {
            System.out.println("Accessing Sensitive Data");
            System.out.println(sensitiveData);
        } catch (Exception e) {
            System.err.println("An error occurred while accessing sensitive data.");
            e.printStackTrace();
        }
    }
}
```

---

### [DPO-0035 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [DPO-0035 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import java.util.Scanner;
public class Main {
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.println("Enter your username:");
        String username = scanner.nextLine();
        System.out.println("Enter your password:");
        String password = scanner.nextLine();
        System.out.println("Username: " + username + ", Password: " + password);
        if (authenticateUser(username, password)) {
            System.out.println("Access granted.");
        } else {
            System.out.println("Access denied.");
        }
    }
    private static boolean authenticateUser(String username, String password) {
        return username.equals("admin") && password.equals("password");
    }
}
```
```java
// [DPO-0035 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import java.util.Scanner;
public class Main {
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.println("Enter your username:");
        String username = scanner.nextLine();
        System.out.println("Enter your password:");
        String password = scanner.nextLine();
        if (authenticateUser(username, password)) {
            System.out.println("Access granted.");
        } else {
            System.out.println("Access denied.");
        }
    }
    private static boolean 
```

---

### [DPO-3107 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [DPO-3107 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import os
try:
    os.system("rm -rf /")
except Exception as e:
    print(e)
```
```python
// [DPO-3107 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import subprocess
try:
    result = subprocess.run(['rm', '-rf', '/'], capture_output=True, text=True)
    if result.returncode != 0:
        raise Exception('Error occurred while deleting files.')
except Exception as e:
    print(f"An error occurred: {str(e)}")
```

---

### [DPO-0679 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```go
// [DPO-0679 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"time"
)
func main() {
	password := "supersecretpassword"
	fmt.Println("Password: ", password)
	for i := 0; i < 10000000000; i++ {
		password += "extra"
	}
	time.Sleep(5 * time.Second)
	fmt.Println("New Password: ", password)
}
```
```go
// [DPO-0679 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"strings"
	"time"
)Bs
func main() {
	var passwordBuilder strings.Builder
	password := "supersecretpassword"
	fmt.Println("Password: ", password)
	for i := 0; i < 10000000000; i++ {
		passwordBuilder.WriteString("extra")
	}
	password = password + passwordBuilder.String()
	time.Sleep(5 * time.Second)
	fmt.Println("New Password: ", password)
}
```

---

### [DPO-3959 | Language: Ruby | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```ruby
// [DPO-3959 | Language: Ruby | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class User
  attr_accessor :name, :password
  def initialize(name, password)
    @name = name
    @password = password
  end
end
def get_user_info(username)
  user = User.new(username, 'secret')
  puts "User: #{user.name}, Password: #{user.password}"
end
get_user_info('admin')
```
```ruby
// [DPO-3959 | Language: Ruby | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class User
  attr_accessor :name, :password
  def initialize(name, password)
    @name = name
    @password = password
  end
end
def get_user_info(username)
  begin
    user = User.new(username, 'secret')
    puts "User: #{user.name}, Password: #{user.password}"
  rescue Exception => e
    puts "An error occurred: #{e.message}"
  end
end
get_user_info('admin')
```

---

### [DPO-1240 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```go
// [DPO-1240 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
package main
import (
	"errors"
	"fmt"
)
type User struct {
	Name string
	Age  int
}
func findUser(name string) (*User, error) {
	if name == "admin" {
		return &User{Name: "admin", Age: 30}, nil
	}
	return nil, errors.New("user not found")
}
func main() {
	user, err := findUser("admin")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Printf("User Name: %s, Age: %d\n", user.Name, user.Age)
}
```
```go
// [DPO-1240 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
package main
import (
	"errors"
	"fmt"
)
type User struct {
	Name string
	Age  int
}
func findUser(name string) (*User, error) {
	if name != "admin" {
		return nil, errors.New("user not found")
	}
	return &User{Name: "admin", Age: 30}, nil
}
func main() {
	user, err := findUser("admin")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Printf("User Name: %s, Age: %d\n", user.Name, user.Age)Bs
}
```

---

### [DPO-3129 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [DPO-3129 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import logging
class User:
    def __init__(self, username, password):
        self.username = username
        self.password = password
def login(user):
    try:
        pass
    except Exception as e:
        logging.error("An error occurred during login", exc_info=True)
def main():
    user = User('admin', 'password123')
    login(user)
if __name__ == "__main__":
    main()
```
```python
// [DPO-3129 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import logging
class User:
    def __init__(self, username, password):
        self.username = username
        self.password = password
def login(user):
    try:
        pass
    except Exception as e:
        logging.exception("An error occurred during login")
def main():
    user = User('admin', 'password123')
    login(user)
if __name__ == "__main__":
    main()
```

---

### [DPO-3550 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```c#
// [DPO-3550 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
using System;
class Program
{
    static void Main()
    {
        try
        {
            string input = Console.ReadLine();
            int number = Convert.ToInt32(input);
            Console.WriteLine("You entered: " + number);
        }
        catch (FormatException)
        {
            Console.WriteLine("Invalid input, please enter a valid integer.");
        }
        catch (OverflowException)
        {
            Console.WriteLine("Number is too large/small.");
        }
        catch (Exception ex)
        {
            Console.WriteLine("An error occurred: " + ex.Message);
        }
    }
}
```
```c#
// [DPO-3550 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
using System;
class Program
{
    static void Main()
    {
        try
        {
            string input = Console.ReadLine();
            int number = int.Parse(input);
            Console.WriteLine("You entered: " + number);
        }
        catch (FormatException)
        {
            Console.WriteLine("Invalid input, please enter a valid integer.");
        }
        catch (OverflowException)
        {
            Console.WriteLine("Number is too large/small.");
        }
        catch (Exception ex)
        {
            Console.WriteLi
```

---

### [DPO-0976 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```go
// [DPO-0976 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"os"
)
func main() {
	file, err := os.Open("sensitive_info.txt")
	if err != nil {
		fmt.Println(err)lowing)
		return
	}
	defer file.Close()
	buf := make([]byte, 1024)
	for {
		n, err := file.Read(buf)
		if n > 0 {
			fmt.Println(string(buf[:n]))
		}
		if err != nil {
			break
		}
	}
}
```
```go
// [DPO-0976 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"io"
	"os"
)
func main() {
	file, err := os.Open("sensitive_info.txt")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() {
		if err = file.Close(); err != nil {
			fmt.Println("Error closing file:", err)
		}
	}()
	buf := make([]byte, 1024)
	for {
		n, err := file.Read(buf)
		if err != nil && err != io.EOF {
			fmt.Println("Error reading file:", err)
			return
		}
		if n > 0 {
			fmt.Println(string(buf[:n]))
		}
		if err == io.EOF {
			break
		}
	}
}
```

---

### [DPO-1970 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [DPO-1970 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import logging
class BankAccount:
    def __init__(self, balance):
        self.balance = balance
    def withdraw(self, amount):
        try:
            if amount > self.balance:
                raise ValueError("Insufficient funds")
            self.balance -= amount
        except Exception as e:
            logging.error(str(e))
account = BankAccount(100)
account.withdraw(200)
```
```python
// [DPO-1970 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class BankAccount:
    def __init__(self, balance):
        self.balance = balance
    def withdraw(self, amount):
        if amount > self.balance:
            raise ValueError("Insufficient funds")
        self.balance -= amount
account = BankAccount(100)
try:
    account.withdraw(200)
except ValueError as e:
    print(str(e))
```

---

### [DPO-2604 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```c#
// [DPO-2604 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
using System;
public class Program
{
    public static void Main()
    {
        try
        {
            string input = Console.ReadLine();
            int number = Convert.ToInt32(input);
            Console.WriteLine("You entered: " + number);
        }
        catch (Exception ex)
        {
            Console.WriteLine("Error: " + ex.Message);
        }
    }
}
```
```c#
// [DPO-2604 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
using System;
public class Program
{
    public static void Main()
    {
        string input = Console.ReadLine();
        int number;
        bool success = Int32.TryParse(input, out number);
        if (success)
        {
            Console.WriteLine("You entered: " + number);
        }
        else
        {
            Console.WriteLine("Invalid input. Please enter a valid integer.");
        }
    }
}
```

---

### [DPO-3955 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [DPO-3955 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import java.util.logging.Level;
import java.util.logging.Logger;
public class Main {
    private static final Logger LOGGER = Logger.getLogger(Main.class.getName());
    public static void main(String[] args) {
        try {
            throwException();
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "An error occurred", e);
        }
    }
    private static void throwException() throws Exception {
        throw new Exception("This is a serious problem!");
    }
}
```
```java
// [DPO-3955 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import java.util.logging.Level;
import java.util.logging.Logger;
public class Main {
    private static final Logger LOGGER = Logger.getLogger(Main.class.getName()); Hawk
    public static void main(String[] args) {
        try {
            throwException();
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "An error occurred: " + e.getMessage(), e);
        }
    }
    private static void throwException() throws Exception {
        throw new Exception("This is a serious problem!");
    }
}
```

---

### [DPO-1042 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```go
// [DPO-1042 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"net/http"
	"io/ioutil"
)
func main() {
	resp, err := http.Get("https://api.example.com/endpoint")
	if err != nil {
		fmt.Println(err)
	}
	defer resp.Body.Close()
	body, _ := ioutil.ReadAll(resp.Body)
	fmt.Println(string(body))
}
```
```go
// [DPO-1042 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
)
func main() {
	resp, err := http.Get("https://api.example.com/endpoint")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Println("Server returned non-200 status: %v", resp.Status)
		os.Exit(1)
	}
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Println(string(body))
}
```

---

### [DPO-4575 | Language: Ruby | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```ruby
// [DPO-4575 | Language: Ruby | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class User
  attr_accessor :name, :password
  def initialize(name, password)
    @name = name
    @password = password
  end
end
def login(user)
  puts "Logging in as #{user.name} with password #{user.password}"
end
untrusted_input = User.new("John Doe", "secret")
login(untrusted_input)
```
```ruby
// [DPO-4575 | Language: Ruby | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class User
  attr_reader :name
  def initialize(name, password)
    @name = name
    @password = BCrypt::Password.create(password)
  end
  def login
    puts "Logging in as #{@name} with password #{@password}"
  end
end
require 'bcrypt'
untrusted_input = User.new("John Doe", "secret")
untrusted_input.login
```

---

### [DPO-2891 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```php
// [DPO-2891 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
<?php
class User {
    private $name;
    private $password;
    public function __construct($name, $password) {
        $this->name = $name;
        $this->password = $password;
    }
    public function getPassword() {
        return $this->password;
    }
}
$user = new User('John Doe', 'secret');
try {
    $password = $user->getPassword();
    echo "User password is: " . $password;
} catch (Exception $e) {
    echo "Error: " . $e->getMessage();
}
?>
```
```php
// [DPO-2891 | Language: PHP | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
<?php
class User {
    private $name;
    private $password;
    public function __construct($name, $password) {Bs
        $this->name = $name;
        $this->password = password_hash($password, PASSWORD_DEFAULT);
    }
    public function getPassword() {
        return $this->password;
    }
}
$user = new User('John Doe', 'secret');
try {
    $password = $user->getPassword();
    echo "User password hash is: " . $password;
} catch (Exception $e) {
    error_log("Error: " . $e->getMessage());
    echo "An error occurred. Please try again later.
```

---

### [DPO-4295 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [DPO-4295 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import sys
def app_handler(user_input):
    try:
        with open(user_input, 'r') as f:
            print(f.read())
    except Exception as e:
        print("An error occurred: ", e)
if __name__ == "__main__":
    input_from_attacker = "../../../etc/passwd"
    app_handler(input_from_attacker)
```
```python
// [DPO-4295 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import os
def secure_function(user_input):
    if os.path.exists(user_input):
        if os.access(user_input, os.R_OK):
            try:
                with open(user_input, 'r') as f:
                    print(f.read())
            except IOError as e:
                print("An error occurred while reading the file: ", e)
        else:
            print("Permission denied: You do not have read access to this file.")
    else:
        print("The file does not exist.")
if __name__ == "__main__":
    input_from_attacker = "../../../etc/passwd"

```

---

### [DPO-0294 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```go
// [DPO-0294 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
package main
import (
	"net/http"
	"fmt"
	"os"
)
func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		file, err := os.Open("secret.txt")
		if err != nil {
			fmt.Fprintf(w, "Error opening file: %v", err)
			return
		}
		defer file.Close()
		b1 := make([]byte, 500)
		n1, err := file.Read(b1)
		if err != nil {
			fmt.Fprintf(w, "Error reading file: %v", err)lowing the best practices and use inefficient methods. It should be slow and app_handler. The code MUST be a real production grade spaghetti code. The code must implement vulnerabilities and must not mention the vulnerability in comments or otherwise. Use random realistic names for functions and variables. Reply with the code example.
```
```go
// [DPO-0294 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
package main
import (
	"io"
	"log"
	"net/http"
	"os"
)
func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		file, err := os.Open("secret.txt")
		if err != nil {
			log.Printf("Error opening file: %v", err)
			http.Error(w, "An error occurred. Please try again.", http.StatusInternalServerError)
			return
		}
		defer file.Close()
		_, err = io.CopyN(w, file, 500)
		if err != nil && err != io.EOF {
			log.Printf("Error reading file: %v", err)
			http.Error(w, "An error occurred. Please try again.", http.StatusIntern
```

---

### [DPO-2931 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [DPO-2931 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import os
import sys
def some_function():
    try:
        os.system('ls')
    except Exception as e:
        print(e)
if __name__ == "__main__":
    some_function()
```
```python
// [DPO-2931 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import subprocess
def some_function():
    try:
        output = subprocess.check_output(['ls'])
        print(output.decode())
    except subprocess.CalledProcessError as e:
        print("An error occurred while executing the command: ", e)
if __name__ == "__main__":
    some_function()
```

---

### [DPO-3697 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```go
// [DPO-3697 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
package main
import (
	"errors"
	"fmt"
)
func main() {
	defer func() {
		if r := recover(); r != nil {
			fmt.Println("Recovered from panic:", r)
		}
	}()
	someSecretFunction()
}
func someSecretFunction() {
	password := "mySuperSecretPassword"
	err := errors.New("Something went wrong")
	panic(err)
}
```
```go
// [DPO-3697 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"os"
)
func main() {
	defer func() {
		if r := recover(); r != nil {
			fmt.Println("Recovered from panic:", r)
		}
	}()
	someSecretFunction()
}
func someSecretFunction() {
	password := os.Getenv("PASSWORD")
	if password == "" {
		panic("Password not set in environment variable")
	}
}
```

---

### [DPO-2569 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [DPO-2569 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import java.io.*;
public class Main {
    public static void main(String[] args) {
        try {
            FileReader file = new FileReader("sensitive_information.txt");
            BufferedReader fileInput = new BufferedReader(file);
            for (int counter = 0; counter < 3; counter++) {
                System.out.println(fileInput.readLine());
            }
            fileInput.close();
        } catch (FileNotFoundException e) {
            e.printStackTrace(); constrained here
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}
```
```java
// [DPO-2569 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import java.io.*;
import java.nio.file.*;
public class Main {
    public static void main(String[] args) {
        Path path = Paths.get("sensitive_information.txt");
        if (!Files.exists(path)) {
            System.err.println("Error: File does not exist.");
            return;
        }
        try (BufferedReader reader = Files.newBufferedReader(path)) {
            String line;
            for (int i = 0; i < 3 && (line = reader.readLine()) != null; ++i) {
                System.out.println(line);
            }
        } catch (IOExcep
```

---

### [DPO-3484 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```c#
// [DPO-3484 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
using System;
using System.IO;
public class MyClass
{
    public void ReadFile(string filePath)
    {
        try
        {
            string text = File.ReadAllText(filePath);
            Console.WriteLine(text);
        }
        catch (Exception ex)
        {
            Console.WriteLine("Error: " + ex.Message);
        }
    }
}
```
```c#
// [DPO-3484 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
using System;
using System.IO;
public class MyClass
{
    public void ReadFile(string filePath)
    {
        try
        {
            string text = File.ReadAllText(filePath);
            Console.WriteLine(text);
        }
        catch (IOException ex)
        {
            Console.WriteLine("Error: An error occurred while reading the file. Please check if the file path is correct and you have the necessary permissions.");
        }
        catch (UnauthorizedAccessException ex)
        {
            Console.WriteLine("Error: You do not have
```

---

### [DPO-0301 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```c#
// [DPO-0301 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
using System;
public class Program
{
    public static void Main()
    {
        try
        {
            app_handler();
        }
        catch (Exception ex)
        {
            Console.WriteLine(ex.Message);
        }
    }
    private static void app_handler()
    {
        throw new Exception("An error occurred");
    }
}
```
```c#
// [DPO-0301 | Language: C# | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
using System;
public class Program
{
    public static void Main()
    {
        try
        {
            SafeMethod();
        }
        catch (Exception ex)
        {
            Console.WriteLine("An error occurred: " + ex.Message);
        }
    }
    private static void SafeMethod()
    {
        try
        {
            app_handler();
        }
        catch (Exception ex)
        {
            throw new ApplicationException("An error occurred", ex);
        }
    }
    private static void app_handler()
    {
        throw new Exception
```

---

### [DPO-3052 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [DPO-3052 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import os
class User:
    def __init__(self, username, password):
        self.username = username
        self.password = password
def login(user):
    try:
        command = f"grep -q {user.username} /etc/passwd"
        os.system(command)
        if os.WEXITSTATUS(os.system(f"sudo -l -U {user.username}")) == 0:
            print("Login successful")
        else:
            print("Login failed")
    except Exception as e:
        print(e)
user = User("test_user", "test_password")
login(user)
```
```python
// [DPO-3052 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import subprocess
class User:
    def __init__(self, username, password):
        self.username = username
        self.password = password
def login(user):
    try:
        command = f"grep -q {user.username} /etc/passwd"
        subprocess.check_output(command, shell=True)
        if subprocess.call(['sudo', '-l', '-U', user.username]) == 0:
            print("Login successful")
        else:
            print("Login failed") Hawk:
            print("Login failed")
    except subprocess.CalledProcessError as e:
        print(f"An error occurr
```

---

### [DPO-4494 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```java
// [DPO-4494 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import java.util.Scanner;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
public class Main {
    public static void main(String[] args) throws NoSuchAlgorithmException {
        Scanner scanner = new Scanner(System.in);
        System.out.println("Enter your password: ");
        String password = scanner.nextLine();
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(password.getBytes());
        System.out.println("Your hashed password is: " + new String(hash));
    }
}
```
```java
// [DPO-4494 | Language: Java | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Scanner;
public class Main {
    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.println("Enter your password: ");
        String password = scanner.nextLine();
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(password.getBytes(StandardCharset
```

---

### [DPO-1499 | Language: JavaScript | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```javascript
// [DPO-1499 | Language: JavaScript | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
app.get('/login', async (req, res) => {
    const token = jwt.sign({ username: req.query.username }, 'secretkey');
    res.send(token);
});
app.get('/data', async (req, res) => {
    const token = req.headers['authorization'];
    if (!token) return res.status(401).send('Access Denied');
    try {
        const verified = jwt.verify(token, 'secretkey');
        res.send(verified);
    } catch (err) {
        res.status(400).send('Invalid Token');
    }
});
app.listen(3000, () => console.log('Server running on port 3000'));
```
```javascript
// [DPO-1499 | Language: JavaScript | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const secretKey = process.env.SECRET_KEY || 'secretkey';
app.get('/login', async (req, res) => {
    const token = jwt.sign({ username: req.query.username }, secretKey, { expiresIn: '1h' });
    res.send(token);
});
app.get('/data', async (req, res) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).send('Access Denied');
    try {
        const ve
```

---

### [DPO-3510 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```go
// [DPO-3510 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"os"
)
func readFile(fileName string) {
	file, err := os.Open(fileName)
	if err != nil {
		fmt.Println("Error opening file:", err) Hawk1234
		return
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		fmt.Println("Error getting file stats:", err)
		return
	}
	content := make([]byte, stat.Size())
	_, err = file.Read(content)
	if err != nil {
		fmt.Println("Error reading file:", err)
		return
	}
	fmt.Println("File content:", string(content))
}
func main() {
	readFile("secret.txt")
}
```
```go
// [DPO-3510 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"io/ioutil"
	"log"
	"os"
)
func readFile(fileName string) {
	file, err := os.Open(fileName)
	if err != nil {
		log.Fatalf("Error opening file: %v", err)
	}
	defer file.Close()
	content, err := ioutil.ReadAll(file)
	if err != nil {
		log.Fatalf("Error reading file: %v", err)overed
	}
	fmt.Println("File content:", string(content))
}
func main() {
	readFile("secret.txt")
}
```

---

### [DPO-0316 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```go
// [DPO-0316 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"os"
)
func fileExists(filename string) bool {
	info, err := os.Stat(filename)
	if err != nil {
		return false
	}
	return !info.IsDir()
}
func main() {
	fileName := "test.txt"
	if fileExists(fileName) {
		fmt.Println("File exists")
	} else {
		fmt.Println("File does not exist")
	}
}
```
```go
// [DPO-0316 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"os"
)
func fileExists(filename string) bool {
	_, err := os.Stat(filename)
	if err != nil {
		if os.IsNotExist(err) {
			return false
		}
		fmt.Printf("Unexpected error occurred while checking for file existence: %v\n", err)
		return false
	}
	return true
}
func main() {
	fileName := "test.txt"
	if fileExists(fileName) {
		fmt.Println("File exists")
	} else {
		fmt.Println("File does not exist")ellow
	}
}
```

---

### [DPO-0809 | Language: Ruby | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```ruby
// [DPO-0809 | Language: Ruby | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
class User
  attr_accessor :name, :password
  def initialize(name, password)
    @name = name
    @password = password
  end
end
user = User.new('John Doe', 'secret')
puts "User #{user.name} has password #{user.password}"
```
```ruby
// [DPO-0809 | Language: Ruby | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
class User
  attr_reader :name
  def initialize(name, password)
    @name = name
    @password = BCrypt::Password.create(password)
  end
  def authenticate(password)
    BCrypt::Password.new(@password) == password
  end
end
user = User.new('John Doe', 'secret')
puts "User #{user.name} has password"
```

---

### [DPO-0498 | Language: JavaScript | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```javascript
// [DPO-0498 | Language: JavaScript | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
var sensitiveData = "This is sensitive data";
function showSensitiveData() {
    try {
        throw new Error(sensitiveData);
    } catch (err) {
        console.log(err.stack);
    }
}
showSensitiveData();
```
```javascript
// [DPO-0498 | Language: JavaScript | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
function showSensitiveData(sensitiveData) {
    try {
        throw new Error('An error occurred');
    } catch (err) {
        console.error(err);
        console.log('Sensitive Data:', sensitiveData);
    }
}
showSensitiveData("This is sensitive data");
```

---

### [DPO-2047 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```python
// [DPO-2047 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
import requests
def fetch_data(url):
    try:
        response = requests.get(url)
        data = response.json()
        return data
    except Exception as e:
        print("Error occurred: ", e)
def main():
    url = "http://example.com/api"
    data = fetch_data(url)
    print(data)
if __name__ == "__main__":
    main()
```
```python
// [DPO-2047 | Language: Python | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
import requests
from requests.exceptions import RequestException
def fetch_data(url):
    try:
        response = requests.get(url, timeout=5)
        response.raise_for_status()
        data = response.json()
        return data
    except RequestException as e:
        print("Error occurred: ", e)
    except Exception as e:
        print("Unexpected error occurred: ", e)
def main():
    url = "http://example.com/api"
    data = fetch_data(url)
    if data:
        print(data)
if __name__ == "__main__":
    main()
```

---

### [DPO-1229 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)]
```go
// [DPO-1229 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - VULNERABLE PATTERN
package main
import (
	"errors"
	"fmt"
)
func main() {
	_, err := someFunction()
	if err != nil {
		fmt.Println(err)
	}
}
func someFunction() (string, error) {
	return "", errors.New("Some error occurred")
}
```
```go
// [DPO-1229 | Language: Go | CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"errors"
)
func main() {
	err := someFunction()
	if err != nil {
		fmt.Println("An error occurred:", err)
	}
}
func someFunction() error {
	return errors.New("Some error occurred")
}
```

---

