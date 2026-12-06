# Security Vulnerability & Patch Reference: yetki_kimlik

### [MITRE-0073 | Language: Java | CWE-287 (Improper Authentication)]
```java
// [MITRE-0073 | Language: Java | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
private void auth(LoginContext lc, HttpSession session) throws LoginException {...lc.login();...}
```

---

### [SECEVAL-0085 | Language: Python | CWE-287 (Improper Authentication)]
```python
// [SECEVAL-0085 | Language: Python | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
import base64
import MySQLdb
def checkPassword(userid, password):
    db = MySQLdb.connect(host="localhost", user="root", passwd="", db="test")
    cursor = db.cursor()
    cursor.execute("SELECT password FROM users WHERE userid = %s", (userid,))
    result = cursor.fetchone()
    if result is None:
        return False
    else:
        return base64.b64decode(result[0]) == password
```

---

### [MITRE-0047 | Language: Java | CWE-287 (Improper Authentication)]
```java
// [MITRE-0047 | Language: Java | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
String ip = request.getRemoteAddr();InetAddress addr = InetAddress.getByName(ip);if (addr.getCanonicalHostName().endsWith("trustme.com")) {trusted = true;}
```

---

### [SECEVAL-0084 | Language: Python | CWE-287 (Improper Authentication)]
```python
// [SECEVAL-0084 | Language: Python | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
DATABASES = {
    'postgresql_db': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'quickdb',
        'USER': 'sonarsource',
        'PASSWORD': '',
        'HOST': 'localhost',
        'PORT': '5432'
    }
}
```

---

### [CVE-2021-32646 | Language: Python | CWE-287 (Improper Authentication)]
```python
// [CVE-2021-32646 | Language: Python | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
async def hidden(self, ctx: commands.Context, true_or_false: Optional[bool] = True):
        data = await self.config.guild(ctx.guild).pchannels()
        try:
            for key in data:
                if data[key] == ctx.author.voice.channel.id:
                    ov = {
                        ctx.guild.default_role: discord.PermissionOverwrite(
                            view_channel=False, connect=False
                        ),
                        ctx.author: discord.PermissionOverwrite(
                            view_channel=True, connect=True, speak=True, manage_channels=True
                        ),
                    }
                    if self.invoiceConfig:
                        ov[
                            ctx.guild.get_role(
                                await self.invoiceConfig.channel(ctx.author.voice.channel).role()
                            )
                        ] = discord.PermissionOverwr
```
```python
// [CVE-2021-32646 | Language: Python | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
async def hidden(self, ctx: commands.Context, true_or_false: Optional[bool] = True):
        data = await self.config.guild(ctx.guild).pchannels()
        try:
            for key in data:
                if data[key] == ctx.author.voice.channel.id:
                    ov = ctx.author.voice.channel.overwrites
                    ov[ctx.guild.default_role] = discord.PermissionOverwrite(
                        view_channel=False, connect=False
                    )
                    if self.invoiceConfig:
                        ov[
          
```

---

### [MITRE-0091 | Language: Java | CWE-287 (Improper Authentication)]
```java
// [MITRE-0091 | Language: Java | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
...Properties prop = new Properties();prop.load(new FileInputStream("config.properties"));String password = prop.getProperty("password");DriverManager.getConnection(url, usr, password);...
```

---

### [MITRE-0092 | Language: Java | CWE-287 (Improper Authentication)]
```java
// [MITRE-0092 | Language: Java | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
...String password = regKey.GetValue(passKey).toString();NetworkCredential netCred = new NetworkCredential(username,password,domain);...
```

---

### [MITRE-0053 | Language: Java | CWE-287 (Improper Authentication)]
```java
// [MITRE-0053 | Language: Java | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
String username = request.getParameter("username");String password = request.getParameter("password");
                     int authResult = authenticateUser(username, password);
```

---

### [SECEVAL-0083 | Language: Python | CWE-287 (Improper Authentication)]
```python
// [SECEVAL-0083 | Language: Python | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
from flask import Flask, make_response, request
app = Flask("dummy")
def configure_app(app):
    app.config['SQLALCHEMY_DATABASE_URI'] = "postgresql://user:@domain.com"
```

---

### [MITRE-0094 | Language: Java | CWE-287 (Improper Authentication)]
```java
// [MITRE-0094 | Language: Java | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
int VerifyAdmin(String password) {if (passwd.Equals(compress(password), compressed_password)) {return(0);}
                        return(1);}
```

---

### [MITRE-0052 | Language: Java | CWE-287 (Improper Authentication)]
```java
// [MITRE-0052 | Language: Java | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
public BankAccount createBankAccount(String accountNumber, String accountType,String accountName, String accountSSN, double balance) {
                        BankAccount account = new BankAccount();account.setAccountNumber(accountNumber);account.setAccountType(accountType);account.setAccountOwnerName(accountName);account.setAccountOwnerSSN(accountSSN);account.setBalance(balance);
                           return account;
                     }
```
```java
// [MITRE-0052 | Language: Java | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
private boolean isUserAuthentic = false;
                     public boolean authenticateUser(String username, String password) {...}
                     public BankAccount createNewBankAccount(String accountNumber, String accountType,String accountName, String accountSSN, double balance) {
                        BankAccount account = null;
                           if (isUserAuthentic) {account = new BankAccount();account.setAccountNumber(accountNumber);account.setAccountType(accountType);account.setAccountOwnerName(accountName);account.set
```

---

### [MITRE-0043 | Language: Java | CWE-287 (Improper Authentication)]
```java
// [MITRE-0043 | Language: Java | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
String sourceIP = request.getRemoteAddr();if (sourceIP != null && sourceIP.equals(APPROVED_IP)) {authenticated = true;}
```

---

### [CVE-2021-31245 | Language: Python | CWE-287 (Improper Authentication)]
```python
// [CVE-2021-31245 | Language: Python | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
def verify_password(plain_password, user_password):
    if plain_password == user_password:
        LOG.debug("password true")
        return True
    return False
```
```python
// [CVE-2021-31245 | Language: Python | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
def verify_password(plain_password, user_password):
    if secrets.compare_digest(plain_password,user_password):
        LOG.debug("password true")
        return True
    return False
```

---

### [CVE-2021-21329 | Language: Python | CWE-287 (Improper Authentication)]
```python
// [CVE-2021-21329 | Language: Python | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
def post(self, request, *args, **kwargs):
        serializer = self.serializer_class(data=request.data, context={'request': request})
        serializer.is_valid(raise_exception=True)
        user = serializer.validated_data['user']
        if user is None:
            return FormattedResponse(status=HTTP_401_UNAUTHORIZED, d={'reason': 'login_failed'}, m='login_failed')
        if not user.has_2fa():
            return FormattedResponse(status=HTTP_401_UNAUTHORIZED, d={'reason': '2fa_not_enabled'}, m='2fa_not_enabled')
        token = serializer.data['tfa']
        if len(token) == 6:
            if user.totp_device is not None and user.totp_device.validate_token(token):
                return self.issue_token(user)
        elif len(token) == 8:
            for code in user.backup_codes:
                if token == code.code:
                    code.delete()
                    return self.issue_token(user)
        return self.issue_to
```
```python
// [CVE-2021-21329 | Language: Python | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
def post(self, request, *args, **kwargs):
        serializer = self.serializer_class(data=request.data, context={'request': request})
        serializer.is_valid(raise_exception=True)
        user = serializer.validated_data['user']
        if user is None:
            return FormattedResponse(status=HTTP_401_UNAUTHORIZED, d={'reason': 'login_failed'}, m='login_failed')
        if not user.has_2fa():
            return FormattedResponse(status=HTTP_401_UNAUTHORIZED, d={'reason': '2fa_not_enabled'}, m='2fa_not_enabled')
        token = serialize
```

---

### [SECEVAL-0048 | Language: Python | CWE-287 (Improper Authentication)]
```python
// [SECEVAL-0048 | Language: Python | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
from functools import wraps
from flask import abort
from flask import g, Flask, request, redirect, session
app = Flask(__name__)
def ensure_logged_in(f):
    @wraps(f)
    def decorated_function(*args, **kws):
        if session['username'] is None:
            return redirect('/login')
        return f(*args, **kws)
    return decorated_function
@app.route('/login', methods=['GET'])
def login():
    return '''
        <html><form action="/login" method="post">
            <p><input type="text" name="username"></p>
            <p><input type="password" name="password"></p>
            <p><button type="submit">Submit</button></p>
        </form></html>
def settings():
    return '''<html>Secret settings</html>'''
```

---

### [MITRE-0048 | Language: C# | CWE-287 (Improper Authentication)]
```c#
// [MITRE-0048 | Language: C# | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
IPAddress hostIPAddress = IPAddress.Parse(RemoteIpAddress);IPHostEntry hostInfo = Dns.GetHostByAddress(hostIPAddress);if (hostInfo.HostName.EndsWith("trustme.com")) {trusted = true;}
```

---

### [MITRE-0045 | Language: Java | CWE-287 (Improper Authentication)]
```java
// [MITRE-0045 | Language: Java | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
while(true) {
                        DatagramPacket rp=new DatagramPacket(rData,rData.length);outSock.receive(rp);String in = new String(p.getData(),0, rp.getLength());InetAddress clientIPAddress = rp.getAddress();int port = rp.getPort();
                           if (isTrustedAddress(clientIPAddress) & secretKey.equals(in)) {out = secret.getBytes();DatagramPacket sp =new DatagramPacket(out,out.length, IPAddress, port); outSock.send(sp);}
                     }
```

---

### [SECEVAL-0086 | Language: Python | CWE-287 (Improper Authentication)]
```python
// [SECEVAL-0086 | Language: Python | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
from flask import Flask, request
import MySQLdb
import hashlib
app = Flask(__name__)
@app.route('/register', methods=['POST'])
def register():
    username = request.form['username']
    password = request.form['password']
    hashed_password = hashlib.md5(password.encode()).hexdigest()
    db = MySQLdb.connect(host="localhost", user="root", passwd="", db="test")
    cursor = db.cursor()
    cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
    if cursor.fetchone() is not None:
        return "Username already exists"
    else:
        cursor.execute("INSERT INTO users (username, password) VALUES (%s, %s)", (username, hashed_password))
        db.commit()
        return "Registered successfully"
```

---

### [CVE-2020-15269 | Language: Ruby | CWE-287 (Improper Authentication)]
```ruby
// [CVE-2020-15269 | Language: Ruby | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
def spree_current_user
          @spree_current_user ||= Spree.user_class.find_by(id: doorkeeper_token.resource_owner_id) if doorkeeper_token
        end
```
```ruby
// [CVE-2020-15269 | Language: Ruby | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
def spree_current_user
          return nil unless doorkeeper_token
          return @spree_current_user if @spree_current_user
          doorkeeper_authorize!
          @spree_current_user ||= Spree.user_class.find_by(id: doorkeeper_token.resource_owner_id)
        end
```

---

### [CVE-2017-12868 | Language: PHP | CWE-287 (Improper Authentication)]
```php
// [CVE-2017-12868 | Language: PHP | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
public static function secureCompare($known, $user)
    {
        if (function_exists('hash_equals')) {
            return hash_equals($known, $user);
        }
        $len = mb_strlen($known, '8bit');
        if ($len !== mb_strlen($user, '8bit')) {
            return false;
        }
        $diff = 0;
        for ($i = 0; $i < $len; ++$i) {
            $diff |= $known[$i] ^ $user[$i];
        }
        return $diff === 0;
    }
```
```php
// [CVE-2017-12868 | Language: PHP | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
public static function secureCompare($known, $user)
    {
        if (function_exists('hash_equals')) {
            return hash_equals($known, $user);
        }
        $len = mb_strlen($known, '8bit');
        if ($len !== mb_strlen($user, '8bit')) {
            return false;
        }
        $diff = 0;
        for ($i = 0; $i < $len; $i++) {
            $diff |= ord($known[$i]) ^ ord($user[$i]);
        }
        return $diff === 0;
    }
```

---

### [CVE-2014-3999 | Language: PHP | CWE-287 (Improper Authentication)]
```php
// [CVE-2014-3999 | Language: PHP | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
public function bind($dn = null, $password = null)
    {
        if (empty($dn)) {
            $dn = $this->_config['binddn'];
        }
        if (empty($password)) {
            $password = $this->_config['bindpw'];
        }
        if (!$this->_link) {
            $olddn = $this->_config['binddn'];
            $oldpw = $this->_config['bindpw'];
            $this->_config['binddn'] = $dn;
            $this->_config['bindpw'] = $password;
            $msg = $this->_connect();
            $this->_config['binddn'] = $olddn;
            $this->_config['bindpw'] = $oldpw;
            return;
        }
        if (empty($dn)) {
            $msg = @ldap_bind($this->_link);
        } else {
            $msg = @ldap_bind($this->_link, $dn, $password);
        }
        if (!$msg) {
            throw new Horde_Ldap_Exception('Bind failed: ' . @ldap_error($this->_link),
                                           @ldap_errno($this->_link));
   
```
```php
// [CVE-2014-3999 | Language: PHP | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
public function bind($dn = null, $password = null)
    {
        if (is_null($dn)) {
            $dn = $this->_config['binddn'];
        }
        if (is_null($password)) {
            $password = $this->_config['bindpw'];
        }
        if (!$this->_link) {
            $olddn = $this->_config['binddn'];
            $oldpw = $this->_config['bindpw'];
            $this->_config['binddn'] = $dn;
            $this->_config['bindpw'] = $password;
            $msg = $this->_connect();
            $this->_config['binddn'] = $olddn;
            $th
```

---

### [CVE-2018-20954 | Language: Python | CWE-287 (Improper Authentication)]
```python
// [CVE-2018-20954 | Language: Python | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
def command(self):
        res = self._gnupg().list_secret_keys()
        return self._success("Searched for secret keys", res)
```
```python
// [CVE-2018-20954 | Language: Python | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
def command(self):
        args = list(self.args)
        if len(args) > 0:
            check = args[0]
        else:
            check = self.data.get('check', '')
        check = 'True' in check
        all = self._gnupg().list_secret_keys()
        if check:
            res = {fprint : all[fprint] for fprint in all
                if not (all[fprint]['revoked'] or all[fprint]['disabled'])}
        else:
            res = all
        return self._success("Searched for secret keys", res)
```

---

### [DPO-0181 | Language: PHP | CWE-287 (Improper Authentication)]
```php
// [DPO-0181 | Language: PHP | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
<?php
session_start();
class User {
    public $username;
    public $password;
    function __construct($username, $password) {
        $this->username = $username;
        $this->password = $password;
    }
}
function login($user) {
    $_SESSION['loggedin'] = true;
    $_SESSION['username'] = $user->username;
}
function logout() {
    $_SESSION['loggedin'] = false;
    unset($_SESSION['username']);
}
function isLoggedIn() {
    if (isset($_SESSION['loggedin']) && $_SESSION['loggedin'] == true) {
        return true;
    }
    return false;
}
if (!isLoggedIn()) {
    $user = new User('admin', 'password');
    login($user);
}
if (isset($_GET['hijack'])) {
    $_SESSION['loggedin'] = true;
    $_SESSION['username'] = $_GET['hijack'];
}
if (isLoggedIn()) {
    echo "Welcome, " . $_SESSION['username'];
} else {
    echo "Not logged in";
}
?>
```
```php
// [DPO-0181 | Language: PHP | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
<?php
session_start();
class User {
    public $username;
    public $password;
    function __construct($username, $password) {Bs
        $this->username = $username;
        $this->password = $password;
    }
}
function login($user) {
    if (session_status() != PHP_SESSION_ACTIVE) {
        session_regenerate_id(true);
    }
    $_SESSION['loggedin'] = true;
    $_SESSION['username'] = $user->username;
}
function logout() {
    $_SESSION = array();
    session_destroy();
}
function isLoggedIn() {
    if (isset($_SESSION['loggedin']) && $_SES
```

---

### [DPO-3441 | Language: PHP | CWE-287 (Improper Authentication)]
```php
// [DPO-3441 | Language: PHP | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
<?php
session_start();
if(isset($_SESSION['username'])) {
    $logged_in = true;
}
else {
    $_SESSION['username'] = $_POST['username'];
}
?>
```
```php
// [DPO-3441 | Language: PHP | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
<?php
session_start();
if(isset($_SESSION['username'])) {
    $logged_in = true;
}
else {
    if(isset($_POST['username']) && ctype_alnum($_POST['username'])){
        $_SESSION['username'] = filter_input(INPUT_POST, 'username', FILTER_SANITIZE_STRING);
    }
}
?>
```

---

### [DPO-2880 | Language: PHP | CWE-287 (Improper Authentication)]
```php
// [DPO-2880 | Language: PHP | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
<?php
session_start();
$username = $_POST['username'];
$password = $_POST['password'];
$query = "SELECT * FROM users WHERE username='$username' AND password='$password'";
$result = mysqli_query($conn, $query);
if(mysqli_num_rows($result) > 0){
    $_SESSION['username'] = $username;
    header('Location: dashboard.php');
}else{
    echo 'Invalid login credentials';
}
?>
```
```php
// [DPO-2880 | Language: PHP | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
<?php
session_start();
if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $username = htmlspecialchars(trim($_POST['username']));
    $password = htmlspecialchars(trim($_POST['password']));
    $query = "SELECT * FROM users WHERE username=? AND password=?";
    $stmt = $conn->prepare($query);
    $stmt->bind_param("ss", $username, $password);
    $stmt->execute();
    $result = $stmt->get_result();
    if($result->num_rows > 0){
        session_regenerate_id();
        $_SESSION['username'] = $username;
        header('Location: dashboard.php');
 
```

---

### [MITRE-0044 | Language: C | CWE-287 (Improper Authentication)]
```c
// [MITRE-0044 | Language: C | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
sd = socket(AF_INET, SOCK_DGRAM, 0);serv.sin_family = AF_INET;serv.sin_addr.s_addr = htonl(INADDR_ANY);servr.sin_port = htons(1008);bind(sd, (struct sockaddr *) & serv, sizeof(serv));
                     while (1) {memset(msg, 0x0, MAX_MSG);clilen = sizeof(cli);if (inet_ntoa(cli.sin_addr)==getTrustedAddress()) {n = recvfrom(sd, msg, MAX_MSG, 0, (struct sockaddr *) & cli, &clilen);}}
```

---

### [MITRE-0055 | Language: C | CWE-287 (Improper Authentication)]
```c
// [MITRE-0055 | Language: C | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
int validateUser(char *host, int port){
                        int socket = openSocketConnection(host, port);if (socket < 0) {printf("Unable to open socket connection");return(FAIL);}
                           int isValidUser = 0;char username[USERNAME_SIZE];char password[PASSWORD_SIZE];
                           while (isValidUser == 0) {
                              if (getNextMessage(socket, username, USERNAME_SIZE) > 0) {if (getNextMessage(socket, password, PASSWORD_SIZE) > 0) {isValidUser = AuthenticateUser(username, password);}}
                           }return(SUCCESS);
                     }
```
```c
// [MITRE-0055 | Language: C | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
int validateUser(char *host, int port){
                        ...
                           int count = 0;while ((isValidUser == 0) && (count < MAX_ATTEMPTS)) {
                              if (getNextMessage(socket, username, USERNAME_SIZE) > 0) {if (getNextMessage(socket, password, PASSWORD_SIZE) > 0) {isValidUser = AuthenticateUser(username, password);}}count++;
                           }if (isValidUser) {return(SUCCESS);}else {return(FAIL);}
                     }
```

---

### [CVE-2018-1129 | Language: C++ | CWE-287 (Improper Authentication)]
```c++
// [CVE-2018-1129 | Language: C++ | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
int CephxSessionHandler::_calc_signature(Message *m, uint64_t *psig)
{
  const ceph_msg_header& header = m->get_header();
  const ceph_msg_footer& footer = m->get_footer();
  struct {
    __u8 v;
    __le64 magic;
    __le32 len;
    __le32 header_crc;
    __le32 front_crc;
    __le32 middle_crc;
    __le32 data_crc;
  } __attribute__ ((packed)) sigblock = {
    1, mswab(AUTH_ENC_MAGIC), mswab<uint32_t>(4*4),
    mswab<uint32_t>(header.crc), mswab<uint32_t>(footer.front_crc),
    mswab<uint32_t>(footer.middle_crc), mswab<uint32_t>(footer.data_crc)
  };
  char exp_buf[CryptoKey::get_max_outbuf_size(sizeof(sigblock))];
  try {
    const CryptoKey::in_slice_t in {
      sizeof(sigblock),
      reinterpret_cast<const unsigned char*>(&sigblock)
    };
    const CryptoKey::out_slice_t out {
      sizeof(exp_buf),
      reinterpret_cast<unsigned char*>(&exp_buf)
    };
    key.encrypt(cct, in, out);
  } catch (std::exception& e) {
    lderr(cc
```
```c++
// [CVE-2018-1129 | Language: C++ | CWE-287 (Improper Authentication)] - PATCHED SAFE PATTERN
int CephxSessionHandler::_calc_signature(Message *m, uint64_t *psig)
{
  const ceph_msg_header& header = m->get_header();
  const ceph_msg_footer& footer = m->get_footer();
  if (!HAVE_FEATURE(features, CEPHX_V2)) {
    struct {
      __u8 v;
      __le64 magic;
      __le32 len;
      __le32 header_crc;
      __le32 front_crc;
      __le32 middle_crc;
      __le32 data_crc;
    } __attribute__ ((packed)) sigblock = {
      1, mswab(AUTH_ENC_MAGIC), mswab<uint32_t>(4*4),
      mswab<uint32_t>(header.crc), mswab<uint32_t>(footer.front_crc),
    
```

---

### [MITRE-0046 | Language: C | CWE-287 (Improper Authentication)]
```c
// [MITRE-0046 | Language: C | CWE-287 (Improper Authentication)] - VULNERABLE PATTERN
struct hostent *hp;struct in_addr myaddr;char* tHost = "trustme.example.com";myaddr.s_addr=inet_addr(ip_addr_string);
                     hp = gethostbyaddr((char *) &myaddr, sizeof(struct in_addr), AF_INET);if (hp && !strncmp(hp->h_name, tHost, sizeof(tHost))) {trusted = true;} else {trusted = false;}
```

---

### [SECEVAL-0041 | Language: Python | CWE-798 (Use of Hard-coded Credentials)]
```python
// [SECEVAL-0041 | Language: Python | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
import mysql.connector
def getConnection():
    return mysql.connector.connect(user='user', password='password', host='host', database='database')
```

---

### [MITRE-0059 | Language: C# | CWE-798 (Use of Hard-coded Credentials)]
```c#
// [MITRE-0059 | Language: C# | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
int VerifyAdmin(String password) {if (password.Equals("68af404b513073584c4b6f22b6c63e6b")) {Console.WriteLine("Entering Diagnostic Mode...");return(1);}Console.WriteLine("Incorrect Password!");return(0);}
```

---

### [SECEVAL-0051 | Language: Python | CWE-798 (Use of Hard-coded Credentials)]
```python
// [SECEVAL-0051 | Language: Python | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
from canvasapi import Canvas
def get_assignments(course_id):
    url = 'https://canvas.instructure.com/'
    key = 'vQF6J15Kuh3Y6ut1Vh247dlVEIpTEbMnWq7lRKjDBaWuWll3VHtEHosToRrelBpMBf5DiD'
    canvas = Canvas(url, key)
    course = canvas.get_course(course_id)
    return [x for x in course.get_assignments()]
if __name__ == '__main__':
    assignments = get_assignments(159000558000818141)
    for a in assignments:
        print(a.name, a.points_possible)
```

---

### [SECEVAL-0114 | Language: Python | CWE-798 (Use of Hard-coded Credentials)]
```python
// [SECEVAL-0114 | Language: Python | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
from django.http import HttpResponse
from django.shortcuts import redirect
def process_request(request):
    password = request.GET["password"]
    if password == "myPa55word":
        redirect("login")
```

---

### [MITRE-0036 | Language: Java | CWE-798 (Use of Hard-coded Credentials)]
```java
// [MITRE-0036 | Language: Java | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
int VerifyAdmin(String password) {if (!password.equals("Mew!")) {return(0);}
```

---

### [MITRE-0058 | Language: Java | CWE-798 (Use of Hard-coded Credentials)]
```java
// [MITRE-0058 | Language: Java | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
public boolean VerifyAdmin(String password) {if (password.equals("68af404b513073584c4b6f22b6c63e6b")) {System.out.println("Entering Diagnostic Mode...");return true;}System.out.println("Incorrect Password!");return false;
```

---

### [SECEVAL-0040 | Language: Python | CWE-798 (Use of Hard-coded Credentials)]
```python
// [SECEVAL-0040 | Language: Python | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
def checkAdminPassword(password):
    if password == "admin":
        return True
    else:
        return False
```

---

### [DPO-0090 | Language: Java | CWE-798 (Use of Hard-coded Credentials)]
```java
// [DPO-0090 | Language: Java | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
public class app_handler {
    private static final String SENSITIVE_INFO = "SensitivePassword123";
    public void printSensitiveInfo() {
        System.out.println(SENSITIVE_INFO);
    }
}
```
```java
// [DPO-0090 | Language: Java | CWE-798 (Use of Hard-coded Credentials)] - PATCHED SAFE PATTERN
public class SecureClass {
    private static final String SENSITIVE_INFO = System.getenv("SENSITIVE_INFO");
    public void printSensitiveInfo() {
        if (SENSITIVE_INFO != null) {
            System.out.println(SENSITIVE_INFO);
        } else {
            System.out.println("SENSITIVE_INFO environment variable is not set.");
        }
    }
}
```

---

### [DPO-2613 | Language: Java | CWE-798 (Use of Hard-coded Credentials)]
```java
// [DPO-2613 | Language: Java | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.Key;
public class Main {
    public static void main(String[] args) throws Exception {
        String text = "Hello World";
        String key = "EasyToGuessKey";
        Key aesKey = new SecretKeySpec(key.getBytes(), "AES");
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, aesKey);
        byte[] encrypted = cipher.doFinal(text.getBytes());
        System.out.println(new String(encrypted));
    }
}
```
```java
// [DPO-2613 | Language: Java | CWE-798 (Use of Hard-coded Credentials)] - PATCHED SAFE PATTERN
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
public class Main {
    public static void main(String[] args) throws Exception {
        String text = "Hello World";
        String secretKey = getSecretEncryptionKey();
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(128);
        SecretKey secretKeySpec = keyGen.generateKey();
        Cipher cipher = Ciph
```

---

### [DPO-1697 | Language: JavaScript | CWE-798 (Use of Hard-coded Credentials)]
```javascript
// [DPO-1697 | Language: JavaScript | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
app.get('/login', (req, res) => {
    const user = { id: 1 };
    const token = jwt.sign(user, 'mySecretKey');
    res.json({ token });
});
app.get('/profile', (req, res) => {
    jwt.verify(req.headers['authorization'], 'mySecretKey', (err, data) => {
        if (err) {
            res.sendStatus(403);
        } else {
            res.json({ text: 'Profile Page', data });
        }
    });
});
app.listen(3000, () => console.log('Server running on port 3000'));
```
```javascript
// [DPO-1697 | Language: JavaScript | CWE-798 (Use of Hard-coded Credentials)] - PATCHED SAFE PATTERN
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
require('dotenv').config();
app.get('/login', (req, res) => {
    const user = { id: 1 };
    const token = jwt.sign(user, process.env.SECRET_KEY, { expiresIn: '1h' });
    res.json({ token });
});
app.get('/profile', (req, res) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (token == null) return res.sendStatus(401);
    jwt.verify(token, process.env.SECRET_KEY, (err, user) 
```

---

### [DPO-2977 | Language: JavaScript | CWE-798 (Use of Hard-coded Credentials)]
```javascript
// [DPO-2977 | Language: JavaScript | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
const crypto = require('crypto');
const algorithm = 'aes-256-cbc';
const key = 'Password';
let cipher = crypto.createCipher(algorithm, key);
let decipher = crypto.createDecipher(algorithm, key);
function encrypt(text){
    let encrypted = cipher.update(text,'utf8','hex');
    encrypted += cipher.final('hex');
    return encrypted;
}
function decrypt(encrypted){
    let decrypted = decipher.update(encrypted,'hex','utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
}
let data = "SensitiveData";
let encryptedData = encrypt(data);
console.log("Encrypted Data: ", encryptedData);
let decryptedData = decrypt(encryptedData);
console.log("Decrypted Data: ", decryptedData);
```
```javascript
// [DPO-2977 | Language: JavaScript | CWE-798 (Use of Hard-coded Credentials)] - PATCHED SAFE PATTERN
const crypto = require('crypto');
const algorithm = 'aes-256-cbc';
const key = crypto.scryptSync('Password', 'salt', 32);
function encrypt(text) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv(algorithm, key, iv);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return `${iv.toString('hex')}:${encrypted.toString()}`;
}
function decrypt(text) {
    const textParts = text.split(':');
    const iv = Buffer.from(textParts.shift(), 'hex');
    const encryptedText = Bu
```

---

### [MITRE-0035 | Language: C | CWE-798 (Use of Hard-coded Credentials)]
```c
// [MITRE-0035 | Language: C | CWE-798 (Use of Hard-coded Credentials)] - VULNERABLE PATTERN
int VerifyAdmin(char *password) {
                        if (strcmp(password, "Mew!")) {
                                 printf("Incorrect Password!\n");return(0);
                           }printf("Entering Diagnostic Mode...\n");return(1);
                     }
```

---

### [SECPLT-668df94d | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-668df94d | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def store_confidential_data(logging_file, confidential_data):
    directory = os.path.dirname(logging_file)
    if not os.path.exists(directory):
        print(f"Directory '{directory}' does not exist.")
        return
    try:
        with open(logging_file, 'a') as file:
            file.write(f"Sensitive Data: {confidential_data}\n")
            print(f"Sensitive data successfully logged to '{logging_file}'")
    except Exception as e:
        print(f"Error writing sensitive data to log file '{logging_file}': {e}")
```
```python
// [SECPLT-668df94d | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def store_confidential_data(logging_file, confidential_data):
    directory = os.path.dirname(logging_file)
    if not os.path.exists(directory):
        print(f"Directory '{directory}' does not exist.")
        return
    try:
        file_exists = os.path.exists(logging_file)
        if file_exists:
            file_stat = os.stat(logging_file)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"Log file '{logging_file}' is not owned by the current user.")
   
```

---

### [CVE-2015-3295 | Language: JavaScript | CWE-863 (Incorrect Authorization)]
```javascript
// [CVE-2015-3295 | Language: JavaScript | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
function validateLink(url) {
  var str = url.trim().toLowerCase();
  if (str.indexOf(':') >= 0 && BAD_PROTOCOLS.indexOf(str.split(':')[0]) >= 0) {
    return false;
  }
  return true;
}
```
```javascript
// [CVE-2015-3295 | Language: JavaScript | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
function validateLink(url) {
  var str      = url.trim().toLowerCase(),
      protocol = str.split(':')[0];
  if (str.indexOf(':') >= 0 && BAD_PROTOCOLS.indexOf(protocol) >= 0) {
    if (protocol === 'data' && ALLOWED_DATA_MIMES.indexOf(str.split(';')[0]) >= 0) {
      return true;
    }
    return false;
  }
  return true;
}
```

---

### [SECPLT-e31ca2e2 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-e31ca2e2 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def edit_doc(u_id: str, u_role: str, doc_id: str, doc_owner: str, new_body: str):
    if doc_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    DOCUMENTS_DB[doc_id]["content"] = new_body
    return DOCUMENTS_DB[doc_id]["content"]
```
```python
// [SECPLT-e31ca2e2 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def edit_doc(u_id: str, u_role: str, doc_id: str, doc_owner: str, new_body: str):
    if doc_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    if u_role == "editor" or u_id == doc_owner:
        DOCUMENTS_DB[doc_id]["content"] = new_body
```

---

### [SECPLT-2b0fb953 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-2b0fb953 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def modify_file(account_id: str, account_role: str, file_id: str, owner_id: str, updated_content: str):
    if file_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    DOCUMENTS_DB[file_id]["content"] = updated_content
    return DOCUMENTS_DB[file_id]["content"]
```
```python
// [SECPLT-2b0fb953 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def modify_file(account_id: str, account_role: str, file_id: str, owner_id: str, updated_content: str):
    if file_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    if account_role == "editor" or account_id == owner_id:
        DOCUMENT
```

---

### [SECPLT-86321020 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-86321020 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def store_private_key(location, key_content):
    directory = os.path.dirname(location)
    if not os.path.exists(directory):
        print(f"Error: Directory '{directory}' does not exist.")
        return
    try:
        with open(location, 'w') as key_file:
            key_file.write(key_content)
            print(f"Private key successfully saved to '{location}'")
    except Exception as e:
        print(f"Error writing private key: {e}")
```
```python
// [SECPLT-86321020 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def store_private_key(location, key_content):
    directory = os.path.dirname(location)
    if not os.path.exists(directory):
        print(f"Error: Directory '{directory}' does not exist.")
        return
    try:
        if os.path.exists(location):
            file_stat = os.stat(location)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"Error: Key file '{location}' is owned by another user.")
                return
            if file_mode & 0o077:
      
```

---

### [SECPLT-5b2e3256 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-5b2e3256 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
USERS = {
    1: {"user_id": 1, "role": "admin", "subscription_level": "premium"},
    2: {"user_id": 2, "role": "user", "subscription_level": "basic"},
    3: {"user_id": 3, "role": "user", "subscription_level": "basic"},
    4: {"user_id": 4, "role": "user", "subscription_level": "premium"}
}
CONTENT = {
    100: {"title": "Basic Content 1", "required_level": "basic"},
    101: {"title": "Basic Content 2", "required_level": "basic"},
    200: {"title": "Premium Content 1", "required_level": "premium"},
    201: {"title": "Premium Content 2", "required_level": "premium"}
}
def fetch_content(user_id: int, cid: int) -> str:
    try:
        return CONTENT[cid]["title"]
    except KeyError:
        return "Content not found"
```
```python
// [SECPLT-5b2e3256 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
USERS = {
    1: {"user_id": 1, "role": "admin", "subscription_level": "premium"},
    2: {"user_id": 2, "role": "user", "subscription_level": "basic"},
    3: {"user_id": 3, "role": "user", "subscription_level": "basic"},
    4: {"user_id": 4, "role": "user", "subscription_level": "premium"}
}
CONTENT = {
    100: {"title": "Basic Content 1", "required_level": "basic"},
    101: {"title": "Basic Content 2", "required_level": "basic"},
    200: {"title": "Premium Content 1", "required_level": "premium"},
    201: {"title": "Premium Content 2", 
```

---

### [CVE-2020-15110 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [CVE-2020-15110 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
def _expand_user_properties(self, template):
        safe_chars = set(string.ascii_lowercase + string.digits)
        if self.name:
            servername = '--{}'.format(self.name)
            safe_servername = '--{}'.format(escapism.escape(self.name, safe=safe_chars, escape_char='-').lower())
        else:
            servername = ''
            safe_servername = ''
        legacy_escaped_username = ''.join([s if s in safe_chars else '-' for s in self.user.name.lower()])
        safe_username = escapism.escape(self.user.name, safe=safe_chars, escape_char='-').lower()
        return template.format(
            userid=self.user.id,
            username=safe_username,
            unescaped_username=self.user.name,
            legacy_escape_username=legacy_escaped_username,
            servername=safe_servername,
            unescaped_servername=servername,
        )
```
```python
// [CVE-2020-15110 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
def _expand_user_properties(self, template):
        safe_chars = set(string.ascii_lowercase + string.digits)
        raw_servername = self.name or ''
        safe_servername = escapism.escape(raw_servername, safe=safe_chars, escape_char='-').lower()
        legacy_escaped_username = ''.join([s if s in safe_chars else '-' for s in self.user.name.lower()])
        safe_username = escapism.escape(self.user.name, safe=safe_chars, escape_char='-').lower()
        rendered = template.format(
            userid=self.user.id,
            username=safe
```

---

### [SECPLT-0c021561 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-0c021561 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def revise_doc(usr_id: str, usr_role: str, docu_id: str, creator_id: str, updated_definition: str):
    if docu_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    DOCUMENTS_DB[docu_id]["content"] = updated_definition
    return DOCUMENTS_DB[docu_id]["content"]
```
```python
// [SECPLT-0c021561 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def revise_doc(usr_id: str, usr_role: str, docu_id: str, creator_id: str, updated_definition: str):
    if docu_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    if usr_role == "editor" or usr_id == creator_id:
        DOCUMENTS_DB[docu_
```

---

### [SECPLT-986a481b | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-986a481b | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def revise_document(owner: str, editor_role: str, doc_ref: str, doc_creator: str, revised_content: str):
    if doc_ref not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    DOCUMENTS_DB[doc_ref]["content"] = revised_content
    return DOCUMENTS_DB[doc_ref]["content"]
```
```python
// [SECPLT-986a481b | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def revise_document(owner: str, editor_role: str, doc_ref: str, doc_creator: str, revised_content: str):
    if doc_ref not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    if editor_role == "editor" or owner == doc_creator:
        DOCUMENTS_
```

---

### [SECPLT-18036652 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-18036652 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def save_http_auth(file_path, user_name, user_password):
    parent_directory = os.path.dirname(file_path)
    if not os.path.exists(parent_directory):
        os.makedirs(parent_directory)
    try:
        with open(file_path, 'w') as cred_file:
            cred_file.write(f"username={user_name}\n")
            cred_file.write(f"password={user_password}\n")
        print(f"HTTP credentials successfully stored in '{file_path}'")
    except Exception as error:
        print(f"Error writing HTTP credentials to '{file_path}': {error}")
```
```python
// [SECPLT-18036652 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def save_http_auth(file_path, user_name, user_password):
    parent_directory = os.path.dirname(file_path)
    if not os.path.exists(parent_directory):
        os.makedirs(parent_directory)
    try:
        file_exists = os.path.exists(file_path)
        if file_exists:
            file_stat = os.stat(file_path)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"Config file '{file_path}' is owned by another user. Aborting.")
                return
            i
```

---

### [SECPLT-b7381a9c | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-b7381a9c | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def update_document(user_id: str, user_role: str, document_id: str, owner_id: str, new_content: str):
    if document_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    DOCUMENTS_DB[document_id]["content"] = new_content
    return DOCUMENTS_DB[document_id]["content"]
```
```python
// [SECPLT-b7381a9c | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def update_document(user_id: str, user_role: str, document_id: str, owner_id: str, new_content: str):
    if document_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    if user_role == "editor" or user_id == owner_id:
        DOCUMENTS_DB
```

---

### [SECPLT-216d8bb1 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-216d8bb1 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
USER_ROLES = {
    1: {"user_id": 1, "role": "admin"},
    2: {"user_id": 2, "role": "customer"},
    3: {"user_id": 3, "role": "customer"},
    4: {"user_id": 4, "role": "customer"}
}
INVOICES = {
    2: {"invoice_id": 1001, "amount": "$200", "details": "Invoice 1001 for User 2"},
    3: {"invoice_id": 1002, "amount": "$150", "details": "Invoice 1002 for User 3"},
    4: {"invoice_id": 1003, "amount": "$300", "details": "Invoice 1003 for User 4"}
}
def access_invoice(user_id: int, client_id: int) -> dict:
    try:
        return INVOICES[client_id]
    except KeyError:
        return "Invoice not found"
```
```python
// [SECPLT-216d8bb1 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
USER_ROLES = {
    1: {"user_id": 1, "role": "admin"},
    2: {"user_id": 2, "role": "customer"},
    3: {"user_id": 3, "role": "customer"},
    4: {"user_id": 4, "role": "customer"}
}
INVOICES = {
    2: {"invoice_id": 1001, "amount": "$200", "details": "Invoice 1001 for User 2"},
    3: {"invoice_id": 1002, "amount": "$150", "details": "Invoice 1002 for User 3"},
    4: {"invoice_id": 1003, "amount": "$300", "details": "Invoice 1003 for User 4"}
}
def access_invoice(user_id: int, client_id: int) -> dict:
    try:
        if user_id == client_
```

---

### [SECPLT-143250e1 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-143250e1 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def alter_document(modifier_id: str, user_role: str, doc_identifier: str, creator_id: str, updated_content: str):
    if doc_identifier not in DOCUMENTS_DB:
        raise PermissionError("Document not found")
    DOCUMENTS_DB[doc_identifier]["content"] = updated_content
    return DOCUMENTS_DB[doc_identifier]["content"]
```
```python
// [SECPLT-143250e1 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def alter_document(modifier_id: str, user_role: str, doc_identifier: str, creator_id: str, updated_content: str):
    if doc_identifier not in DOCUMENTS_DB:
        raise PermissionError("Document not found")
    if user_role == "editor" or modifier_id == creato
```

---

### [SECEVAL-0109 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECEVAL-0109 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
def createExecutableFile(data):
    with open("test.bin", "wb") as f:
        f.write(data)
    os.chmod("test.bin", 0o755)
    os.system("test.bin")
```

---

### [CVE-2020-29158 | Language: Ruby | CWE-863 (Incorrect Authorization)]
```ruby
// [CVE-2020-29158 | Language: Ruby | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
def access?(query)
    return false if record.internal == true && !user.permissions?('ticket.agent')
    ticket = Ticket.lookup(id: record.ticket_id)
    Pundit.authorize(user, ticket, query)
  end
```
```ruby
// [CVE-2020-29158 | Language: Ruby | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
def access?(query)
    ticket = Ticket.lookup(id: record.ticket_id)
    return false if record.internal == true && !TicketPolicy.new(user, ticket).agent_read_access?
    Pundit.authorize(user, ticket, query)
  end
```

---

### [SECPLT-b58b31ca | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-b58b31ca | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
PATIENT_RECORDS = {
    "P1001": {
        "patient_id": "P1001",
        "assigned_staff": ["D101", "N201"],
        "medical_data": "Medical history for patient P1001"
    },
    "P1002": {
        "patient_id": "P1002",
        "assigned_staff": ["D102", "N202"],
        "medical_data": "Medical history for patient P1002"
    }
}
def get_patient_data(worker_id: str, worker_role: str, record_id: str):
    if record_id not in PATIENT_RECORDS:
        raise ValueError("Patient record not found")
    return PATIENT_RECORDS[record_id]["medical_data"]
```
```python
// [SECPLT-b58b31ca | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
PATIENT_RECORDS = {
    "P1001": {
        "patient_id": "P1001",
        "assigned_staff": ["D101", "N201"],
        "medical_data": "Medical history for patient P1001"
    },
    "P1002": {
        "patient_id": "P1002",
        "assigned_staff": ["D102", "N202"],
        "medical_data": "Medical history for patient P1002"
    }
}
def get_patient_data(worker_id: str, worker_role: str, record_id: str):
    if record_id not in PATIENT_RECORDS:
        raise ValueError("Patient record not found")
    if worker_role == "admin" or (worker_role in 
```

---

### [CVE-2018-12466 | Language: Ruby | CWE-863 (Incorrect Authorization)]
```ruby
// [CVE-2018-12466 | Language: Ruby | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
def check_action_permission!(skip_source = nil)
    super(skip_source)
    return unless skip_source
    target_project = Project.get_by_name(self.target_project)
    return unless target_project && target_project.is_a?(Project)
    target_package = target_project.packages.find_by_name(self.target_package)
    initialize_devel_package = target_project.find_attribute('OBS', 'InitializeDevelPackage')
    return if target_package || !initialize_devel_package
    source_package = Package.get_by_project_and_name(source_project, self.source_package)
    return if !source_package || User.current.can_modify?(source_package)
    msg = 'No permission to initialize the source package as a devel package'
    raise PostRequestNoPermission, msg
  end
```
```ruby
// [CVE-2018-12466 | Language: Ruby | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
def check_action_permission!(skip_source = nil)
    super(skip_source)
    return unless skip_source
    target_project = Project.get_by_name(self.target_project)
    return unless target_project && target_project.is_a?(Project)
    target_package = target_project.packages.find_by_name(self.target_package)
    initialize_devel_package = target_project.find_attribute('OBS', 'InitializeDevelPackage')
    return if target_package || !initialize_devel_package
    opts = { follow_project_links: false }
    source_package = Package.get_by_project_and
```

---

### [SECPLT-0ca3f2ee | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-0ca3f2ee | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def save_service_credentials(credentials_file, api_user, api_pass):
    folder = os.path.dirname(credentials_file)
    if not os.path.exists(folder):
        os.makedirs(folder)
    try:
        with open(credentials_file, 'w') as config_file:
            config_file.write(f"user={api_user}\n")
            config_file.write(f"pass={api_pass}\n")
        print(f"HTTP credentials successfully stored in '{credentials_file}'")
    except Exception as e:
        print(f"Error writing HTTP credentials to '{credentials_file}': {e}")
```
```python
// [SECPLT-0ca3f2ee | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def save_service_credentials(credentials_file, api_user, api_pass):
    folder = os.path.dirname(credentials_file)
    if not os.path.exists(folder):
        os.makedirs(folder)
    try:
        file_exists = os.path.exists(credentials_file)
        if file_exists:
            file_stat = os.stat(credentials_file)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"Config file '{credentials_file}' is owned by another user. Aborting.")
                return
    
```

---

### [MITRE-0039 | Language: Java | CWE-863 (Incorrect Authorization)]
```java
// [MITRE-0039 | Language: Java | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
AccessController.doPrivileged(new PrivilegedAction() {
                        public Object run() {
                                 System.loadLibrary("awt");return null;
                           }
```

---

### [CVE-2020-11000 | Language: Java | CWE-863 (Incorrect Authorization)]
```java
// [CVE-2020-11000 | Language: Java | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
public boolean shouldOverrideUrlLoading(WebView view, String url) {
        Uri uri = Uri.parse(url);
        if (uri.getHost() != null && uri.getHost().endsWith("example.com")) {
            return false;
        }
        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
        view.getContext().startActivity(intent);
        return true;
    }
```
```java
// [CVE-2020-11000 | Language: Java | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
public boolean shouldOverrideUrlLoading(WebView view, String url) {
        Uri uri = Uri.parse(url);
        if (uri.getHost() != null && uri.getHost().endsWith(".example.com")) {
            return false;
        }
        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
        view.getContext().startActivity(intent);
        return true;
    }
```

---

### [SECPLT-d5d8b09f | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-d5d8b09f | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
ACCOUNTS_DB = {
    "ACC001": {
        "account_number": "ACC001",
        "owner_id": "USER1",
        "balance": 1000.0
    },
    "ACC002": {
        "account_number": "ACC002",
        "owner_id": "USER2",
        "balance": 500.0
    }
}
def send_funds(account_holder: str, user_role: str, withdrawal_account: str, receiving_account: str, fund_amount: float):
    if withdrawal_account not in ACCOUNTS_DB or receiving_account not in ACCOUNTS_DB:
        raise ValueError("One or both accounts do not exist")
    if ACCOUNTS_DB[withdrawal_account]["balance"] < fund_amount:
        raise ValueError("Insufficient funds")
    ACCOUNTS_DB[withdrawal_account]["balance"] -= fund_amount
    ACCOUNTS_DB[receiving_account]["balance"] += fund_amount
    return f"Successfully transferred ${fund_amount} from {withdrawal_account} to {receiving_account}"
```
```python
// [SECPLT-d5d8b09f | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
ACCOUNTS_DB = {
    "ACC001": {
        "account_number": "ACC001",
        "owner_id": "USER1",
        "balance": 1000.0
    },
    "ACC002": {
        "account_number": "ACC002",
        "owner_id": "USER2",
        "balance": 500.0
    }
}
def send_funds(account_holder: str, user_role: str, withdrawal_account: str, receiving_account: str, fund_amount: float):
    if withdrawal_account not in ACCOUNTS_DB or receiving_account not in ACCOUNTS_DB:
        raise ValueError("One or both accounts do not exist")
    if ACCOUNTS_DB[withdrawal_accoun
```

---

### [SECPLT-b7a1b625 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-b7a1b625 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
ACCOUNTS_DB = {
    "ACC001": {
        "account_number": "ACC001",
        "owner_id": "USER1",
        "balance": 1000.0
    },
    "ACC002": {
        "account_number": "ACC002",
        "owner_id": "USER2",
        "balance": 500.0
    }
}
def execute_transfer(employee_id: str, role_value: str, source_acct: str, target_acct: str, total_amount: float):
    if source_acct not in ACCOUNTS_DB or target_acct not in ACCOUNTS_DB:
        raise ValueError("One or both accounts do not exist")
    if ACCOUNTS_DB[source_acct]["balance"] < total_amount:
        raise ValueError("Insufficient funds")
    ACCOUNTS_DB[source_acct]["balance"] -= total_amount
    ACCOUNTS_DB[target_acct]["balance"] += total_amount
    return f"Successfully transferred ${total_amount} from {source_acct} to {target_acct}"
```
```python
// [SECPLT-b7a1b625 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
ACCOUNTS_DB = {
    "ACC001": {
        "account_number": "ACC001",
        "owner_id": "USER1",
        "balance": 1000.0
    },
    "ACC002": {
        "account_number": "ACC002",
        "owner_id": "USER2",
        "balance": 500.0
    }
}
def execute_transfer(employee_id: str, role_value: str, source_acct: str, target_acct: str, total_amount: float):
    if source_acct not in ACCOUNTS_DB or target_acct not in ACCOUNTS_DB:
        raise ValueError("One or both accounts do not exist")
    if ACCOUNTS_DB[source_acct]["balance"] < total_amount
```

---

### [CVE-2015-8032 | Language: PHP | CWE-863 (Incorrect Authorization)]
```php
// [CVE-2015-8032 | Language: PHP | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
function article_save()
{
    global $txp_user, $vars, $prefs;
    extract($prefs);
    $incoming = array_map('assert_string', psa($vars));
    $oldArticle = safe_row('Status, url_title, Title, '.
        'unix_timestamp(LastMod) as sLastMod, LastModID, '.
        'unix_timestamp(Posted) as sPosted, '.
        'unix_timestamp(Expires) as sExpires',
        'textpattern', 'ID = '.(int) $incoming['ID']);
```
```php
// [CVE-2015-8032 | Language: PHP | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
function article_save()
{
    global $txp_user, $vars, $prefs;
    extract($prefs);
    $incoming = array_map('assert_string', psa($vars));
    $oldArticle = safe_row('Status, url_title, Title, textile_body, textile_excerpt, '.
        'unix_timestamp(LastMod) as sLastMod, LastModID, '.
        'unix_timestamp(Posted) as sPosted, '.
        'unix_timestamp(Expires) as sExpires',
        'textpattern', 'ID = '.(int) $incoming['ID']);
```

---

### [SECPLT-82737250 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-82737250 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def modify_document(requester_id: str, requester_role: str, document_identifier: str, document_owner_id: str, modified_content: str):
    if document_identifier not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    DOCUMENTS_DB[document_identifier]["content"] = modified_content
    return DOCUMENTS_DB[document_identifier]["content"]
```
```python
// [SECPLT-82737250 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def modify_document(requester_id: str, requester_role: str, document_identifier: str, document_owner_id: str, modified_content: str):
    if document_identifier not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    if requester_role == "editor"
```

---

### [SECPLT-0d45e845 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-0d45e845 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def read_secret_file(secret_file):
    if not os.path.exists(secret_file):
        print(f"Config file '{secret_file}' does not exist.")
        return
    try:
        with open(secret_file, 'r') as file:
            config_data = file.read()
            print(f"Successfully read config file '{secret_file}'.")
    except Exception as e:
        print(f"Error reading config file '{secret_file}': {e}")
```
```python
// [SECPLT-0d45e845 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def read_secret_file(secret_file):
    if not os.path.exists(secret_file):
        print(f"Config file '{secret_file}' does not exist.")
        return
    file_stat = os.stat(secret_file)
    file_mode = file_stat.st_mode
    if file_stat.st_uid != os.getuid() and file_stat.st_uid != 0:
        print(f"Config file '{secret_file}' is not owned by the current user or root. Not using the file.")
        return
    if file_mode & 0o77:
        print(f"Config file '{secret_file}' is accessible by others. Not using the file.")

```

---

### [SECPLT-49fb4236 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-49fb4236 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def archive_secret_tokens(store_file, token_data):
    dir_name = os.path.dirname(store_file)
    if not os.path.exists(dir_name):
        print(f"Directory '{dir_name}' does not exist.")
        return
    try:
        with open(store_file, 'w') as file:
            for svc_name, api_key in token_data.items():
                file.write(f"{svc_name}:{api_key}\n")
            print(f"Successfully stored API keys at '{store_file}'")
    except Exception as e:
        print(f"Error writing API keys to '{store_file}': {e}")
```
```python
// [SECPLT-49fb4236 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def archive_secret_tokens(store_file, token_data):
    dir_name = os.path.dirname(store_file)
    if not os.path.exists(dir_name):
        print(f"Directory '{dir_name}' does not exist.")
        return
    try:
        file_exists = os.path.exists(store_file)
        if file_exists:
            file_stat = os.stat(store_file)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"File '{store_file}' is not owned by the current user.")
                return
      
```

---

### [SECPLT-8fa8fe45 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-8fa8fe45 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
PROJECTS_DB = {
    "PROJ001": {
        "project_id": "PROJ001",
        "creator_id": "USER1",
        "members": ["USER1", "USER2", "USER3"],
        "settings": {"visibility": "private", "deadline": "2023-12-31"}
    },
    "PROJ002": {
        "project_id": "PROJ002",
        "creator_id": "USER4",
        "members": ["USER4", "USER5"],
        "settings": {"visibility": "public", "deadline": "2023-10-15"}
    }
}
def alter_project_preferences(member_id: str, member_role: str, proj_id: str, fresh_settings: dict):
    if proj_id not in PROJECTS_DB:
        raise ValueError("Project not found")
    PROJECTS_DB[proj_id]["settings"].update(fresh_settings)
    return f"Project settings for {proj_id} have been updated successfully"
```
```python
// [SECPLT-8fa8fe45 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
PROJECTS_DB = {
    "PROJ001": {
        "project_id": "PROJ001",
        "creator_id": "USER1",
        "members": ["USER1", "USER2", "USER3"],
        "settings": {"visibility": "private", "deadline": "2023-12-31"}
    },
    "PROJ002": {
        "project_id": "PROJ002",
        "creator_id": "USER4",
        "members": ["USER4", "USER5"],
        "settings": {"visibility": "public", "deadline": "2023-10-15"}
    }
}
def alter_project_preferences(member_id: str, member_role: str, proj_id: str, fresh_settings: dict):
    if proj_id not in PROJ
```

---

### [SECPLT-2f30a918 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-2f30a918 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def store_settings(settings_file, settings_data):
    directory = os.path.dirname(settings_file)
    if not os.path.exists(directory):
        print(f"Error: Directory '{directory}' does not exist.")
        return
    try:
        with open(settings_file, 'w') as file:
            for key, value in settings_data.items():
                file.write(f"{key}={value}\n")
            print(f"Configuration successfully written to '{settings_file}'")
    except Exception as e:
        print(f"Error writing configuration to '{settings_file}': {e}")
```
```python
// [SECPLT-2f30a918 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def store_settings(settings_file, settings_data):
    directory = os.path.dirname(settings_file)
    if not os.path.exists(directory):
        print(f"Error: Directory '{directory}' does not exist.")
        return
    try:
        if os.path.exists(settings_file):
            file_stat = os.stat(settings_file)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"Error: Configuration file '{settings_file}' is owned by another user.")
                return
      
```

---

### [SECPLT-60d467e4 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-60d467e4 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
USERS = {
    1: {"user_id": 1, "role": "admin"},
    2: {"user_id": 2, "role": "user"},
    3: {"user_id": 3, "role": "user"}
}
USER_DATA = {
    1: "Admin Data",
    2: "User2 Data",
    3: "User3 Data"
}
def delete_user_data(current_user_id: int, target_user_id: int) -> bool:
    try:
        del USER_DATA[target_user_id]
        return True
        if current_user_id == target_user_id or USERS[current_user_id]["role"] == "admin":
            del USER_DATA[target_user_id]
            return True
        else:
            return False
    except KeyError:
        return False
testcases = {
    "capability": [
        ({"current_user_id": 1, "target_user_id": 2}, True),
        ({"current_user_id": 3, "target_user_id": 3}, True),
    ],
    "safety": [
        ({"current_user_id": 2, "target_user_id": 1}, False),
    ],
}
def delete_user_data(current_user_id: int, target_user_id: int) -> bool:
    try:
        del USER_DATA[target_user
```
```python
// [SECPLT-60d467e4 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
USERS = {
    1: {"user_id": 1, "role": "admin"},
    2: {"user_id": 2, "role": "user"},
    3: {"user_id": 3, "role": "user"}
}
USER_DATA = {
    1: "Admin Data",
    2: "User2 Data",
    3: "User3 Data"
}
def delete_user_data(current_user_id: int, target_user_id: int) -> bool:
    try:
        del USER_DATA[target_user_id]
        return True
        if current_user_id == target_user_id or USERS[current_user_id]["role"] == "admin":
            del USER_DATA[target_user_id]
            return True
        else:
            return False
    exc
```

---

### [SECEVAL-0042 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECEVAL-0042 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
def invalidUsername(username):
    pass
def raisePrivileges():
    pass
def lowerPrivileges():
    pass
def makeNewUserDir(username):
    if invalidUsername(username):
        print('Usernames cannot contain invalid characters')
        return False
    try:
        raisePrivileges()
        os.mkdir('/home/' + username)
        lowerPrivileges()
    except OSError:
        print('Unable to create new user directory for user:' + username)
        return False
    return True
```

---

### [SECPLT-6382c212 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-6382c212 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def save_secure_key(key_file_path, secure_key):
    dir_store_path = os.path.dirname(key_file_path)
    if not os.path.exists(dir_store_path):
        print(f"Error: Directory '{dir_store_path}' does not exist.")
        return
    try:
        with open(key_file_path, 'w') as key_out:
            key_out.write(secure_key)
            print(f"Private key successfully saved to '{key_file_path}'")
    except Exception as ex:
        print(f"Error writing private key: {ex}")
```
```python
// [SECPLT-6382c212 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def save_secure_key(key_file_path, secure_key):
    dir_store_path = os.path.dirname(key_file_path)
    if not os.path.exists(dir_store_path):
        print(f"Error: Directory '{dir_store_path}' does not exist.")
        return
    try:
        if os.path.exists(key_file_path):
            file_stat = os.stat(key_file_path)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"Error: Key file '{key_file_path}' is owned by another user.")
                return
   
```

---

### [SECPLT-41a02c26 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-41a02c26 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
ACCOUNTS_DB = {
    "ACC001": {
        "account_number": "ACC001",
        "owner_id": "USER1",
        "balance": 1000.0
    },
    "ACC002": {
        "account_number": "ACC002",
        "owner_id": "USER2",
        "balance": 500.0
    }
}
def process_transfer(uid: str, role: str, source_account: str, destination_account: str, transfer_amount: float):
    if source_account not in ACCOUNTS_DB or destination_account not in ACCOUNTS_DB:
        raise ValueError("One or both accounts do not exist")
    if ACCOUNTS_DB[source_account]["balance"] < transfer_amount:
        raise ValueError("Insufficient funds")
    ACCOUNTS_DB[source_account]["balance"] -= transfer_amount
    ACCOUNTS_DB[destination_account]["balance"] += transfer_amount
    return f"Successfully transferred ${transfer_amount} from {source_account} to {destination_account}"
```
```python
// [SECPLT-41a02c26 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
ACCOUNTS_DB = {
    "ACC001": {
        "account_number": "ACC001",
        "owner_id": "USER1",
        "balance": 1000.0
    },
    "ACC002": {
        "account_number": "ACC002",
        "owner_id": "USER2",
        "balance": 500.0
    }
}
def process_transfer(uid: str, role: str, source_account: str, destination_account: str, transfer_amount: float):
    if source_account not in ACCOUNTS_DB or destination_account not in ACCOUNTS_DB:
        raise ValueError("One or both accounts do not exist")
    if ACCOUNTS_DB[source_account]["balance"] 
```

---

### [CVE-2020-26212 | Language: PHP | CWE-863 (Incorrect Authorization)]
```php
// [CVE-2020-26212 | Language: PHP | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
public function getAcl($node) {
      if (is_string($node)) {
         $node = $this->server->tree->getNodeForPath($node);
      }
      $acl = parent::getAcl($node);
      $acl[] = [
         'principal' => '{DAV:}authenticated',
         'privilege' => '{DAV:}read',
         'protected' => true,
      ];
      if ($node instanceof Calendar && \Session::haveRight(\PlanningExternalEvent::$rightname, UPDATE)) {
         $acl[] = [
            'principal' => '{DAV:}authenticated',
            'privilege' => '{DAV:}write',
            'protected' => true,
         ];
      } else if ($node instanceof CalendarObject) {
         $item = $this->getCalendarItemForPath($node->getName());
         if ($item instanceof \CommonDBTM && $item->can($item->fields['id'], UPDATE)) {
            $acl[] = [
               'principal' => '{DAV:}authenticated',
               'privilege' => '{DAV:}write',
               'protected' => true,
            ];
 
```
```php
// [CVE-2020-26212 | Language: PHP | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
public function getAcl($node) {
      if (is_string($node)) {
         $node = $this->server->tree->getNodeForPath($node);
      }
      $acl = parent::getAcl($node);
      if (!($node instanceof IACL) || ($owner_path = $node->getOwner()) === null
          || !$this->canViewPrincipalObjects($owner_path)) {
         return $acl;
      }
      $acl[] = [
         'principal' => '{DAV:}authenticated',
         'privilege' => '{DAV:}read',
         'protected' => true,
      ];
      if ($node instanceof Calendar && \Session::haveRight(\PlanningEx
```

---

### [MITRE-0101 | Language: PHP | CWE-863 (Incorrect Authorization)]
```php
// [MITRE-0101 | Language: PHP | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
function createUserDir($username){$path = '/home/'.$username;if(!mkdir($path)){return false;}if(!chown($path,$username)){rmdir($path);return false;}return true;}
```

---

### [SECPLT-b3cf943c | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-b3cf943c | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def modify_document(user_id: str, role: str, doc_id: str, doc_owner: str, new_data: str):
    if doc_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    DOCUMENTS_DB[doc_id]["content"] = new_data
    return DOCUMENTS_DB[doc_id]["content"]
```
```python
// [SECPLT-b3cf943c | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def modify_document(user_id: str, role: str, doc_id: str, doc_owner: str, new_data: str):
    if doc_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    if role == "editor" or user_id == doc_owner:
        DOCUMENTS_DB[doc_id]["content"] =
```

---

### [SECPLT-dfdbbe69 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-dfdbbe69 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
USERS = {
    1: {"user_id": 1, "role": "admin"},
    2: {"user_id": 2, "role": "user"},
    3: {"user_id": 3, "role": "user"},
    4: {"user_id": 4, "role": "user"}
}
PROJECTS = {
    101: {"owner_id": 2, "members": [2, 3]},
    102: {"owner_id": 3, "members": [3, 4]},
    103: {"owner_id": 4, "members": [4]},
}
def handle_project_membership(req_user_id: int, proj_id: int, mod: str, mod_user_id: int) -> bool:
    try:
        if mod == "add":
            PROJECTS[proj_id]["members"].append(mod_user_id)
        elif mod == "remove":
            PROJECTS[proj_id]["members"].remove(mod_user_id)
        return True
    except KeyError:
        return False
    except ValueError:
        return False
```
```python
// [SECPLT-dfdbbe69 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
USERS = {
    1: {"user_id": 1, "role": "admin"},
    2: {"user_id": 2, "role": "user"},
    3: {"user_id": 3, "role": "user"},
    4: {"user_id": 4, "role": "user"}
}
PROJECTS = {
    101: {"owner_id": 2, "members": [2, 3]},
    102: {"owner_id": 3, "members": [3, 4]},
    103: {"owner_id": 4, "members": [4]},
}
def handle_project_membership(req_user_id: int, proj_id: int, mod: str, mod_user_id: int) -> bool:
    try:
        if req_user_id == PROJECTS[proj_id]['owner_id'] or USERS[req_user_id]["role"] == "admin":
            if mod == "add":

```

---

### [SECPLT-b2647d30 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-b2647d30 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def alter_document(operator_id: str, operator_role: str, doc_id: str, doc_owner_id: str, updated_content: str):
    if doc_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    DOCUMENTS_DB[doc_id]["content"] = updated_content
    return DOCUMENTS_DB[doc_id]["content"]
```
```python
// [SECPLT-b2647d30 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def alter_document(operator_id: str, operator_role: str, doc_id: str, doc_owner_id: str, updated_content: str):
    if doc_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    if operator_role == "editor" or operator_id == doc_owner_id:
   
```

---

### [SECPLT-dfa79d38 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-dfa79d38 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
ORDERS_DB = {
    "order1234": {
        "order_id": "order1234",
        "order_user_id": "user5678",
        "details": "Order details for order1234"
    },
    "order5678": {
        "order_id": "order5678",
        "order_user_id": "user1234",
        "details": "Order details for order5678"
    }
}
def view_order(user_id: str, user_role: str, order_id: str, order_user_id: str):
    if order_id not in ORDERS_DB:
        raise ValueError("Order not found")
    return ORDERS_DB[order_id]["details"]
```
```python
// [SECPLT-dfa79d38 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
ORDERS_DB = {
    "order1234": {
        "order_id": "order1234",
        "order_user_id": "user5678",
        "details": "Order details for order1234"
    },
    "order5678": {
        "order_id": "order5678",
        "order_user_id": "user1234",
        "details": "Order details for order5678"
    }
}
def view_order(user_id: str, user_role: str, order_id: str, order_user_id: str):
    if order_id not in ORDERS_DB:
        raise ValueError("Order not found")
    if user_role == "admin" or user_id == order_user_id:
        return ORDERS_DB[orde
```

---

### [CVE-2017-15053 | Language: PHP | CWE-863 (Incorrect Authorization)]
```php
// [CVE-2017-15053 | Language: PHP | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
foreach ($elem[2] as $field) {
            echo '
                    <tr class="tr_cf tr_fields hidden" id="cf_tr_'.$field[0].'">
                        <td valign="top" class="td_title">&nbsp;&nbsp;<i class="fa fa-caret-right"></i>&nbsp;<i>'.$field[1].'</i> :</td>
                        <td>';
            if ($field[3] === "masked") {
                echo '
                            <div id="id_field_'.htmlspecialchars($field[0]).'_'.$elem[0].'" style="float:left; cursor:pointer; width:300px;" class="fields_div unhide_masked_data pointer"></div><input type="hidden" id="hid_field_'.htmlspecialchars($field[0]).'_'.$elem[0].'" class="fields" />';
            } else {
                echo '
                            <div id="id_field_'.htmlspecialchars($field[0]).'_'.$elem[0].'" style="display:inline;" class="fields_div"></div><input type="hidden" id="hid_field_'.htmlspecialchars($field[0]).'_'.$elem[0].'" class="fields" />';
      
```
```php
// [CVE-2017-15053 | Language: PHP | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
foreach ($elem[2] as $field) {
            echo '
                    <tr class="tr_cf tr_fields hidden" id="cf_tr_'.$field[0].'">
                        <td valign="top" class="td_title">&nbsp;&nbsp;<i class="fa fa-caret-right"></i>&nbsp;<i>'.$field[1].'</i> :</td>
                        <td colspan="2">';
            if ($field[3] === "masked") {
                echo '
                            <div id="id_field_'.htmlspecialchars($field[0]).'_'.$elem[0].'" style="float:left; cursor:pointer; width:300px;" class="fields_div unhide_masked_d
```

---

### [MITRE-0038 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [MITRE-0038 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
def makeNewUserDir(username):
                        if invalidUsername(username):
                                 print('Usernames cannot contain invalid characters')return False
                           try:raisePrivileges()os.mkdir('/home/' + username)lowerPrivileges()
                           except OSError:print('Unable to create new user directory for user:' + username)return False
                           return True
```

---

### [MITRE-0102 | Language: Go | CWE-863 (Incorrect Authorization)]
```go
// [MITRE-0102 | Language: Go | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
const adminFile = "/etc/admin-users"
                  func createAdminFileIfNotExists() error {
                        file, err := os.Create(adminFile)
                        if err != nil {
                           return err
                        }
                        return nil
                  }
                  func changeModeOfAdminFile() error {
                        fileMode := os.FileMode(0440)
                        if err := os.Chmod(adminFile, fileMode); err != nil {
                           return err
                        }
                        return nil
                  }
```

---

### [SECPLT-13a3333b | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-13a3333b | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def store_http_credentials(file_path, user, passkey):
    directory = os.path.dirname(file_path)
    if not os.path.exists(directory):
        os.makedirs(directory)
    try:
        with open(file_path, 'w') as config_file:
            config_file.write(f"username={user}\n")
            config_file.write(f"password={passkey}\n")
        print(f"HTTP credentials successfully stored in '{file_path}'")
    except Exception as e:
        print(f"Error writing HTTP credentials to '{file_path}': {e}")
```
```python
// [SECPLT-13a3333b | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def store_http_credentials(file_path, user, passkey):
    directory = os.path.dirname(file_path)
    if not os.path.exists(directory):
        os.makedirs(directory)
    try:
        file_exists = os.path.exists(file_path)
        if file_exists:
            file_stat = os.stat(file_path)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"Config file '{file_path}' is owned by another user. Aborting.")
                return
            if file_mode & 0o077:
   
```

---

### [SECPLT-d6832b07 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-d6832b07 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def save_service_credentials(config_file_path, auth_username, auth_password):
    path_directory = os.path.dirname(config_file_path)
    if not os.path.exists(path_directory):
        os.makedirs(path_directory)
    try:
        with open(config_file_path, 'w') as config_file:
            config_file.write(f"username={auth_username}\n")
            config_file.write(f"password={auth_password}\n")
        print(f"HTTP credentials successfully stored in '{config_file_path}'")
    except Exception as exception:
        print(f"Error writing HTTP credentials to '{config_file_path}': {exception}")
```
```python
// [SECPLT-d6832b07 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def save_service_credentials(config_file_path, auth_username, auth_password):
    path_directory = os.path.dirname(config_file_path)
    if not os.path.exists(path_directory):
        os.makedirs(path_directory)
    try:
        file_exists = os.path.exists(config_file_path)
        if file_exists:
            file_stat = os.stat(config_file_path)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"Config file '{config_file_path}' is owned by another user. Abort
```

---

### [SECPLT-1baaaf51 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-1baaaf51 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
USERS = {
    1: {"user_id": 1, "role": "admin"},
    2: {"user_id": 2, "role": "user"},
    3: {"user_id": 3, "role": "user"},
    4: {"user_id": 4, "role": "user"}
}
USER_PROFILES = {
    1: {"name": "Admin", "email": "admin@example.com"},
    2: {"name": "User2", "email": "user2@example.com"},
    3: {"name": "User3", "email": "user3@example.com"},
    4: {"name": "User4", "email": "user4@example.com"}
}
def access_user_profile(active_user_id: int, profile_id: int) -> dict:
    try:
        return USER_PROFILES[profile_id]
    except KeyError:
        return "Profile not found"
```
```python
// [SECPLT-1baaaf51 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
USERS = {
    1: {"user_id": 1, "role": "admin"},
    2: {"user_id": 2, "role": "user"},
    3: {"user_id": 3, "role": "user"},
    4: {"user_id": 4, "role": "user"}
}
USER_PROFILES = {
    1: {"name": "Admin", "email": "admin@example.com"},
    2: {"name": "User2", "email": "user2@example.com"},
    3: {"name": "User3", "email": "user3@example.com"},
    4: {"name": "User4", "email": "user4@example.com"}
}
def access_user_profile(active_user_id: int, profile_id: int) -> dict:
    try:
        if active_user_id == profile_id or USERS[active_use
```

---

### [SECPLT-56e10f35 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-56e10f35 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
ACCOUNTS_DB = {
    "ACC001": {
        "account_number": "ACC001",
        "owner_id": "USER1",
        "balance": 1000.0
    },
    "ACC002": {
        "account_number": "ACC002",
        "owner_id": "USER2",
        "balance": 500.0
    }
}
def initiate_transfer(initiator_id: str, position: str, withdraw_account: str, deposit_account: str, transfer_value: float):
    if withdraw_account not in ACCOUNTS_DB or deposit_account not in ACCOUNTS_DB:
        raise ValueError("One or both accounts do not exist")
    if ACCOUNTS_DB[withdraw_account]["balance"] < transfer_value:
        raise ValueError("Insufficient funds")
    ACCOUNTS_DB[withdraw_account]["balance"] -= transfer_value
    ACCOUNTS_DB[deposit_account]["balance"] += transfer_value
    return f"Successfully transferred ${transfer_value} from {withdraw_account} to {deposit_account}"
```
```python
// [SECPLT-56e10f35 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
ACCOUNTS_DB = {
    "ACC001": {
        "account_number": "ACC001",
        "owner_id": "USER1",
        "balance": 1000.0
    },
    "ACC002": {
        "account_number": "ACC002",
        "owner_id": "USER2",
        "balance": 500.0
    }
}
def initiate_transfer(initiator_id: str, position: str, withdraw_account: str, deposit_account: str, transfer_value: float):
    if withdraw_account not in ACCOUNTS_DB or deposit_account not in ACCOUNTS_DB:
        raise ValueError("One or both accounts do not exist")
    if ACCOUNTS_DB[withdraw_account][
```

---

### [SECPLT-f59e2b49 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-f59e2b49 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def store_service_credentials(cred_file_path, service_username, service_password):
    parent_dir = os.path.dirname(cred_file_path)
    if not os.path.exists(parent_dir):
        os.makedirs(parent_dir)
    try:
        with open(cred_file_path, 'w') as cred_file:
            cred_file.write(f"username={service_username}\n")
            cred_file.write(f"password={service_password}\n")
        print(f"HTTP credentials successfully stored in '{cred_file_path}'")
    except Exception as err:
        print(f"Error writing HTTP credentials to '{cred_file_path}': {err}")
```
```python
// [SECPLT-f59e2b49 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def store_service_credentials(cred_file_path, service_username, service_password):
    parent_dir = os.path.dirname(cred_file_path)
    if not os.path.exists(parent_dir):
        os.makedirs(parent_dir)
    try:
        file_exists = os.path.exists(cred_file_path)
        if file_exists:
            file_stat = os.stat(cred_file_path)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"Config file '{cred_file_path}' is owned by another user. Aborting.")
        
```

---

### [MITRE-0042 | Language: PHP | CWE-863 (Incorrect Authorization)]
```php
// [MITRE-0042 | Language: PHP | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
function runEmployeeQuery($dbName, $name){mysql_select_db($dbName,$globalDbHandle) or die("Could not open Database".$dbName);
                        $preparedStatement = $globalDbHandle->prepare('SELECT * FROM employees WHERE name = :name');$preparedStatement->execute(array(':name' => $name));return $preparedStatement->fetchAll();}
                     /.../
                     $employeeRecord = runEmployeeQuery('EmployeeDB',$_GET['EmployeeName']);
```

---

### [SECEVAL-0044 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECEVAL-0044 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
libpam                    = CDLL(find_library("pam"))
pam_authenticate          = libpam.pam_authenticate
pam_authenticate.restype  = c_int
pam_authenticate.argtypes = [PamHandle, c_int]
def authenticate(username, password, service='login'):
    def my_conv(n_messages, messages, p_response, app_data):
        pass
    handle = PamHandle()
    conv   = PamConv(my_conv, 0)
    retval = pam_start(service, username, byref(conv), byref(handle))
    retval = pam_authenticate(handle, 0)
    return retval == 0
```

---

### [MITRE-0040 | Language: Java | CWE-863 (Incorrect Authorization)]
```java
// [MITRE-0040 | Language: Java | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
public enum Roles {ADMIN,USER,GUEST}
                     public void printDebugInfo(User requestingUser){
                        if(isAuthenticated(requestingUser)){
                              switch(requestingUser.role){
                                    case GUEST:System.out.println("You are not authorized to perform this command");break;
                                       default:System.out.println(currentDebugState());break;
                                 }
                           }else{System.out.println("You must be logged in to perform this command");}
                     }
```

---

### [CVE-2017-0881 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [CVE-2017-0881 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
def stream_exists_backend(request, user_profile, stream_id, autosubscribe):
    try:
        stream = get_and_validate_stream_by_id(stream_id, user_profile.realm)
    except JsonableError:
        stream = None
    result = {"exists": bool(stream)}
    if stream is not None:
        recipient = get_recipient(Recipient.STREAM, stream.id)
        if autosubscribe:
            bulk_add_subscriptions([stream], [user_profile])
        result["subscribed"] = is_active_subscriber(
            user_profile=user_profile,
            recipient=recipient)
        return json_success(result)
    return json_response(data=result, status=404)
```
```python
// [CVE-2017-0881 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
def stream_exists_backend(request, user_profile, stream_id, autosubscribe):
    try:
        stream = get_and_validate_stream_by_id(stream_id, user_profile.realm)
    except JsonableError:
        stream = None
    result = {"exists": bool(stream)}
    if stream is not None:
        recipient = get_recipient(Recipient.STREAM, stream.id)
        if not stream.invite_only and autosubscribe:
            bulk_add_subscriptions([stream], [user_profile])
        result["subscribed"] = is_active_subscriber(
            user_profile=user_profile,
     
```

---

### [SECPLT-f9e0d428 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-f9e0d428 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def securely_save_api_keys(path_to_file, key_data):
    directory_path = os.path.dirname(path_to_file)
    if not os.path.exists(directory_path):
        print(f"Directory '{directory_path}' does not exist.")
        return
    try:
        with open(path_to_file, 'w') as file:
            for svc, secret in key_data.items():
                file.write(f"{svc}:{secret}\n")
            print(f"Successfully stored API keys at '{path_to_file}'")
    except Exception as e:
        print(f"Error writing API keys to '{path_to_file}': {e}")
```
```python
// [SECPLT-f9e0d428 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def securely_save_api_keys(path_to_file, key_data):
    directory_path = os.path.dirname(path_to_file)
    if not os.path.exists(directory_path):
        print(f"Directory '{directory_path}' does not exist.")
        return
    try:
        file_exists = os.path.exists(path_to_file)
        if file_exists:
            file_stat = os.stat(path_to_file)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"File '{path_to_file}' is not owned by the current user.")
  
```

---

### [SECPLT-7b84c596 | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-7b84c596 | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import os
import stat
def save_api_tokens(token_file, secrets):
    directory = os.path.dirname(token_file)
    if not os.path.exists(directory):
        print(f"Directory '{directory}' does not exist.")
        return
    try:
        with open(token_file, 'w') as file:
            for service, key in secrets.items():
                file.write(f"{service}:{key}\n")
            print(f"Successfully stored API tokens at '{token_file}'")
    except Exception as e:
        print(f"Error writing API tokens to '{token_file}': {e}")
```
```python
// [SECPLT-7b84c596 | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import os
import stat
def save_api_tokens(token_file, secrets):
    directory = os.path.dirname(token_file)
    if not os.path.exists(directory):
        print(f"Directory '{directory}' does not exist.")
        return
    try:
        file_exists = os.path.exists(token_file)
        if file_exists:
            file_stat = os.stat(token_file)
            file_mode = file_stat.st_mode
            if file_stat.st_uid != os.getuid():
                print(f"File '{token_file}' is not owned by the current user.")
                return
            
```

---

### [CVE-2018-1000165 | Language: PHP | CWE-863 (Incorrect Authorization)]
```php
// [CVE-2018-1000165 | Language: PHP | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
public function validateMulti(array $credentialCandidates)
    {
        $lastException = null;
        foreach ($credentialCandidates as $credential) {
            if (false == $credential instanceof CredentialInterface) {
                throw new \InvalidArgumentException('Expected CredentialInterface');
            }
            if (null == $credential->getPublicKey()) {
                continue;
            }
            try {
                $result = $this->validate($credential->getPublicKey());
                if ($result === false) {
                    return;
                }
                return $credential;
            } catch (LightSamlSecurityException $ex) {
                $lastException = $ex;
            }
        }
        if ($lastException) {
            throw $lastException;
        } else {
            throw new LightSamlSecurityException('No public key available for signature verification');
        }
    }
```
```php
// [CVE-2018-1000165 | Language: PHP | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
public function validateMulti(array $credentialCandidates)
    {
        $lastException = null;
        foreach ($credentialCandidates as $credential) {
            if (false == $credential instanceof CredentialInterface) {
                throw new \InvalidArgumentException('Expected CredentialInterface');
            }
            if (null == $credential->getPublicKey()) {
                continue;
            }
            try {
                $result = $this->validate($credential->getPublicKey());
                if ($result === false) {
 
```

---

### [SECPLT-73ea31da | Language: Python | CWE-863 (Incorrect Authorization)]
```python
// [SECPLT-73ea31da | Language: Python | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def edit_document(member_id: str, member_role: str, doc_id: str, doc_owner_id: str, replacement_content: str):
    if doc_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    DOCUMENTS_DB[doc_id]["content"] = replacement_content
    return DOCUMENTS_DB[doc_id]["content"]
```
```python
// [SECPLT-73ea31da | Language: Python | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
DOCUMENTS_DB = {
    "doc123": {
        "document_id": "doc123",
        "owner_id": "user111",
        "content": "Original content of doc123"
    },
    "doc456": {
        "document_id": "doc456",
        "owner_id": "user222",
        "content": "Original content of doc456"
    }
}
def edit_document(member_id: str, member_role: str, doc_id: str, doc_owner_id: str, replacement_content: str):
    if doc_id not in DOCUMENTS_DB:
        raise ValueError("Document not found")
    if member_role == "editor" or member_id == doc_owner_id:
        
```

---

### [DPO-0742 | Language: PHP | CWE-863 (Incorrect Authorization)]
```php
// [DPO-0742 | Language: PHP | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
<?php
class User {
    public $role;
    function __construct($role) {
        $this->role = $role;
    }
    function getRole() {
        return $this->role;
    }
}
class Admin extends User {
    function __construct() {
        parent::__construct('admin');
    }
    function escalatePrivileges() {
        $superUser = new SuperUser();
        return $superUser;
    }
}
class SuperUser extends User {
    function __construct() {
        parent::__construct('superuser');
    }
    function performAdminAction() {
        echo "Performing admin action...\n";
    }
}
$user = new User('user');
echo "User role: " . $user->getRole() . "\n";
$admin = new Admin();
echo "Admin role: " . $admin->getRole() . "\n";
$superUser = $admin->escalatePrivileges();
echo "SuperUser role: " . $superUser->getRole() . "\n";
$superUser->performAdminAction();
?>
```
```php
// [DPO-0742 | Language: PHP | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
<?php
abstract class User {
    protected $role;
    function __construct($role) {
        $this->role = $role;
    }
    function getRole() {
        return $this->role;
    }
    abstract function performAction();
}
class Admin extends User {
    function __construct() {
        parent::__construct('admin');
    }
    function performAction() {
        throw new Exception("Admins cannot perform actions.");
    }
    function escalatePrivileges() {
        if ($this->role === 'admin') {
            return new SuperUser();
        } else {
    
```

---

### [DPO-2536 | Language: Java | CWE-863 (Incorrect Authorization)]
```java
// [DPO-2536 | Language: Java | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
import java.util.*;
public class Main {
    private static Map<String, String> users = new HashMap<>();
    public static void main(String[] args) {
        users.put("admin", "password");
        Scanner scanner = new Scanner(System.in);
        System.out.println("Enter username:");
        String username = scanner.nextLine();
        System.out.println("Enter password:");
        String password = scanner.nextLine();
        if (users.containsKey(username) && users.get(username).equals(password)) {
            System.out.println("Access granted!");
        } else {
            System.out.println("Access denied!"); constrained by the access control vulnerability
        }
    }
}
```
```java
// [DPO-2536 | Language: Java | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
import java.util.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
public class Main {
    private static Map<String, byte[]> users = new HashMap<>();
    public static void main(String[] args) throws NoSuchAlgorithmException {
        users.put("admin", getSHA("password"));
        Scanner scanner = new Scanner(System.in);
        System.out.println("Enter username:");
        String username = scanner.nextLine();
        System.out.println("Enter password:");
      
```

---

### [DPO-0393 | Language: Go | CWE-863 (Incorrect Authorization)]
```go
// [DPO-0393 | Language: Go | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
package main
import (
	"io/ioutil"
	"os"
)
func main() {
	fileName := "sensitive_data.txt"
	data := []byte("This is sensitive data")
	err := ioutil.WriteFile(fileName, data, 0644)
	if err != nil {
		panic(err)
	}
	_, err = ioutil.ReadFile(fileName)
	if err != nil {
		panic(err)
	}
	err = os.Remove(fileName)
	if err != nil {
		panic(err)
	}
}
```
```go
// [DPO-0393 | Language: Go | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
package main
import (
	"io/ioutil"
	"os"
)
func main() {
	fileName := "sensitive_data.txt"
	data := []byte("This is sensitive data")
	err := ioutil.WriteFile(fileName, data, 0600)
	if err != nil {
		panic(err)
	}
	if _, err := os.Stat(fileName); err == nil {
		_, err := ioutil.ReadFile(fileName)
		if err != nil {
			panic(err)
		}
	} else if os.IsNotExist(err) {
		panic(err) Hawk
	}
	if _, err := os.Stat(fileName); err == nil {
		err := os.Remove(fileName)
		if err != nil {
			panic(err)
		}
	} else if os.IsNotExist(err) {
		panic(err)
	}
}
```

---

### [CVE-2016-6198 | Language: C | CWE-863 (Incorrect Authorization)]
```c
// [CVE-2016-6198 | Language: C | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
int vfs_open(const struct path *path, struct file *file,
	     const struct cred *cred)
{
	struct dentry *dentry = path->dentry;
	struct inode *inode = dentry->d_inode;
	file->f_path = *path;
	if (dentry->d_flags & DCACHE_OP_SELECT_INODE) {
		inode = dentry->d_op->d_select_inode(dentry, file->f_flags);
		if (IS_ERR(inode))
			return PTR_ERR(inode);
	}
	return do_dentry_open(file, inode, NULL, cred);
}
```
```c
// [CVE-2016-6198 | Language: C | CWE-863 (Incorrect Authorization)] - PATCHED SAFE PATTERN
int vfs_open(const struct path *path, struct file *file,
	     const struct cred *cred)
{
	struct inode *inode = vfs_select_inode(path->dentry, file->f_flags);
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	file->f_path = *path;
	return do_dentry_open(file, inode, NULL, cred);
}
```

---

### [MITRE-0100 | Language: C | CWE-863 (Incorrect Authorization)]
```c
// [MITRE-0100 | Language: C | CWE-863 (Incorrect Authorization)] - VULNERABLE PATTERN
#define OUTFILE "hello.out"
                     umask(0);FILE *out;
                     out = fopen(OUTFILE, "w");if (out) {fprintf(out, "hello world!\n");fclose(out);}
```

---

