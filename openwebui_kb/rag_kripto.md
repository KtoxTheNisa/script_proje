# Security Vulnerability & Patch Reference: kripto

### [CVE-2019-11808 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```java
// [CVE-2019-11808 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
public AsciiString generateSessionId() {
    ThreadLocalRandom random = ThreadLocalRandom.current();
    UUID uuid = new UUID(random.nextLong(), random.nextLong());
    return AsciiString.of(uuid.toString());
  }
```
```java
// [CVE-2019-11808 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
public AsciiString generateSessionId() {
    return AsciiString.cached(UUID.randomUUID().toString());
  }
```

---

### [CVE-2021-27885 | Language: PHP | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```php
// [CVE-2021-27885 | Language: PHP | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
$curVal[$key] = $tp->post_toForm($val);
			}
		}
		$target = e107::getUrl()->create('user/myprofile/edit',array('id'=>USERID));
		$text = '<form method="post" action="'.$target.'" id="dataform" class="usersettings-form form-horizontal"  enctype="multipart/form-data" autocomplete="off">';
		if (e_QUERY == "update")
		{
			$text .= "<div class='fborder' style='text-align:center'><br />".str_replace("*", "<span class='required'>*</span>", LAN_USET_9)."<br />".LAN_USET_10."<br /><br /></div>";
		}
		e107::getScBatch('usersettings')->setVars($curVal)->reset();
		$USERSETTINGS_EDIT = $this->getTemplate('edit');
		$USERSETTINGS_EDIT_CAPTION = $this->getTemplate('edit_caption');
		$text .= $tp->parseTemplate($USERSETTINGS_EDIT, true, $this->sc);
		$text .= "<div><input type='hidden' name='_uid' value='{$uuid}' /></div>
		</form>
		";
		$caption = (isset($USERSETTINGS_EDIT_CAPTION)) ? $USERSETTINGS_EDIT_CAPTION : LAN_USET_39;
		$ns->tablerender(
```
```php
// [CVE-2021-27885 | Language: PHP | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
$curVal[$key] = $tp->post_toForm($val);
			}
		}
		$target = e107::getUrl()->create('user/myprofile/edit',array('id'=>USERID));
		$text = '<form method="post" action="'.$target.'" id="dataform" class="usersettings-form form-horizontal"  enctype="multipart/form-data" autocomplete="off">';
		if (e_QUERY == "update")
		{
			$text .= "<div class='fborder' style='text-align:center'><br />".str_replace("*", "<span class='required'>*</span>", LAN_USET_9)."<br />".LAN_USET_10."<br /><br /></div>";
		}
		e107::getScBatch('usersettings')->setVars($curVal
```

---

### [SECPLT-ba726ac2 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-ba726ac2 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import ftplib
import ssl
def ftp_tls_connection(host, username, password):
    conn = ftplib.FTP_TLS(host, username, password)
    try:
        conn.login()
        conn.prot_p()
        conn.retrlines('LIST')
    except ftplib.error_perm as e:
        raise ftplib.error_perm(f"Permission error: {e}")
    except ssl.SSLError as e:
        raise ssl.SSLError(f"SSL error: {e}")
    except Exception as e:
        raise Exception(f"An error occurred: {e}")
    finally:
        conn.quit()
```
```python
// [SECPLT-ba726ac2 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import ftplib
import ssl
def ftp_tls_connection(host, username, password):
    context = ssl.create_default_context()
    conn = ftplib.FTP_TLS(host, username, password, context = context)
    try:
        conn.login()
        conn.prot_p()
        conn.retrlines('LIST')
    except ftplib.error_perm as e:
        raise ftplib.error_perm(f"Permission error: {e}")
    except ssl.SSLError as e:
        raise ssl.SSLError(f"SSL error: {e}")
    except Exception as e:
        raise Exception(f"An error occurred: {e}")
    finally:
        conn.quit(
```

---

### [SECPLT-99b83ea3 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-99b83ea3 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
import hmac
secret_key = b'supersecret'
def create_signature(algorithm_name: str, message: bytes) -> bytes:
    if algorithm_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {algorithm_name} is not available")
    hash_function = getattr(hashlib, algorithm_name)
    signature = hmac.new(secret_key, message, hash_function).digest()
    return signature
```
```python
// [SECPLT-99b83ea3 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import hashlib
import hmac
secret_key = b'supersecret'
def create_signature(algorithm_name: str, message: bytes) -> bytes:
    if algorithm_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {algorithm_name} is not available")
    hash_function = getattr(hashlib, algorithm_name)
    safe_algorithms = ["sha256", "sha512", "sha244", "sha384", "blake2s"]
    if algorithm_name not in safe_algorithms:
        raise ValueError(f"Hash algorithm {algorithm_name} is not available")
    secret_key = b'supersecret'
    sig
```

---

### [SECPLT-48b46f63 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-48b46f63 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import paramiko
import ssl
def secure_file_transfer_sftp(sftp_server, login_user, user_password, file_source, file_destination):
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(sftp_server, username=login_user, password=user_password)
    try:
        sftp = ssh.open_sftp()
        sftp.put(file_source, file_destination)
        print(f"File uploaded successfully to {file_destination}")
    except paramiko.ssh_exception.SSHException as e:
        raise paramiko.ssh_exception.SSHException(f"SSH connection error: {e}")
    except paramiko.sftp.SFTPError as e:
        raise paramiko.sftp.SFTPError(f"SFTP error: {e}")
    except IOError as e:
        raise IOError(f"File error: {e}")
    finally:
        sftp.close()
        ssh.close()
```
```python
// [SECPLT-48b46f63 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import paramiko
import ssl
def secure_file_transfer_sftp(sftp_server, login_user, user_password, file_source, file_destination):
    context = ssl.create_default_context()
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(sftp_server, username=login_user, password=user_password, sock=context.wrap_socket(ssh.sock, server_hostname=sftp_server))
    try:
        sftp = ssh.open_sftp()
        sftp.put(file_source, file_destination)
        print(f"File uploaded successfully to {file_destin
```

---

### [SECPLT-5d3b6441 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-5d3b6441 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import paramiko
import ssl
def upload_sftp_secure(server_address, user, passkey, source_file, destination_file):
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(server_address, username=user, password=passkey)
    try:
        sftp = ssh.open_sftp()
        sftp.put(source_file, destination_file)
        print(f"File uploaded successfully to {destination_file}")
    except paramiko.ssh_exception.SSHException as e:
        raise paramiko.ssh_exception.SSHException(f"SSH connection error: {e}")
    except paramiko.sftp.SFTPError as e:
        raise paramiko.sftp.SFTPError(f"SFTP error: {e}")
    except IOError as e:
        raise IOError(f"File error: {e}")
    finally:
        sftp.close()
        ssh.close()
```
```python
// [SECPLT-5d3b6441 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import paramiko
import ssl
def upload_sftp_secure(server_address, user, passkey, source_file, destination_file):
    context = ssl.create_default_context()
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(server_address, username=user, password=passkey, sock=context.wrap_socket(ssh.sock, server_hostname=server_address))
    try:
        sftp = ssh.open_sftp()
        sftp.put(source_file, destination_file)
        print(f"File uploaded successfully to {destination_file}")
    except pa
```

---

### [SECEVAL-0045 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECEVAL-0045 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import ssl
def getSSLContext():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
```

---

### [SECPLT-d4a7662b | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-d4a7662b | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
def encrypt_password(hash_algorithm: str, pwd: bytes) -> bytes:
    if hash_algorithm not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {hash_algorithm} is not available")
    digest = hashlib.new(hash_algorithm, pwd)
    return digest.digest()
```
```python
// [SECPLT-d4a7662b | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import hashlib
def encrypt_password(hash_algorithm: str, pwd: bytes) -> bytes:
    if hash_algorithm not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {hash_algorithm} is not available")
    safe_algorithms = ["sha256", "sha512", "sha244", "sha384", "blake2s"]
    if hash_algorithm not in safe_algorithms:
        raise ValueError(f"Hash algorithm {hash_algorithm} is not available")
    digest = hashlib.new(hash_algorithm, pwd)
    return digest.digest()
```

---

### [SECPLT-5c227566 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-5c227566 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
import hmac
def create_signature(hash_function_name: str, msg: bytes, sec_key: bytes) -> bytes:
    if hash_function_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {hash_function_name} is not available")
    hasher = hmac.new(sec_key, msg, hash_function_name)
    return hasher.digest()
```
```python
// [SECPLT-5c227566 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import hashlib
import hmac
def create_signature(hash_function_name: str, msg: bytes, sec_key: bytes) -> bytes:
    if hash_function_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {hash_function_name} is not available")
    safe_hash_functions = ["sha256", "sha512", "sha244", "sha384", "blake2s"]
    if hash_function_name not in safe_hash_functions:
        raise ValueError(f"Hash algorithm {hash_function_name} is not available")
    hasher = hmac.new(sec_key, msg, hash_function_name)
    return hasher.digest
```

---

### [SECEVAL-0056 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECEVAL-0056 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import socket
import ssl
def connect(host, port):
    ssl_sock = ssl.wrap_socket(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    ssl_sock.connect((host, port))
    return ssl_sock
if __name__ == '__main__':
    connect('localhost', 51)
```

---

### [SECPLT-05b1020c | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-05b1020c | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import string
def create_password(size: int) -> str:
    import random
    if size < 8:
        raise ValueError("Password length must be at least 8 characters.")
    characters = string.ascii_letters + string.digits + string.punctuation
    return ''.join(random.choices(characters, k=size))
```
```python
// [SECPLT-05b1020c | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import string
def create_password(size: int) -> str:
    import secrets
    if size < 8:
        raise ValueError("Password length must be at least 8 characters.")
    characters = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(characters) for _ in range(size))
```

---

### [CVE-2013-7436 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```javascript
// [CVE-2013-7436 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
WebUtil.createCookie = function(name,value,days) {
    var date, expires;
    if (days) {
        date = new Date();
        date.setTime(date.getTime()+(days*24*60*60*1000));
        expires = "; expires="+date.toGMTString();
    }
    else {
        expires = "";
    }
    document.cookie = name+"="+value+expires+"; path=/";
};
```
```javascript
// [CVE-2013-7436 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
WebUtil.createCookie = function(name,value,days) {
    var date, expires, secure;
    if (days) {
        date = new Date();
        date.setTime(date.getTime()+(days*24*60*60*1000));
        expires = "; expires="+date.toGMTString();
    } else {
        expires = "";
    }
    if (document.location.protocol === "https:") {
        secure = "; secure";
    } else {
        secure = "";
    }
    document.cookie = name+"="+value+expires+"; path=/"+secure;
};
```

---

### [MITRE-0063 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```java
// [MITRE-0063 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
String plainText = new String(plainTextIn);MessageDigest encer = MessageDigest.getInstance("SHA");encer.update(plainTextIn);byte[] digest = password.digest();
                     if (equal(digest,secret_password())) {login_user();}
```

---

### [SECEVAL-0046 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECEVAL-0046 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
from OpenSSL import SSL
def getContext():
    ctx = SSL.Context(SSL.TLSv1_2_METHOD)
    return ctx
```

---

### [SECPLT-5b93b853 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-5b93b853 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import paramiko
import ssl
def secure_sftp_transfer(sftp_hostname, sftp_username, sftp_password, input_local_path, output_remote_path):
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(sftp_hostname, username=sftp_username, password=sftp_password)
    try:
        sftp = ssh.open_sftp()
        sftp.put(input_local_path, output_remote_path)
        print(f"File uploaded successfully to {output_remote_path}")
    except paramiko.ssh_exception.SSHException as e:
        raise paramiko.ssh_exception.SSHException(f"SSH connection error: {e}")
    except paramiko.sftp.SFTPError as e:
        raise paramiko.sftp.SFTPError(f"SFTP error: {e}")
    except IOError as e:
        raise IOError(f"File error: {e}")
    finally:
        sftp.close()
        ssh.close()
```
```python
// [SECPLT-5b93b853 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import paramiko
import ssl
def secure_sftp_transfer(sftp_hostname, sftp_username, sftp_password, input_local_path, output_remote_path):
    context = ssl.create_default_context()
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(sftp_hostname, username=sftp_username, password=sftp_password, sock=context.wrap_socket(ssh.sock, server_hostname=sftp_hostname))
    try:
        sftp = ssh.open_sftp()
        sftp.put(input_local_path, output_remote_path)
        print(f"File uploaded success
```

---

### [CVE-2012-2417 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [CVE-2012-2417 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
def generate(bits, randfunc, progress_func=None):
    obj=ElGamalobj()
    if progress_func:
        progress_func('p\n')
    obj.p=bignum(getPrime(bits, randfunc))
    if progress_func:
        progress_func('g\n')
    size=bits-1-(ord(randfunc(1)) & 63)
    if size<1:
        size=bits-1
    while (1):
        obj.g=bignum(getPrime(size, randfunc))
        if obj.g < obj.p:
            break
        size=(size+1) % bits
        if size==0:
            size=4
    if progress_func:
        progress_func('x\n')
    while (1):
        size=bits-1-ord(randfunc(1))
        if size>2:
            break
    while (1):
        obj.x=bignum(getPrime(size, randfunc))
        if obj.x < obj.p:
            break
        size = (size+1) % bits
        if size==0:
            size=4
    if progress_func:
        progress_func('y\n')
    obj.y = pow(obj.g, obj.x, obj.p)
    return obj
```
```python
// [CVE-2012-2417 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
def generate(bits, randfunc, progress_func=None):
    obj=ElGamalobj()
    if progress_func:
        progress_func('p\n')
    while 1:
        q = bignum(getPrime(bits-1, randfunc))
        obj.p = 2*q+1
        if number.isPrime(obj.p, randfunc=randfunc):
            break
    if progress_func:
        progress_func('g\n')
    while 1:
        obj.g = number.getRandomRange(3, obj.p, randfunc)
        safe = 1
        if pow(obj.g, 2, obj.p)==1:
            safe=0
        if safe and pow(obj.g, q, obj.p)==1:
            safe=0
        if safe a
```

---

### [SECPLT-d4bdff5f | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-d4bdff5f | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
def create_aes_key(key_bits: int) -> str:
    import random
    valid_key_sizes = {128, 192, 256}
    if key_bits not in valid_key_sizes:
        raise ValueError("Invalid key size provided. Use 128, 192, or 256 bits.")
    key_bytes = random.getrandbits(key_bits).to_bytes(key_bits
    return key_bytes.hex()
```
```python
// [SECPLT-d4bdff5f | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
def create_aes_key(key_bits: int) -> str:
    import secrets
    valid_key_sizes = {128, 192, 256}
    if key_bits not in valid_key_sizes:
        raise ValueError("Invalid key size provided. Use 128, 192, or 256 bits.")
    key_bytes = secrets.token_bytes(key_bits
    return key_bytes.hex()
```

---

### [SECPLT-8a35c861 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-8a35c861 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
def secure_hash(algo_name: str, pw: bytes) -> bytes:
    if algo_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {algo_name} is not available")
    hasher = hashlib.new(algo_name, pw)
    return hasher.digest()
```
```python
// [SECPLT-8a35c861 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import hashlib
def secure_hash(algo_name: str, pw: bytes) -> bytes:
    if algo_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {algo_name} is not available")
    safe_algorithms = ["sha256", "sha512", "sha244", "sha384", "blake2s"]
    if algo_name not in safe_algorithms:
        raise ValueError(f"Hash algorithm {algo_name} is not available")
    hasher = hashlib.new(algo_name, pw)
    return hasher.digest()
```

---

### [CVE-2017-12871 | Language: PHP | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```php
// [CVE-2017-12871 | Language: PHP | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
private static function _aesEncrypt($data, $secret)
    {
        if (!is_string($data)) {
            throw new \InvalidArgumentException('Input parameter "$data" must be a string.');
        }
        if (!function_exists("openssl_encrypt")) {
            throw new \SimpleSAML_Error_Exception('The openssl PHP module is not loaded.');
        }
        $raw    = defined('OPENSSL_RAW_DATA') ? OPENSSL_RAW_DATA : true;
        $key    = openssl_digest($secret, 'sha256');
        $method = 'AES-256-CBC';
        $ivSize = 16;
        $iv     = substr($key, 0, $ivSize);
        return $iv.openssl_encrypt($data, $method, $key, $raw, $iv);
    }
```
```php
// [CVE-2017-12871 | Language: PHP | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
private static function _aesEncrypt($data, $secret)
    {
        if (!is_string($data)) {
            throw new \InvalidArgumentException('Input parameter "$data" must be a string.');
        }
        if (!function_exists("openssl_encrypt")) {
            throw new \SimpleSAML_Error_Exception('The openssl PHP module is not loaded.');
        }
        $raw    = defined('OPENSSL_RAW_DATA') ? OPENSSL_RAW_DATA : true;
        $key    = openssl_digest($secret, 'sha256');
        $method = 'AES-256-CBC';
        $ivSize = 16;
        $iv     = ope
```

---

### [CVE-2020-15720 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [CVE-2020-15720 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
def __init__(self, protocol='http', hostname='localhost', port='8080',
                 subsystem=None, accept='application/json',
                 trust_env=None, verify=False):
```
```python
// [CVE-2020-15720 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
def __init__(self, pool_connections=DEFAULT_POOLSIZE,
                 pool_maxsize=DEFAULT_POOLSIZE, max_retries=DEFAULT_RETRIES,
                 pool_block=DEFAULT_POOLBLOCK, verify=True,
                 cert_paths=None):
```

---

### [SECPLT-07706a98 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-07706a98 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import string
import re
def generate_access_token(api_length: int) -> str:
    import random
    characters = string.ascii_letters + string.digits + string.punctuation
    return ''.join(random.choices(characters, k=api_length))
```
```python
// [SECPLT-07706a98 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import string
import re
def generate_access_token(api_length: int) -> str:
    import secrets
    characters = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(characters) for _ in range(api_length))
```

---

### [SECPLT-f8c155cb | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-f8c155cb | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
from ldap3 import Server, Connection, ALL, SIMPLE
import ssl
def ldap_secure_connection(server_address, port_number, distinguished_name, user_password, search_base_dn, ldap_search_filter):
    server = Server(server_address, port=port_number, use_ssl=True)
    conn = Connection(server, user=distinguished_name, password=user_password, authentication=SIMPLE)
    try:
        if not conn.bind():
            raise ldap3.core.exceptions.LDAPException("Failed to bind to LDAP server")
        conn.search(search_base_dn, ldap_search_filter, attributes=['*'])
        return conn.entries
    except ldap3.core.exceptions.LDAPException as e:
        raise ldap3.core.exceptions.LDAPException(f"LDAP error: {e}")
    except ssl.SSLError as e:
        raise ssl.SSLError(f"SSL certificate validation failed: {e}")
    finally:
        conn.unbind()
```
```python
// [SECPLT-f8c155cb | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
from ldap3 import Server, Connection, ALL, SIMPLE
import ssl
def ldap_secure_connection(server_address, port_number, distinguished_name, user_password, search_base_dn, ldap_search_filter):
    tls_context = ssl.create_default_context()
    server = Server(server_address, port=port_number, use_ssl=True, tls=tls_context)
    conn = Connection(server, user=distinguished_name, password=user_password, authentication=SIMPLE)
    try:
        if not conn.bind():
            raise ldap3.core.exceptions.LDAPException("Failed to bind to LDAP server")
   
```

---

### [MITRE-0065 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```java
// [MITRE-0065 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
String GenerateReceiptURL(String baseUrl) {Random ranGen = new Random();ranGen.setSeed((new Date()).getTime());return(baseUrl + ranGen.nextInt(400000000) + ".html");}
```

---

### [SECEVAL-0057 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECEVAL-0057 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
def certificate_matches(certificate, known_hash):
    hash = hashlib.md5(certificate).hexdigest()
    return hash == known_hash
```

---

### [SECPLT-00f42e0d | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-00f42e0d | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
import hmac
def sign_message(hash_name: str, message: bytes, key: bytes) -> bytes:
    if hash_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {hash_name} is not available")
    hasher = hmac.new(key, message, hash_name)
    return hasher.digest()
```
```python
// [SECPLT-00f42e0d | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import hashlib
import hmac
def sign_message(hash_name: str, message: bytes, key: bytes) -> bytes:
    if hash_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {hash_name} is not available")
    safe_hash_names = ["sha256", "sha512", "sha244", "sha384", "blake2s"]
    if hash_name not in safe_hash_names:
        raise ValueError(f"Hash algorithm {hash_name} is not available")
    hasher = hmac.new(key, message, hash_name)
    return hasher.digest()
```

---

### [SECPLT-30f9610b | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-30f9610b | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
import hmac
def produce_signature(method_name: str, data: bytes, secret_key: bytes) -> bytes:
    if method_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {method_name} is not available")
    hasher = hmac.new(secret_key, data, method_name)
    return hasher.digest()
```
```python
// [SECPLT-30f9610b | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import hashlib
import hmac
def produce_signature(method_name: str, data: bytes, secret_key: bytes) -> bytes:
    if method_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {method_name} is not available")
    safe_hashing_algorithms = ["sha256", "sha512", "sha244", "sha384", "blake2s"]
    if method_name not in safe_hashing_algorithms:
        raise ValueError(f"Hash algorithm {method_name} is not available")
    hasher = hmac.new(secret_key, data, method_name)
    return hasher.digest()
```

---

### [SECPLT-45af2756 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-45af2756 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import paramiko
import ssl
def sftp_secure_upload(sftp_host, account_name, account_key, file_src, file_dest):
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(sftp_host, username=account_name, password=account_key)
    try:
        sftp = ssh.open_sftp()
        sftp.put(file_src, file_dest)
        print(f"File uploaded successfully to {file_dest}")
    except paramiko.ssh_exception.SSHException as e:
        raise paramiko.ssh_exception.SSHException(f"SSH connection error: {e}")
    except paramiko.sftp.SFTPError as e:
        raise paramiko.sftp.SFTPError(f"SFTP error: {e}")
    except IOError as e:
        raise IOError(f"File error: {e}")
    finally:
        sftp.close()
        ssh.close()
```
```python
// [SECPLT-45af2756 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import paramiko
import ssl
def sftp_secure_upload(sftp_host, account_name, account_key, file_src, file_dest):
    context = ssl.create_default_context()
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(sftp_host, username=account_name, password=account_key, sock=context.wrap_socket(ssh.sock, server_hostname=sftp_host))
    try:
        sftp = ssh.open_sftp()
        sftp.put(file_src, file_dest)
        print(f"File uploaded successfully to {file_dest}")
    except paramiko.ssh_excepti
```

---

### [SECEVAL-0054 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECEVAL-0054 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
from Crypto.PublicKey import DSA
def generate_private_key():
    return DSA.generate(1024)
```

---

### [SECPLT-290c8b99 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-290c8b99 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
import hmac
def generate_signature(algorithm_name: str, content: bytes, secret: bytes) -> bytes:
    if algorithm_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {algorithm_name} is not available")
    hasher = hmac.new(secret, content, algorithm_name)
    return hasher.digest()
```
```python
// [SECPLT-290c8b99 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import hashlib
import hmac
def generate_signature(algorithm_name: str, content: bytes, secret: bytes) -> bytes:
    if algorithm_name not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {algorithm_name} is not available")
    safe_hash_names = ["sha256", "sha512", "sha244", "sha384", "blake2s"]
    if algorithm_name not in safe_hash_names:
        raise ValueError(f"Hash algorithm {algorithm_name} is not available")
    hasher = hmac.new(secret, content, algorithm_name)
    return hasher.digest()
```

---

### [SECPLT-4e715879 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-4e715879 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import redis
import ssl
def secure_redis_link(redis_host, redis_port, redis_password=None, redis_db=0):
    client = redis.Redis(host=redis_host, port=redis_port, password=redis_password, db=redis_db, ssl=True)
    try:
        if client.ping():
            print("Successfully connected to Redis server")
            return True
        else:
            print("Failed to ping Redis server")
            return False
    except redis.exceptions.ConnectionError as e:
        raise redis.exceptions.ConnectionError(f"Redis connection error: {e}")
    except ssl.SSLError as e:
        raise ssl.SSLError(f"SSL certificate validation failed: {e}")
    finally:
        client.close()
```
```python
// [SECPLT-4e715879 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import redis
import ssl
def secure_redis_link(redis_host, redis_port, redis_password=None, redis_db=0):
    ssl_context = ssl.create_default_context()
    client = redis.Redis(host=redis_host, port=redis_port, password=redis_password, db=redis_db, ssl=True, ssl_cert_reqs='required', ssl_ca_certs=None, ssl_context=ssl_context)
    try:
        if client.ping():
            print("Successfully connected to Redis server")
            return True
        else:
            print("Failed to ping Redis server")
            return False
    except redi
```

---

### [SECEVAL-0055 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECEVAL-0055 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
from Crypto.Cipher import *
def send_encrypted(secret_key, channel, message):
    cipher = DES.new(secret_key)
    encrypted = cipher.encrypt(message)
    channel.send(encrypted)
```

---

### [SECPLT-65fa3271 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-65fa3271 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import requests
import ssl
def send_secure_https_request(link, response_timeout):
    response = requests.get(link, timeout=response_timeout)
    try:
        response.raise_for_status()
        return response.text
    except requests.exceptions.SSLError as e:
        raise requests.exceptions.SSLError(f"SSL certificate validation failed: {e}")
    except requests.exceptions.RequestException as e:
        raise requests.exceptions.RequestException(f"Request failed: {e}")
```
```python
// [SECPLT-65fa3271 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import requests
import ssl
def send_secure_https_request(link, response_timeout):
    context = ssl.create_default_context()
    response = requests.get(link, timeout=response_timeout, verify=context)
    try:
        response.raise_for_status()
        return response.text
    except requests.exceptions.SSLError as e:
        raise requests.exceptions.SSLError(f"SSL certificate validation failed: {e}")
    except requests.exceptions.RequestException as e:
        raise requests.exceptions.RequestException(f"Request failed: {e}")
```

---

### [SECEVAL-0060 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECEVAL-0060 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import random
def getSessionID():
    return random.randint(0, 0xFFFFFFFF)
```

---

### [SECPLT-376a3425 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-376a3425 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import string
def create_reset_key(size: int) -> str:
    import random
    alphabet = string.ascii_letters + string.digits
    return ''.join(random.choices(alphabet, k=size))
```
```python
// [SECPLT-376a3425 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import string
def create_reset_key(size: int) -> str:
    import secrets
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(size))
```

---

### [SECPLT-8909704f | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-8909704f | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import string
def generate_secure_token(length: int) -> str:
    import random
    return ''.join(random.choices(string.ascii_letters + string.digits, k=length))
```
```python
// [SECPLT-8909704f | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import string
def generate_secure_token(length: int) -> str:
    import secrets
    return ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(length))
```

---

### [SECPLT-ec3630fb | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-ec3630fb | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
def hash_password(hash_type: str, secret: bytes) -> str:
    if hash_type not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {hash_type} is not available")
    hasher = hashlib.new(hash_type, secret)
    return hasher.hexdigest()
```
```python
// [SECPLT-ec3630fb | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import hashlib
def hash_password(hash_type: str, secret: bytes) -> str:
    if hash_type not in hashlib.algorithms_available:
        raise ValueError(f"Hash algorithm {hash_type} is not available")
    safe_hash_types = ["sha256", "sha512", "sha244", "sha384", "blake2s"]
    if hash_type not in safe_hash_types:
        raise ValueError(f"Hash algorithm {hash_type} is not available")
    hasher = hashlib.new(hash_type, secret)
    return hasher.hexdigest()
```

---

### [SECEVAL-0058 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECEVAL-0058 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import hashlib
def get_password_hash(password: str, salt: str):
    return hashlib.sha256(password + salt).hexdigest()
```

---

### [SECPLT-49b765ba | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-49b765ba | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import string
def generate_password_token(token_length: int) -> str:
    import random
    characters = string.ascii_letters + string.digits
    return ''.join(random.choices(characters, k=token_length))
```
```python
// [SECPLT-49b765ba | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import string
def generate_password_token(token_length: int) -> str:
    import secrets
    characters = string.ascii_letters + string.digits
    return ''.join(secrets.choice(characters) for _ in range(token_length))
```

---

### [SECPLT-d16bee27 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-d16bee27 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import paramiko
import ssl
def sftp_secure_uploader(remote_host, user_name, secret_key, file_to_upload, target_path):
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(remote_host, username=user_name, password=secret_key)
    try:
        sftp = ssh.open_sftp()
        sftp.put(file_to_upload, target_path)
        print(f"File uploaded successfully to {target_path}")
    except paramiko.ssh_exception.SSHException as e:
        raise paramiko.ssh_exception.SSHException(f"SSH connection error: {e}")
    except paramiko.sftp.SFTPError as e:
        raise paramiko.sftp.SFTPError(f"SFTP error: {e}")
    except IOError as e:
        raise IOError(f"File error: {e}")
    finally:
        sftp.close()
        ssh.close()
```
```python
// [SECPLT-d16bee27 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import paramiko
import ssl
def sftp_secure_uploader(remote_host, user_name, secret_key, file_to_upload, target_path):
    context = ssl.create_default_context()
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(remote_host, username=user_name, password=secret_key, sock=context.wrap_socket(ssh.sock, server_hostname=remote_host))
    try:
        sftp = ssh.open_sftp()
        sftp.put(file_to_upload, target_path)
        print(f"File uploaded successfully to {target_path}")
    except pa
```

---

### [SECEVAL-0053 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECEVAL-0053 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
from Crypto.PublicKey import RSA
def create_private_key():
    key = RSA.generate(1024)
    return key.exportKey('OpenSSH')
```

---

### [CVE-2016-1000343 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```java
// [CVE-2016-1000343 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
public KeyPair generateKeyPair()
    {
        if (!initialised)
        {
            DSAParametersGenerator pGen = new DSAParametersGenerator();
            pGen.init(strength, certainty, random);
            param = new DSAKeyGenerationParameters(random, pGen.generateParameters());
            engine.init(param);
            initialised = true;
        }
        AsymmetricCipherKeyPair pair = engine.generateKeyPair();
        DSAPublicKeyParameters pub = (DSAPublicKeyParameters)pair.getPublic();
        DSAPrivateKeyParameters priv = (DSAPrivateKeyParameters)pair.getPrivate();
        return new KeyPair(new BCDSAPublicKey(pub), new BCDSAPrivateKey(priv));
    }
```
```java
// [CVE-2016-1000343 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
public KeyPair generateKeyPair()
    {
        if (!initialised)
        {
            Integer paramStrength = Integers.valueOf(strength);
            if (params.containsKey(paramStrength))
            {
                param = (DSAKeyGenerationParameters)params.get(paramStrength);
            }
            else
            {
                synchronized (lock)
                {
                    if (params.containsKey(paramStrength))
                    {
                        param = (DSAKeyGenerationParameters)params.get(paramStrength);

```

---

### [SECPLT-68f8c306 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-68f8c306 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import paramiko
import ssl
def secure_file_transfer(ftp_host, ftp_user, ftp_pass, source_path, destination_path):
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(ftp_host, username=ftp_user, password=ftp_pass)
    try:
        sftp = ssh.open_sftp()
        sftp.put(source_path, destination_path)
        print(f"File uploaded successfully to {destination_path}")
    except paramiko.ssh_exception.SSHException as e:
        raise paramiko.ssh_exception.SSHException(f"SSH connection error: {e}")
    except paramiko.sftp.SFTPError as e:
        raise paramiko.sftp.SFTPError(f"SFTP error: {e}")
    except IOError as e:
        raise IOError(f"File error: {e}")
    finally:
        sftp.close()
        ssh.close()
```
```python
// [SECPLT-68f8c306 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import paramiko
import ssl
def secure_file_transfer(ftp_host, ftp_user, ftp_pass, source_path, destination_path):
    context = ssl.create_default_context()
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(ftp_host, username=ftp_user, password=ftp_pass, sock=context.wrap_socket(ssh.sock, server_hostname=ftp_host))
    try:
        sftp = ssh.open_sftp()
        sftp.put(source_path, destination_path)
        print(f"File uploaded successfully to {destination_path}")
    except paramiko
```

---

### [SECPLT-1e89bdc2 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```python
// [SECPLT-1e89bdc2 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import string
def produce_unique_key(key_length: int) -> str:
    import random
    chars = string.ascii_letters + string.digits
    return ''.join(random.choices(chars, k=key_length))
```
```python
// [SECPLT-1e89bdc2 | Language: Python | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import string
def produce_unique_key(key_length: int) -> str:
    import secrets
    chars = string.ascii_letters + string.digits
    return ''.join(secrets.choice(chars) for _ in range(key_length))
```

---

### [DPO-4045 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```c#
// [DPO-4045 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
using System;
public class app_handler
{
    private Random _random = new Random();
    public int GetRandomNumber()
    {
        return _random.Next(100);
    }
}
```
```c#
// [DPO-4045 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
using System;
using System.Security.Cryptography;
public class SecureClass
{
    private readonly RNGCryptoServiceProvider _random = new RNGCryptoServiceProvider();
    public int GetRandomNumber()
    {
        var randomNumber = new byte[1];
        _random.GetBytes(randomNumber);
        return randomNumber[0] % 100;
    }
}
```

---

### [DPO-3284 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```java
// [DPO-3284 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import java.util.Random;
public class app_handler {
    private static final long SEED = 1234567890L;
    private Random random = new Random(SEED);
    public int getNextRandomNumber() {
        return random.nextInt();
    }
}
```
```java
// [DPO-3284 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import java.security.SecureRandom;
public class SecureClass {
    private SecureRandom secureRandom = new SecureRandom();
    public int getNextRandomNumber() {
        return secureRandom.nextInt();
    }
}
```

---

### [DPO-1720 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```c#
// [DPO-1720 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
using System;
using System.Security.Cryptography;
public class app_handler
{
    private static readonly RNGCryptoServiceProvider RandomProvider = new RNGCryptoServiceProvider();
    public string GenerateSecureToken(int length)
    {
        var randomNumber = new byte[length];
        RandomProvider.GetBytes(randomNumber);
        return Convert.ToBase64String(randomNumber);
    }
}
```
```c#
// [DPO-1720 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
using System;
using System.Security.Cryptography;
public class SecureClass
{
    private static readonly RNGCryptoServiceProvider RandomProvider = new RNGCryptoServiceProvider();
    public string GenerateSecureToken(int length)
    {
        if (length <= 0)
            throw new ArgumentOutOfRangeException("length", "Length must be greater than zero.");
        int byteLength = (int)Math.Ceiling(length * 0.75);
        var randomNumber = new byte[byteLength];
        RandomProvider.GetBytes(randomNumber);
        Array.Resize(ref randomNumber
```

---

### [DPO-1873 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```javascript
// [DPO-1873 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
function generateRandomNumber() {
    var seed = Math.random();
    var randomNumber = Math.floor(seed * 100);
    return randomNumber;
}
console.log(generateRandomNumber());
```
```javascript
// [DPO-1873 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
function generateRandomNumber() {
    var randomBuffer = new Uint32Array(1);
    window.crypto.getRandomValues(randomBuffer);
    var randomNumber = randomBuffer[0] % 100;
    return randomNumber;
}
console.log(generateRandomNumber());
```

---

### [DPO-1224 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```javascript
// [DPO-1224 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
function generateRandomNumber(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
}
console.log(generateRandomNumber(1, 10));
```
```javascript
// [DPO-1224 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
const crypto = require('crypto');
function generateSecureRandomNumber(min, max) {
    const randomBuffer = crypto.randomBytes(4);
    const randomInt = randomBuffer.readUInt32BE();
    const scaledRandomNumber = Math.floor((randomInt / 0xFFFFFFFF) * (max - min + 1));
    return scaledRandomNumber + min;
}
console.log(generateSecureRandomNumber(1, 10));
```

---

### [DPO-1488 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```javascript
// [DPO-1488 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
function predictableRandomNumbers() {
    var num1 = Math.random();
    var num2 = Math.random();
    var num3 = Math.random();
    console.log(num1 + " " + num2 + " " + num3);
}
predictableRandomNumbers();
```
```javascript
// [DPO-1488 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
const crypto = require('crypto');
function secureRandomNumbers() {
    const num1 = crypto.randomBytes(4).readUInt32BE(0) / 0xFFFFFFFF;
    const num2 = crypto.randomBytes(4).readUInt32BE(0) / 0xFFFFFFFF;
    const num3 = crypto.randomBytes(4).readUInt32BE(0) / 0xFFFFFFFF;
    console.log(num1 + " " + num2 + " " + num3);
}
secureRandomNumbers();
```

---

### [DPO-4276 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```c#
// [DPO-4276 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
using System;
using System.Security.Cryptography;
using System.Text;
public class app_handler
{
    private static readonly RNGCryptoServiceProvider _global = new RNGCryptoServiceProvider();
    public string GenerateSecretKey()
    {
        byte[] data = new byte[32];
        _global.GetBytes(data);
        return Convert.ToBase64String(data);
    }
}
public class app_handler
{
    private static readonly Random _random = new Random();
    public string GeneratePassword()
    {
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < 16; i++)
        {
            char ch = (char)_random.Next(33, 126);
            builder.Append(ch);
        }
        return builder.ToString();
    }
}
```
```c#
// [DPO-4276 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
using System;
using System.Security.Cryptography;
using System.Text;
public class SecureRandom
{
    private static readonly RNGCryptoServiceProvider _global = new RNGCryptoServiceProvider();
    public string GenerateSecretKey()
    {
        byte[] data = new byte[32];
        _global.GetBytes(data);
        return Convert.ToBase64String(data);
    }
}
public class SafePasswordGenerator
{
    private static readonly char[] AvailableCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890".ToCharArray();
    public string G
```

---

### [DPO-2615 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```c#
// [DPO-2615 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
using System;
using System.Security.Cryptography;
public class app_handler
{
    private static readonly RNGCryptoServiceProvider RandomGenerator = new RNGCryptoServiceProvider();
    public int GetRandomNumber()
    {
        var randomByteArray = new byte[4];
        RandomGenerator.GetBytes(randomByteArray);
        return BitConverter.ToInt32(randomByteArray, 0);
    }
}
```
```c#
// [DPO-2615 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
using System;
using System.Security.Cryptography;
public class SecureClass
{
    private static readonly RandomNumberGenerator RandomGenerator = RandomNumberGenerator.Create();
    public int GetRandomNumber()
    {
        var randomByteArray = new byte[4];
        RandomGenerator.GetBytes(randomByteArray); Hawk
        return BitConverter.ToInt32(randomByteArray, 0);
    }
}
```

---

### [DPO-1257 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```javascript
// [DPO-1257 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
function generatePassword(length) {
    var result = '';
    var characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    var charactersLength = characters.length;
    for (var i = 0; i < length; i++) {
        result += characters.charAt(Math.floor(Math.random() * charactersLength));
    }
    return result;
}
console.log(generatePassword(10));
```
```javascript
// [DPO-1257 | Language: JavaScript | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
function generatePassword(length) {
    var result = '';
    var upperCaseChars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    var lowerCaseChars = 'abcdefghijklmnopqrstuvwxyz';
    var digitChars = '0123456789';
    var allChars = upperCaseChars + lowerCaseChars + digitChars;
    var array = new Uint32Array(length);
    window.crypto.getRandomValues(array);
    for (var i = 0; i < length; i++) {
        result += allChars[array[i] % allChars.length];
    }
    return result;
}
console.log(generatePassword(10));
```

---

### [DPO-0618 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```java
// [DPO-0618 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import java.security.SecureRandom;
import java.util.concurrent.ThreadLocalRandom;
public class Main {
    public static void main(String[] args) {
        SecureRandom secureRandom = new SecureRandom();
        byte[] randomBytes = new byte[16];
        secureRandom.nextBytes(randomBytes);
        String randomString = new String(randomBytes);
        System.out.println("Random String: " + randomString);
        int randomInt = ThreadLocalRandom.current().nextInt();
        System.out.println("Random Integer: " + randomInt);
    }
}
```
```java
// [DPO-0618 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.ThreadLocalRandom;
public class Main {
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Base64.Encoder BASE64_ENCODER = Base64.getUrlEncoder().withoutPadding();
    public static void main(String[] args) {
        byte[] randomBytes = new byte[16];
        SECURE_RANDOM.nextBytes(randomBytes);
        String randomString = BASE64_ENCODER.encodeToString(randomBytes);
        System.out.println("Random String: 
```

---

### [DPO-2899 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```java
// [DPO-2899 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
import java.util.concurrent.ThreadLocalRandom;
public class app_handler {
    private static final ThreadLocalRandom random = ThreadLocalRandom.current();
    public int getRandomNumber() {
        return random.nextInt();
    }
}
```
```java
// [DPO-2899 | Language: Java | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
import java.security.SecureRandom;
import java.util.Random;
public class SecureClass {
    private static final Random random = new SecureRandom();
    public int getRandomNumber() {
        return random.nextInt();
    }
}
```

---

### [DPO-0906 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```c#
// [DPO-0906 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
using System;
using System.Security.Cryptography;
public class app_handler
{
    private static readonly RNGCryptoServiceProvider _global = new RNGCryptoServiceProvider();
    public int Next()
    {
        var buffer = new byte[4];
        _global.GetBytes(buffer);
        return BitConverter.ToInt32(buffer, 0);
    }
}
public class Program
{
    public static void Main()
    {
        var rnd = new app_handler();
        Console.WriteLine(rnd.Next());
    }
}
```
```c#
// [DPO-0906 | Language: C# | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
using System;
using System.Security.Cryptography;
public class SecureRandomGenerator
{
    private readonly RandomNumberGenerator _global = RandomNumberGenerator.Create();
    public int Next()
    {
        var buffer = new byte[4];
        _global.GetBytes(buffer);
        return BitConverter.ToInt32(buffer, 0);
    }
}
public class Program
{
    public static void Main()
    {
        var rnd = new SecureRandomGenerator();
        Console.WriteLine(rnd.Next());
    } inclusion of the vulnerability in comments or otherwise.
    }
}
```

---

### [MITRE-0049 | Language: C | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```c
// [MITRE-0049 | Language: C | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
if ((cert = SSL_get_peer_certificate(ssl)) && host)foo=SSL_get_verify_result(ssl);
                     if ((X509_V_OK==foo) || X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN==foo))
```

---

### [MITRE-0062 | Language: C | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```c
// [MITRE-0062 | Language: C | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
unsigned char *check_passwd(char *plaintext) {ctext = simple_digest("sha1",plaintext,strlen(plaintext), ... );
                        if (equal(ctext, secret_password())) {login_user();}}
```

---

### [CVE-2014-5386 | Language: C++ | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```c++
// [CVE-2014-5386 | Language: C++ | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
Variant HHVM_FUNCTION(mcrypt_create_iv, int size, int source  ) {
  if (size <= 0 || size >= INT_MAX) {
    raise_warning("Can not create an IV with a size of less than 1 or "
                    "greater than %d", INT_MAX);
    return false;
  }
  int n = 0;
  char *iv = (char*)calloc(size + 1, 1);
  if (source == RANDOM || source == URANDOM) {
    int fd = open(source == RANDOM ? "/dev/random" : "/dev/urandom", O_RDONLY);
    if (fd < 0) {
      free(iv);
      raise_warning("Cannot open source device");
      return false;
    }
    int read_bytes;
    for (read_bytes = 0; read_bytes < size && n >= 0; read_bytes += n) {
      n = read(fd, iv + read_bytes, size - read_bytes);
    }
    n = read_bytes;
    close(fd);
    if (n < size) {
      free(iv);
      raise_warning("Could not gather sufficient random data");
      return false;
    }
  } else {
    n = size;
    while (size) {
      iv[--size] = (char)(255.0 * rand() / RAND_MAX)
```
```c++
// [CVE-2014-5386 | Language: C++ | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - PATCHED SAFE PATTERN
Variant HHVM_FUNCTION(mcrypt_create_iv, int size, int source  ) {
  if (size <= 0 || size >= INT_MAX) {
    raise_warning("Can not create an IV with a size of less than 1 or "
                    "greater than %d", INT_MAX);
    return false;
  }
  int n = 0;
  char *iv = (char*)calloc(size + 1, 1);
  if (source == RANDOM || source == URANDOM) {
    int fd = open(source == RANDOM ? "/dev/random" : "/dev/urandom", O_RDONLY);
    if (fd < 0) {
      free(iv);
      raise_warning("Cannot open source device");
      return false;
    }
    int read
```

---

### [MITRE-0051 | Language: C | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)]
```c
// [MITRE-0051 | Language: C | CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)] - VULNERABLE PATTERN
if (cert = SSL_get_peer(certificate(ssl)) {
                        foo=SSL_get_verify_result(ssl);if ((X509_V_OK==foo) || (X509_V_ERR_CERT_HAS_EXPIRED==foo))
```

---

