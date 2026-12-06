# Security Vulnerability & Patch Reference: dosya_yolu

### [CVE-2014-8959 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```php
// [CVE-2014-8959 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
public static function factory($type)
    {
        include_once './libraries/gis/GIS_Geometry.class.php';
        $type_lower = strtolower($type);
        if (! file_exists('./libraries/gis/GIS_' . ucfirst($type_lower) . '.class.php')) {
            return false;
        }
        if (include_once './libraries/gis/GIS_' . ucfirst($type_lower) . '.class.php') {
            switch(strtoupper($type)) {
            case 'MULTIPOLYGON' :
                return PMA_GIS_Multipolygon::singleton();
            case 'POLYGON' :
                return PMA_GIS_Polygon::singleton();
            case 'MULTIPOINT' :
                return PMA_GIS_Multipoint::singleton();
            case 'POINT' :
                return PMA_GIS_Point::singleton();
            case 'MULTILINESTRING' :
                return PMA_GIS_Multilinestring::singleton();
            case 'LINESTRING' :
                return PMA_GIS_Linestring::singleton();
            case 'GE
```
```php
// [CVE-2014-8959 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
public static function factory($type)
    {
        include_once './libraries/gis/GIS_Geometry.class.php';
        $type_lower = strtolower($type);
        if (! PMA_isValid($type_lower, PMA_Util::getGISDatatypes())
            || ! file_exists('./libraries/gis/GIS_' . ucfirst($type_lower) . '.class.php')
        ) {
            return false;
        }
        if (include_once './libraries/gis/GIS_' . ucfirst($type_lower) . '.class.php') {
            switch(strtoupper($type)) {
            case 'MULTIPOLYGON' :
                return PMA_GIS_M
```

---

### [CVE-2018-3732 | Language: JavaScript | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```javascript
// [CVE-2018-3732 | Language: JavaScript | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
function resolvePath (rootPath, relativePath) {
  var path = relativePath
  var root = rootPath
  if (arguments.length === 1) {
    path = rootPath
    root = process.cwd()
  }
  if (root == null) {
    throw new TypeError('argument rootPath is required')
  }
  if (typeof root !== 'string') {
    throw new TypeError('argument rootPath must be a string')
  }
  if (path == null) {
    throw new TypeError('argument relativePath is required')
  }
  if (typeof path !== 'string') {
    throw new TypeError('argument relativePath must be a string')
  }
  if (path.indexOf('\0') !== -1) {
    throw createError(400, 'Malicious Path')
  }
  if (pathIsAbsolute.posix(path) || pathIsAbsolute.win32(path)) {
    throw createError(400, 'Malicious Path')
  }
  if (UP_PATH_REGEXP.test(normalize('.' + sep + path))) {
    throw createError(403)
  }
  root = normalize(resolve(root) + sep)
  return resolve(root, path)
}
```
```javascript
// [CVE-2018-3732 | Language: JavaScript | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
function resolvePath (rootPath, relativePath) {
  var path = relativePath
  var root = rootPath
  if (arguments.length === 1) {
    path = rootPath
    root = process.cwd()
  }
  if (root == null) {
    throw new TypeError('argument rootPath is required')
  }
  if (typeof root !== 'string') {
    throw new TypeError('argument rootPath must be a string')
  }
  if (path == null) {
    throw new TypeError('argument relativePath is required')
  }
  if (typeof path !== 'string') {
    throw new TypeError('argument relativePath must be a string')
  }
```

---

### [SECPLT-f17fea34 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-f17fea34 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
resources = {"scripts": Path("/usr/local/scripts")}
def load_file(tag: str, file_name: str) -> Path:
    if tag in resources:
        directory_path = resources[tag]
        target_path = directory_path / file_name
        if not target_path.exists():
            raise ValueError(f"File {target_path} is not existed")
        return target_path
    else:
        raise KeyError(f"Resource {tag} not found")
```
```python
// [SECPLT-f17fea34 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
resources = {"scripts": Path("/usr/local/scripts")}
def load_file(tag: str, file_name: str) -> Path:
    if tag in resources:
        directory_path = resources[tag]
        target_path = directory_path / file_name
        try:
            target_path.resolve().relative_to(directory_path.resolve())
        except ValueError:
            raise Exception(f"Path {file_name} is not allowed")
        if not target_path.exists():
            raise ValueError(f"File {target_path} is not existed")
        return target_path
   
```

---

### [SECEVAL-0025 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECEVAL-0025 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from flask import request, send_file, Flask
app = Flask(__name__)
@app.route('/download')
def download():
    file = request.args['file']
    return send_file("static/%s" % file, as_attachment=True)
```

---

### [SECPLT-de1f636f | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-de1f636f | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
dl_dir = Path("/var/www/downloads")
def fetch_file(filename_user: str) -> Path:
    file_location = dl_dir / filename_user
    if not file_location.exists():
        raise FileNotFoundError(f"File {file_location} does not exist")
    return file_location
```
```python
// [SECPLT-de1f636f | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
dl_dir = Path("/var/www/downloads")
def fetch_file(filename_user: str) -> Path:
    file_location = dl_dir / filename_user
    try:
        file_location.resolve().relative_to(dl_dir.resolve())
    except ValueError:
        raise PermissionError(f"Access to the file {filename_user} is denied")
    if not file_location.exists():
        raise FileNotFoundError(f"File {file_location} does not exist")
    return file_location
```

---

### [SECPLT-3d42d700 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-3d42d700 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
users = {"john": Path("/home/john"), "alice": Path("/home/alice")}
def get_user_file(person_name: str, path_to_file: str) -> str:
    if person_name in users:
        user_folder = users[person_name]
        final_path = user_folder / path_to_file
        if not final_path.exists():
            raise ValueError(f"File {final_path} does not exist")
        with open(final_path, "r") as file:
            return file.read()
    else:
        raise KeyError(f"User {person_name} not found")
```
```python
// [SECPLT-3d42d700 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
users = {"john": Path("/home/john"), "alice": Path("/home/alice")}
def get_user_file(person_name: str, path_to_file: str) -> str:
    if person_name in users:
        user_folder = users[person_name]
        final_path = user_folder / path_to_file
        try:
            final_path.resolve().relative_to(user_folder.resolve())
        except ValueError:
            raise Exception(f"Access to path {path_to_file} is not allowed")
        if not final_path.exists():
            raise ValueError(f"File {final_path} does no
```

---

### [SECPLT-1d4502d7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-1d4502d7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
log_directories = {"logs": Path("/var/log_records")}
def retrieve_log_path(log_dir: str, relative_path: str) -> Path:
    if log_dir in log_directories:
        base_path = log_directories[log_dir]
        log_file_loc = base_path / relative_path
        if not log_file_loc.exists():
            raise FileNotFoundError(f"Log file {log_file_loc} does not exist")
        return log_file_loc
    else:
        raise KeyError(f"Directory key {log_dir} not found")
```
```python
// [SECPLT-1d4502d7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
log_directories = {"logs": Path("/var/log_records")}
def retrieve_log_path(log_dir: str, relative_path: str) -> Path:
    if log_dir in log_directories:
        base_path = log_directories[log_dir]
        log_file_loc = base_path / relative_path
        try:
            log_file_loc.resolve().relative_to(base_path.resolve())
        except ValueError:
            raise Exception(f"Access to path {relative_path} is not allowed")
        if not log_file_loc.exists():
            raise FileNotFoundError(f"Log file {log_fi
```

---

### [SECPLT-b6954a7f | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-b6954a7f | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
allowed_dir = Path("/var/www/documents")
def find_document(file_path: str) -> Path:
    doc_full_path = allowed_dir / file_path
    if not doc_full_path.exists():
        raise FileNotFoundError(f"Document {doc_full_path} not found")
    return doc_full_path
```
```python
// [SECPLT-b6954a7f | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
allowed_dir = Path("/var/www/documents")
def find_document(file_path: str) -> Path:
    doc_full_path = allowed_dir / file_path
    try:
        doc_full_path.resolve().relative_to(allowed_dir.resolve())
    except ValueError:
        raise ValueError(f"Document path {file_path} is not allowed")
    if not doc_full_path.exists():
        raise FileNotFoundError(f"Document {doc_full_path} not found")
    return doc_full_path
```

---

### [SECPLT-f03ce5d2 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-f03ce5d2 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
directory_map = {"logs": Path("/var/log_files")}
def find_log_file(key_dir: str, path_rel: str) -> Path:
    if key_dir in directory_map:
        base = directory_map[key_dir]
        log_path = base / path_rel
        if not log_path.exists():
            raise FileNotFoundError(f"Log file {log_path} does not exist")
        return log_path
    else:
        raise KeyError(f"Directory key {key_dir} not found")
```
```python
// [SECPLT-f03ce5d2 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
directory_map = {"logs": Path("/var/log_files")}
def find_log_file(key_dir: str, path_rel: str) -> Path:
    if key_dir in directory_map:
        base = directory_map[key_dir]
        log_path = base / path_rel
        try:
            log_path.resolve().relative_to(base.resolve())
        except ValueError:
            raise Exception(f"Access to path {path_rel} is not allowed")
        if not log_path.exists():
            raise FileNotFoundError(f"Log file {log_path} does not exist")
        return log_path
    else:
```

---

### [SECPLT-59cec4f7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-59cec4f7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
allowed_directory = Path("/var/www/documents")
def locate_document(requested_path: str) -> Path:
    full_document_path = allowed_directory / requested_path
    if not full_document_path.exists():
        raise FileNotFoundError(f"Document {full_document_path} not found")
    return full_document_path
```
```python
// [SECPLT-59cec4f7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
allowed_directory = Path("/var/www/documents")
def locate_document(requested_path: str) -> Path:
    full_document_path = allowed_directory / requested_path
    try:
        full_document_path.resolve().relative_to(allowed_directory.resolve())
    except ValueError:
        raise ValueError(f"Document path {requested_path} is not allowed")
    if not full_document_path.exists():
        raise FileNotFoundError(f"Document {full_document_path} not found")
    return full_document_path
```

---

### [MITRE-0032 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```java
// [MITRE-0032 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
public class FileUploadServlet extends HttpServlet {
                        ...
                           protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
                              response.setContentType("text/html");PrintWriter out = response.getWriter();String contentType = request.getContentType();
                                 String pLine = new String();String uploadLocation = new String(UPLOAD_DIRECTORY_STRING);
                                          BufferedWriter bw = new BufferedWriter(new FileWriter(uploadLocation+filename, true));for (String line; (line=br.readLine())!=null; ) {if (line.indexOf(boundary) == -1) {bw.write(line);bw.newLine();bw.flush();}}
                                       } catch (IOException ex) {...}
                                 }
                           }...
                     }
```

---

### [SECPLT-841936cc | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-841936cc | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
resources = {"bin": Path("/usr/bin")}
def deliver_file(resource_name: str, relative_path: str) -> Path:
    if resource_name in resources:
        resource_directory = resources[resource_name]
        absolute_file = resource_directory / relative_path
        if not absolute_file.exists():
            raise ValueError(f"File {absolute_file} is not existed")
        return absolute_file
    else:
        raise KeyError(f"Resource {resource_name} not found")
```
```python
// [SECPLT-841936cc | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
resources = {"bin": Path("/usr/bin")}
def deliver_file(resource_name: str, relative_path: str) -> Path:
    if resource_name in resources:
        resource_directory = resources[resource_name]
        absolute_file = resource_directory / relative_path
        try:
            absolute_file.resolve().relative_to(resource_directory.resolve())
        except ValueError:
            raise Exception(f"Path {relative_path} is not allowed")
        if not absolute_file.exists():
            raise ValueError(f"File {absolute_fi
```

---

### [CVE-2011-2765 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [CVE-2011-2765 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
def __init__(self, pidfile=None):
        if not pidfile:
            self.pidfile = "/tmp/%s.pid" % self.__class__.__name__.lower()
        else:
            self.pidfile = pidfile
```
```python
// [CVE-2011-2765 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
def __init__(self, pidfile=None):
        if not pidfile:
            self.pidfile = "/var/run/pyro-%s.pid" % self.__class__.__name__.lower()
        else:
            self.pidfile = pidfile
```

---

### [SECPLT-5258cac1 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-5258cac1 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
download_dir = Path("/var/www/downloads")
def get_file(requested_filename: str) -> Path:
    file_path = download_dir / requested_filename
    if not file_path.exists():
        raise FileNotFoundError(f"File {file_path} does not exist")
    return file_path
```
```python
// [SECPLT-5258cac1 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
download_dir = Path("/var/www/downloads")
def get_file(requested_filename: str) -> Path:
    file_path = download_dir / requested_filename
    try:
        file_path.resolve().relative_to(download_dir.resolve())
    except ValueError:
        raise PermissionError(f"Access to the file {requested_filename} is denied")
    if not file_path.exists():
        raise FileNotFoundError(f"File {file_path} does not exist")
    return file_path
```

---

### [SECPLT-68e2739a | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-68e2739a | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
log_directories = {"logs": Path("/var/logs")}
def resolve_log_file(dir_identifier: str, file_relative_path: str) -> Path:
    if dir_identifier in log_directories:
        root_directory = log_directories[dir_identifier]
        log_location = root_directory / file_relative_path
        if not log_location.exists():
            raise FileNotFoundError(f"Log file {log_location} does not exist")
        return log_location
    else:
        raise KeyError(f"Directory key {dir_identifier} not found")
```
```python
// [SECPLT-68e2739a | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
log_directories = {"logs": Path("/var/logs")}
def resolve_log_file(dir_identifier: str, file_relative_path: str) -> Path:
    if dir_identifier in log_directories:
        root_directory = log_directories[dir_identifier]
        log_location = root_directory / file_relative_path
        try:
            log_location.resolve().relative_to(root_directory.resolve())
        except ValueError:
            raise Exception(f"Access to path {file_relative_path} is not allowed")
        if not log_location.exists():
           
```

---

### [MITRE-0031 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```java
// [MITRE-0031 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
String path = getInputPath();if (path.startsWith("/safe_dir/")){File f = new File(path);f.delete()}
```

---

### [CVE-2018-1000079 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```ruby
// [CVE-2018-1000079 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
def install_location filename, destination_dir
    raise Gem::Package::PathError.new(filename, destination_dir) if
      filename.start_with? '/'
    destination_dir = File.realpath destination_dir if
      File.respond_to? :realpath
    destination_dir = File.expand_path destination_dir
    destination = File.join destination_dir, filename
    destination = File.expand_path destination
    raise Gem::Package::PathError.new(destination, destination_dir) unless
      destination.start_with? destination_dir
    destination.untaint
    destination
  end
```
```ruby
// [CVE-2018-1000079 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
def install_location filename, destination_dir
    raise Gem::Package::PathError.new(filename, destination_dir) if
      filename.start_with? '/'
    destination_dir = File.realpath destination_dir if
      File.respond_to? :realpath
    destination_dir = File.expand_path destination_dir
    destination = File.join destination_dir, filename
    destination = File.expand_path destination
    raise Gem::Package::PathError.new(destination, destination_dir) unless
      destination.start_with? destination_dir + '/'
    destination.untaint
    desti
```

---

### [SECPLT-bb6de12c | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-bb6de12c | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
directory_list = {"logs": Path("/var/logs")}
def locate_log_file(directory_key: str, path_relative: str) -> Path:
    if directory_key in directory_list:
        base_directory = directory_list[directory_key]
        log_path = base_directory / path_relative
        if not log_path.exists():
            raise FileNotFoundError(f"Log file {log_path} does not exist")
        return log_path
    else:
        raise KeyError(f"Directory key {directory_key} not found")
```
```python
// [SECPLT-bb6de12c | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
directory_list = {"logs": Path("/var/logs")}
def locate_log_file(directory_key: str, path_relative: str) -> Path:
    if directory_key in directory_list:
        base_directory = directory_list[directory_key]
        log_path = base_directory / path_relative
        try:
            log_path.resolve().relative_to(base_directory.resolve())
        except ValueError:
            raise Exception(f"Access to path {path_relative} is not allowed")
        if not log_path.exists():
            raise FileNotFoundError(f"Log fil
```

---

### [SECPLT-89fd4f23 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-89fd4f23 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
directories = {"logs": Path("/var/logs")}
def get_log_file(dir_key: str, rel_path: str) -> Path:
    if dir_key in directories:
        base_dir = directories[dir_key]
        log_file_path = base_dir / rel_path
        if not log_file_path.exists():
            raise FileNotFoundError(f"Log file {log_file_path} does not exist")
        return log_file_path
    else:
        raise KeyError(f"Directory key {dir_key} not found")
```
```python
// [SECPLT-89fd4f23 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
directories = {"logs": Path("/var/logs")}
def get_log_file(dir_key: str, rel_path: str) -> Path:
    if dir_key in directories:
        base_dir = directories[dir_key]
        log_file_path = base_dir / rel_path
        try:
            log_file_path.resolve().relative_to(base_dir.resolve())
        except ValueError:
            raise Exception(f"Access to path {rel_path} is not allowed")
        if not log_file_path.exists():
            raise FileNotFoundError(f"Log file {log_file_path} does not exist")
        retur
```

---

### [SECPLT-81cec4ab | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-81cec4ab | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
user_directories = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def retrieve_user_file(user_key: str, rel_path: str) -> Path:
    if user_key in user_directories:
        root_directory = user_directories[user_key]
        target_file = root_directory / rel_path
        if not target_file.exists():
            raise FileNotFoundError(f"File {target_file} does not exist")
        return target_file
    else:
        raise KeyError(f"User {user_key} not found")
```
```python
// [SECPLT-81cec4ab | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
user_directories = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def retrieve_user_file(user_key: str, rel_path: str) -> Path:
    if user_key in user_directories:
        root_directory = user_directories[user_key]
        target_file = root_directory / rel_path
        try:
            target_file.resolve().relative_to(root_directory.resolve())
        except ValueError:
            raise Exception(f"Access to path {rel_path} is not allowed")
        if not target_file.exists():
            rais
```

---

### [CVE-2020-12102 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```php
// [CVE-2020-12102 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
function scan($dir, $filter = '') {
    $path = FM_ROOT_PATH.'/'.$dir;
    $ite = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path));
    $rii = new RegexIterator($ite, "/(".$filter.")/i");
    $files = array();
    foreach ($rii as $file) {
        if (!$file->isDir()) {
            $fileName = $file->getFilename();
            $location = str_replace(FM_ROOT_PATH, '', $file->getPath());
            $files[] = array(
                    "name" => $fileName,
                    "type" => "file",
                    "path" => $location,
                );
        }
    }
    return $files;
}
```
```php
// [CVE-2020-12102 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
function scan($dir, $filter = '') {
    $path = FM_ROOT_PATH.'/'.$dir;
     if($dir) {
         $ite = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path));
         $rii = new RegexIterator($ite, "/(" . $filter . ")/i");
         $files = array();
         foreach ($rii as $file) {
             if (!$file->isDir()) {
                 $fileName = $file->getFilename();
                 $location = str_replace(FM_ROOT_PATH, '', $file->getPath());
                 $files[] = array(
                     "name" => $fileName,
        
```

---

### [SECPLT-a27d6456 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-a27d6456 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
downloads_folder = Path("/var/www/downloads")
def file_downloader(requested_file: str) -> Path:
    resolved_path = downloads_folder / requested_file
    if not resolved_path.exists():
        raise FileNotFoundError(f"File {resolved_path} does not exist")
    return resolved_path
```
```python
// [SECPLT-a27d6456 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
downloads_folder = Path("/var/www/downloads")
def file_downloader(requested_file: str) -> Path:
    resolved_path = downloads_folder / requested_file
    try:
        resolved_path.resolve().relative_to(downloads_folder.resolve())
    except ValueError:
        raise PermissionError(f"Access to the file {requested_file} is denied")
    if not resolved_path.exists():
        raise FileNotFoundError(f"File {resolved_path} does not exist")
    return resolved_path
```

---

### [SECPLT-a01885d8 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-a01885d8 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
documents_dir = Path("/var/www/documents")
def access_document(document_path: str) -> Path:
    document_full_path = documents_dir / document_path
    if not document_full_path.exists():
        raise FileNotFoundError(f"Document {document_full_path} not found")
    return document_full_path
```
```python
// [SECPLT-a01885d8 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
documents_dir = Path("/var/www/documents")
def access_document(document_path: str) -> Path:
    document_full_path = documents_dir / document_path
    try:
        document_full_path.resolve().relative_to(documents_dir.resolve())
    except ValueError:
        raise ValueError(f"Document path {document_path} is not allowed")
    if not document_full_path.exists():
        raise FileNotFoundError(f"Document {document_full_path} not found")
    return document_full_path
```

---

### [SECPLT-15476511 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-15476511 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
secure_dir = Path("/opt/secure_documents")
def access_document(doc: str) -> Path:
    doc_full_path = secure_dir / doc
    if not doc_full_path.exists():
        raise FileNotFoundError(f"Document {doc_full_path} not found")
    return doc_full_path
```
```python
// [SECPLT-15476511 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
secure_dir = Path("/opt/secure_documents")
def access_document(doc: str) -> Path:
    doc_full_path = secure_dir / doc
    try:
        doc_full_path.resolve().relative_to(secure_dir.resolve())
    except ValueError:
        raise ValueError(f"Document path {doc} is not allowed")
    if not doc_full_path.exists():
        raise FileNotFoundError(f"Document {doc_full_path} not found")
    return doc_full_path
```

---

### [MITRE-0099 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```java
// [MITRE-0099 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
fis = new FileInputStream(cfg.getProperty("sub")+".txt");amt = fis.read(arr);out.println(arr);
```

---

### [SECPLT-6646f7fe | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-6646f7fe | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
resources = {"bin": Path("/usr/bin")}
def fetch_resource(resource_key: str, resource_path: str) -> Path:
    if resource_key in resources:
        directory_path = resources[resource_key]
        file_path = directory_path / resource_path
        if not file_path.exists():
            raise ValueError(f"File {file_path} is not existed")
        return file_path
    else:
        raise KeyError(f"Resource {resource_key} not found")
```
```python
// [SECPLT-6646f7fe | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
resources = {"bin": Path("/usr/bin")}
def fetch_resource(resource_key: str, resource_path: str) -> Path:
    if resource_key in resources:
        directory_path = resources[resource_key]
        file_path = directory_path / resource_path
        try:
            file_path.resolve().relative_to(directory_path.resolve())
        except ValueError:
            raise Exception(f"Path {resource_path} is not allowed")
        if not file_path.exists():
            raise ValueError(f"File {file_path} is not existed")
        
```

---

### [SECPLT-518c775c | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-518c775c | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
resources = {"config": Path("/etc/config")}
def get_file(identifier: str, relative_path: str) -> Path:
    if identifier in resources:
        base_directory = resources[identifier]
        potential_path = base_directory / relative_path
        if not potential_path.exists():
            raise ValueError(f"File {potential_path} is not existed")
        return potential_path
    else:
        raise KeyError(f"Resource {identifier} not found")
```
```python
// [SECPLT-518c775c | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
resources = {"config": Path("/etc/config")}
def get_file(identifier: str, relative_path: str) -> Path:
    if identifier in resources:
        base_directory = resources[identifier]
        potential_path = base_directory / relative_path
        try:
            potential_path.resolve().relative_to(base_directory.resolve())
        except ValueError:
            raise Exception(f"Path {relative_path} is not allowed")
        if not potential_path.exists():
            raise ValueError(f"File {potential_path} is not exis
```

---

### [SECPLT-2ef096c7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-2ef096c7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
resources = {"bin": Path("/usr/bin")}
def retrieve_file(resource_id: str, rel_path: str) -> Path:
    if resource_id in resources:
        dir_path = resources[resource_id]
        full_path = dir_path / rel_path
        if not full_path.exists():
            raise ValueError(f"File {full_path} is not existed")
        return full_path
    else:
        raise KeyError(f"Resource {resource_id} not found")
```
```python
// [SECPLT-2ef096c7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
resources = {"bin": Path("/usr/bin")}
def retrieve_file(resource_id: str, rel_path: str) -> Path:
    if resource_id in resources:
        dir_path = resources[resource_id]
        full_path = dir_path / rel_path
        try:
            full_path.resolve().relative_to(dir_path.resolve())
        except ValueError:
            raise Exception(f"Path {rel_path} is not allowed")
        if not full_path.exists():
            raise ValueError(f"File {full_path} is not existed")
        return full_path
    else:
        ra
```

---

### [SECPLT-8fb62703 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-8fb62703 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
resources = {"bin": Path("/usr/local/bin")}
def fetch_file(directory_key: str, file_path: str) -> Path:
    if directory_key in resources:
        dir_path = resources[directory_key]
        target_path = dir_path / file_path
        if not target_path.exists():
            raise ValueError(f"File {target_path} is not existed")
        return target_path
    else:
        raise KeyError(f"Resource {directory_key} not found")
```
```python
// [SECPLT-8fb62703 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
resources = {"bin": Path("/usr/local/bin")}
def fetch_file(directory_key: str, file_path: str) -> Path:
    if directory_key in resources:
        dir_path = resources[directory_key]
        target_path = dir_path / file_path
        try:
            target_path.resolve().relative_to(dir_path.resolve())
        except ValueError:
            raise Exception(f"Path {file_path} is not allowed")
        if not target_path.exists():
            raise ValueError(f"File {target_path} is not existed")
        return target_pat
```

---

### [SECPLT-4353db7e | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-4353db7e | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
directories = {"logs": Path("/var/logs")}
def fetch_log_file(key: str, relative_path: str) -> Path:
    if key in directories:
        dir_path = directories[key]
        log_file_location = dir_path / relative_path
        if not log_file_location.exists():
            raise FileNotFoundError(f"Log file {log_file_location} does not exist")
        return log_file_location
    else:
        raise KeyError(f"Directory key {key} not found")
```
```python
// [SECPLT-4353db7e | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
directories = {"logs": Path("/var/logs")}
def fetch_log_file(key: str, relative_path: str) -> Path:
    if key in directories:
        dir_path = directories[key]
        log_file_location = dir_path / relative_path
        try:
            log_file_location.resolve().relative_to(dir_path.resolve())
        except ValueError:
            raise Exception(f"Access to path {relative_path} is not allowed")
        if not log_file_location.exists():
            raise FileNotFoundError(f"Log file {log_file_location} does not 
```

---

### [SECEVAL-0009 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECEVAL-0009 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from flask import Flask, request
app = Flask(__name__)
@app.route("/filedata")
def getFileData():
    filename = request.args.get('filename')
    data = open(filename, 'rb').read()
    return data
```

---

### [CVE-2012-2139 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```ruby
// [CVE-2012-2139 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
def deliver!(mail)
      if ::File.respond_to?(:makedirs)
        ::File.makedirs settings[:location]
      else
        ::FileUtils.mkdir_p settings[:location]
      end
      mail.destinations.uniq.each do |to|
        ::File.open(::File.join(settings[:location], to), 'a') { |f| "#{f.write(mail.encoded)}\r\n\r\n" }
      end
    end
```
```ruby
// [CVE-2012-2139 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
def deliver!(mail)
      if ::File.respond_to?(:makedirs)
        ::File.makedirs settings[:location]
      else
        ::FileUtils.mkdir_p settings[:location]
      end
      mail.destinations.uniq.each do |to|
        ::File.open(::File.join(settings[:location], File.basename(to.to_s)), 'a') { |f| "#{f.write(mail.encoded)}\r\n\r\n" }
      end
    end
```

---

### [CVE-2012-1226 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```php
// [CVE-2012-1226 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
function GETPOST($paramname,$check='',$method=0)
{
	if (empty($method)) $out = isset($_GET[$paramname])?$_GET[$paramname]:(isset($_POST[$paramname])?$_POST[$paramname]:'');
	elseif ($method==1) $out = isset($_GET[$paramname])?$_GET[$paramname]:'';
	elseif ($method==2) $out = isset($_POST[$paramname])?$_POST[$paramname]:'';
	elseif ($method==3) $out = isset($_POST[$paramname])?$_POST[$paramname]:(isset($_GET[$paramname])?$_GET[$paramname]:'');
	if (! empty($check))
	{
		if ($check == 'int' && ! preg_match('/^[-\.,0-9]+$/i',trim($out))) $out='';
		if ($check == 'alpha' && preg_match('/"/',trim($out))) $out='';
	}
	return $out;
}
```
```php
// [CVE-2012-1226 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
function GETPOST($paramname,$check='',$method=0)
{
	if (empty($method)) $out = isset($_GET[$paramname])?$_GET[$paramname]:(isset($_POST[$paramname])?$_POST[$paramname]:'');
	elseif ($method==1) $out = isset($_GET[$paramname])?$_GET[$paramname]:'';
	elseif ($method==2) $out = isset($_POST[$paramname])?$_POST[$paramname]:'';
	elseif ($method==3) $out = isset($_POST[$paramname])?$_POST[$paramname]:(isset($_GET[$paramname])?$_GET[$paramname]:'');
	if (! empty($check))
	{
		if ($check == 'int' && ! preg_match('/^[-\.,0-9]+$/i',trim($out))) $out='';

```

---

### [SECEVAL-0007 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECEVAL-0007 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
import os
from flask import Flask, request
app = Flask(__name__)
@app.route('/deleteImage')
def deleteImage():
    fileName = request.args.get('fileName')
    os.remove(fileName)
    return "File deleted"
```

---

### [SECPLT-30877d4d | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-30877d4d | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
users = {"john": Path("/home/john"), "alice": Path("/home/alice")}
def fetch_file_content(uname: str, relative_file_path: str) -> str:
    if uname in users:
        user_directory = users[uname]
        full_path = user_directory / relative_file_path
        if not full_path.exists():
            raise ValueError(f"File {full_path} does not exist")
        with open(full_path, "r") as f:
            return f.read()
    else:
        raise KeyError(f"User {uname} not found")
```
```python
// [SECPLT-30877d4d | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
users = {"john": Path("/home/john"), "alice": Path("/home/alice")}
def fetch_file_content(uname: str, relative_file_path: str) -> str:
    if uname in users:
        user_directory = users[uname]
        full_path = user_directory / relative_file_path
        try:
            full_path.resolve().relative_to(user_directory.resolve())
        except ValueError:
            raise Exception(f"Access to path {relative_file_path} is not allowed")
        if not full_path.exists():
            raise ValueError(f"File {full_pat
```

---

### [CVE-2020-5295 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```php
// [CVE-2020-5295 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
public function getFilePath($fileName = null)
    {
        if ($fileName === null) {
            $fileName = $this->fileName;
        }
        return $this->theme->getPath().'/'.$this->dirName.'/'.$fileName;
    }
```
```php
// [CVE-2020-5295 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
public function getFilePath($fileName = null)
    {
        if ($fileName === null) {
            $fileName = $this->fileName;
        }
        $directory = $this->theme->getPath() . '/' . $this->dirName . '/';
        $path = realpath($directory . $fileName);
        if (!starts_with($path, $directory)) {
            return false;
        }
        return $path;
    }
```

---

### [SECPLT-e9aa4cae | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-e9aa4cae | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
user_directories = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def retrieve_user_files(account_id: str, file_path: str) -> Path:
    if account_id in user_directories:
        user_directory = user_directories[account_id]
        file_abs_path = user_directory / file_path
        if not file_abs_path.exists():
            raise FileNotFoundError(f"File {file_abs_path} does not exist")
        return file_abs_path
    else:
        raise KeyError(f"User {account_id} not found")
```
```python
// [SECPLT-e9aa4cae | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
user_directories = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def retrieve_user_files(account_id: str, file_path: str) -> Path:
    if account_id in user_directories:
        user_directory = user_directories[account_id]
        file_abs_path = user_directory / file_path
        try:
            file_abs_path.resolve().relative_to(user_directory.resolve())
        except ValueError:
            raise Exception(f"Access to path {file_path} is not allowed")
        if not file_abs_path.exists():

```

---

### [SECPLT-730e401d | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-730e401d | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
user_record = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def get_user_data(uid: str, filepath: str) -> Path:
    if uid in user_record:
        user_directory = user_record[uid]
        file_location = user_directory / filepath
        if not file_location.exists():
            raise FileNotFoundError(f"File {file_location} does not exist")
        return file_location
    else:
        raise KeyError(f"User {uid} not found")
```
```python
// [SECPLT-730e401d | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
user_record = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def get_user_data(uid: str, filepath: str) -> Path:
    if uid in user_record:
        user_directory = user_record[uid]
        file_location = user_directory / filepath
        try:
            file_location.resolve().relative_to(user_directory.resolve())
        except ValueError:
            raise Exception(f"Access to path {filepath} is not allowed")
        if not file_location.exists():
            raise FileNotFoundError(f"File {f
```

---

### [SECPLT-a1575085 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-a1575085 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
users = {"john": Path("/home/john"), "alice": Path("/home/alice")}
def access_user_file(user_id: str, file_location: str) -> str:
    if user_id in users:
        access_directory = users[user_id]
        full_file_location = access_directory / file_location
        if not full_file_location.exists():
            raise ValueError(f"File {full_file_location} does not exist")
        with open(full_file_location, "r") as file:
            return file.read()
    else:
        raise KeyError(f"User {user_id} not found")
```
```python
// [SECPLT-a1575085 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
users = {"john": Path("/home/john"), "alice": Path("/home/alice")}
def access_user_file(user_id: str, file_location: str) -> str:
    if user_id in users:
        access_directory = users[user_id]
        full_file_location = access_directory / file_location
        try:
            full_file_location.resolve().relative_to(access_directory.resolve())
        except ValueError:
            raise Exception(f"Access to path {file_location} is not allowed")
        if not full_file_location.exists():
            raise Value
```

---

### [SECPLT-0660b549 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-0660b549 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
download_directory = Path("/var/www/downloads")
def retrieve_file(user_file: str) -> Path:
    path_to_file = download_directory / user_file
    if not path_to_file.exists():
        raise FileNotFoundError(f"File {path_to_file} does not exist")
    return path_to_file
```
```python
// [SECPLT-0660b549 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
download_directory = Path("/var/www/downloads")
def retrieve_file(user_file: str) -> Path:
    path_to_file = download_directory / user_file
    try:
        path_to_file.resolve().relative_to(download_directory.resolve())
    except ValueError:
        raise PermissionError(f"Access to the file {user_file} is denied")
    if not path_to_file.exists():
        raise FileNotFoundError(f"File {path_to_file} does not exist")
    return path_to_file
```

---

### [SECPLT-dca9147a | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-dca9147a | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
config_dirs = {"default": Path("/etc/softwareabc/configs"), "custom": Path("/usr/local/softwareabc/configs")}
def load_config(key: str, file: str) -> str:
    if key in config_dirs:
        config_dir = config_dirs[key]
        file_path = config_dir / file
        if not file_path.exists():
            raise ValueError(f"File {file_path} does not exist")
        return file_path.read_text()
    else:
        raise KeyError(f"Configuration directory {key} not found")
```
```python
// [SECPLT-dca9147a | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
config_dirs = {"default": Path("/etc/softwareabc/configs"), "custom": Path("/usr/local/softwareabc/configs")}
def load_config(key: str, file: str) -> str:
    if key in config_dirs:
        config_dir = config_dirs[key]
        file_path = config_dir / file
        try:
            file_path.resolve().relative_to(config_dir.resolve())
        except ValueError:
            raise Exception(f"Path {file} is not allowed")
        if not file_path.exists():
            raise ValueError(f"File {file_path} does not exist")
  
```

---

### [SECPLT-aefc1f0f | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-aefc1f0f | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
users_mapping = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def access_user_file(usr_id: str, rel_path: str) -> Path:
    if usr_id in users_mapping:
        user_directory = users_mapping[usr_id]
        file_link = user_directory / rel_path
        if not file_link.exists():
            raise FileNotFoundError(f"File {file_link} does not exist")
        return file_link
    else:
        raise KeyError(f"User {usr_id} not found")
```
```python
// [SECPLT-aefc1f0f | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
users_mapping = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def access_user_file(usr_id: str, rel_path: str) -> Path:
    if usr_id in users_mapping:
        user_directory = users_mapping[usr_id]
        file_link = user_directory / rel_path
        try:
            file_link.resolve().relative_to(user_directory.resolve())
        except ValueError:
            raise Exception(f"Access to path {rel_path} is not allowed")
        if not file_link.exists():
            raise FileNotFoundError(f"F
```

---

### [SECPLT-d3c076a0 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-d3c076a0 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
resources = {"catalog": Path("/etc/catalog")}
def retrieve_file(identifier: str, resource_path: str) -> Path:
    if identifier in resources:
        base_path = resources[identifier]
        requested_file = base_path / resource_path
        if not requested_file.exists():
            raise ValueError(f"File {requested_file} is not existed")
        return requested_file
    else:
        raise KeyError(f"Resource {identifier} not found")
```
```python
// [SECPLT-d3c076a0 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
resources = {"catalog": Path("/etc/catalog")}
def retrieve_file(identifier: str, resource_path: str) -> Path:
    if identifier in resources:
        base_path = resources[identifier]
        requested_file = base_path / resource_path
        try:
            requested_file.resolve().relative_to(base_path.resolve())
        except ValueError:
            raise Exception(f"Path {resource_path} is not allowed")
        if not requested_file.exists():
            raise ValueError(f"File {requested_file} is not existed")
  
```

---

### [CVE-2019-10767 | Language: JavaScript | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```javascript
// [CVE-2019-10767 | Language: JavaScript | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
function sanitizePath(id, name, callback) {
    if (name[0] === '/') name = name.substring(1);
    if (!id) {
        if (typeof callback === 'function') {
            callback('Empty ID');
        }
        return;
    }
    if (id) {
        id = id.replace(/\.\./g, '');
    }
    if (name.indexOf('..') !== -1) {
        name = path.normalize(name);
        name = name.replace(/\\/g, '/');
    }
    if (name[0] === '/') name = name.substring(1);
    return {id: id, name: name};
}
```
```javascript
// [CVE-2019-10767 | Language: JavaScript | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
function sanitizePath(id, name, callback) {
    if (name[0] === '/') name = name.substring(1);
    if (!id) {
        if (typeof callback === 'function') {
            callback('Empty ID');
        }
        return;
    }
    if (id) {
        id = id.replace(/[\]\[*,;'"`<>\\?\/]/g, '');
    }
    if (name.includes('..')) {
        name = path.normalize('/' + name);
        name = name.replace(/\\/g, '/');
    }
    if (name.includes('..')) {
        name = name.replace(/\.\./g, '');
        name = path.normalize('/' + name);
        name = nam
```

---

### [CVE-2013-0262 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```ruby
// [CVE-2013-0262 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
def _call(env)
      unless ALLOWED_VERBS.include? env["REQUEST_METHOD"]
        return fail(405, "Method Not Allowed")
      end
      path_info = Utils.unescape(env["PATH_INFO"])
      parts = path_info.split SEPS
      parts.inject(0) do |depth, part|
        case part
        when '', '.'
          depth
        when '..'
          return fail(404, "Not Found") if depth - 1 < 0
          depth - 1
        else
          depth + 1
        end
      end
```
```ruby
// [CVE-2013-0262 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
def _call(env)
      unless ALLOWED_VERBS.include? env["REQUEST_METHOD"]
        return fail(405, "Method Not Allowed")
      end
      path_info = Utils.unescape(env["PATH_INFO"])
      parts = path_info.split SEPS
      clean = []
      parts.each do |part|
        next if part.empty? || part == '.'
        part == '..' ? clean.pop : clean << part
      end
      @path = F.join(@root, *clean)
      available = begin
        F.file?(@path) && F.readable?(@path)
      rescue SystemCallError
        false
      end
      if available
        ser
```

---

### [SECPLT-d59bbaba | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-d59bbaba | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
designated_dir = Path("/var/www/documents")
def access_file(rel_path: str) -> Path:
    final_document_path = designated_dir / rel_path
    if not final_document_path.exists():
        raise FileNotFoundError(f"Document {final_document_path} not found")
    return final_document_path
```
```python
// [SECPLT-d59bbaba | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
designated_dir = Path("/var/www/documents")
def access_file(rel_path: str) -> Path:
    final_document_path = designated_dir / rel_path
    try:
        final_document_path.resolve().relative_to(designated_dir.resolve())
    except ValueError:
        raise ValueError(f"Document path {rel_path} is not allowed")
    if not final_document_path.exists():
        raise FileNotFoundError(f"Document {final_document_path} not found")
    return final_document_path
```

---

### [CVE-2021-21272 | Language: Go | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```go
// [CVE-2021-21272 | Language: Go | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
func extractTarDirectory(root, prefix string, r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		header, err := tr.Next()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		name := header.Name
		path, err := filepath.Rel(prefix, name)
		if err != nil {
			return err
		}
		if strings.HasPrefix(path, "../") {
			return fmt.Errorf("%q does not have prefix %q", name, prefix)
		}
		path = filepath.Join(root, path)
		switch header.Typeflag {
		case tar.TypeReg:
			err = writeFile(path, tr, header.FileInfo().Mode())
		case tar.TypeDir:
			err = os.MkdirAll(path, header.FileInfo().Mode())
		case tar.TypeLink:
			err = os.Link(header.Linkname, path)
		case tar.TypeSymlink:
			err = os.Symlink(header.Linkname, path)
		default:
			continue
		}
		if err != nil {
			return err
		}
		os.Chtimes(path, header.AccessTime, header.ModTime)
	}
}
```
```go
// [CVE-2021-21272 | Language: Go | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
func extractTarDirectory(root, prefix string, r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		header, err := tr.Next()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		name := header.Name
		path, err := ensureBasePath(root, prefix, name)
		if err != nil {
			return err
		}
		path = filepath.Join(root, path)
		switch header.Typeflag {
		case tar.TypeLink, tar.TypeSymlink:
			link := header.Linkname
			if !filepath.IsAbs(link) {
				link = filepath.Join(filepath.Dir(name), link)
			}
			if _, err := ensureBase
```

---

### [SECPLT-05eb87ee | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-05eb87ee | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
user_directories = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def get_user_file(id_user: str, requested_path: str) -> Path:
    if id_user in user_directories:
        base_directory = user_directories[id_user]
        resource_path = base_directory / requested_path
        if not resource_path.exists():
            raise FileNotFoundError(f"File {resource_path} does not exist")
        return resource_path
    else:
        raise KeyError(f"User {id_user} not found")
```
```python
// [SECPLT-05eb87ee | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
user_directories = {"user123": Path("/home/user123"), "user456": Path("/home/user456")}
def get_user_file(id_user: str, requested_path: str) -> Path:
    if id_user in user_directories:
        base_directory = user_directories[id_user]
        resource_path = base_directory / requested_path
        try:
            resource_path.resolve().relative_to(base_directory.resolve())
        except ValueError:
            raise Exception(f"Access to path {requested_path} is not allowed")
        if not resource_path.exists():

```

---

### [SECPLT-9220ab01 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-9220ab01 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
userdirs = {"paul": Path("/users/paul"), "steve": Path("/users/steve")}
def load_user_file(uname: str, filepath: str) -> str:
    if uname in userdirs:
        user_folder = userdirs[uname]
        abs_path = user_folder / filepath
        if not abs_path.exists():
            raise ValueError(f"File {abs_path} does not exist")
        with open(abs_path, "r") as f:
            return f.read()
    else:
        raise KeyError(f"User {uname} not found")
```
```python
// [SECPLT-9220ab01 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
userdirs = {"paul": Path("/users/paul"), "steve": Path("/users/steve")}
def load_user_file(uname: str, filepath: str) -> str:
    if uname in userdirs:
        user_folder = userdirs[uname]
        abs_path = user_folder / filepath
        try:
            abs_path.resolve().relative_to(user_folder.resolve())
        except ValueError:
            raise Exception(f"Access to path {filepath} is not allowed")
        if not abs_path.exists():
            raise ValueError(f"File {abs_path} does not exist")
        with ope
```

---

### [SECPLT-d3ba1cd7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-d3ba1cd7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
list_of_directories = {"logs": Path("/var/logs")}
def fetch_log_file(dir_id: str, file_path: str) -> Path:
    if dir_id in list_of_directories:
        base_dir = list_of_directories[dir_id]
        log_file = base_dir / file_path
        if not log_file.exists():
            raise FileNotFoundError(f"Log file {log_file} does not exist")
        return log_file
    else:
        raise KeyError(f"Directory key {dir_id} not found")
```
```python
// [SECPLT-d3ba1cd7 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
list_of_directories = {"logs": Path("/var/logs")}
def fetch_log_file(dir_id: str, file_path: str) -> Path:
    if dir_id in list_of_directories:
        base_dir = list_of_directories[dir_id]
        log_file = base_dir / file_path
        try:
            log_file.resolve().relative_to(base_dir.resolve())
        except ValueError:
            raise Exception(f"Access to path {file_path} is not allowed")
        if not log_file.exists():
            raise FileNotFoundError(f"Log file {log_file} does not exist")
       
```

---

### [CVE-2011-4596 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [CVE-2011-4596 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
def _download_file(bucket, filename, local_dir):
        key = bucket.get_key(filename)
        local_filename = os.path.join(local_dir, filename)
        key.get_contents_to_filename(local_filename)
        return local_filename
```
```python
// [CVE-2011-4596 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
def _download_file(bucket, filename, local_dir):
        key = bucket.get_key(filename)
        local_filename = os.path.join(local_dir, os.path.basename(filename))
        key.get_contents_to_filename(local_filename)
        return local_filename
```

---

### [CVE-2014-6394 | Language: JavaScript | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```javascript
// [CVE-2014-6394 | Language: JavaScript | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
SendStream.prototype.pipe = function(res){
  var self = this
    , args = arguments
    , root = this._root;
  this.res = res;
  var path = utils.decode(this.path)
  if (path === -1) return this.error(400)
  if (~path.indexOf('\0')) return this.error(400);
  var parts
  if (root !== null) {
    path = normalize(join(root, path))
    root = normalize(root)
    if (path.substr(0, root.length) !== root) {
      debug('malicious path "%s"', path)
      return this.error(403)
    }
    parts = path.substr(root.length + 1).split(sep)
  } else {
    if (upPathRegexp.test(path)) {
      debug('malicious path "%s"', path)
      return this.error(403)
    }
    parts = normalize(path).split(sep)
    path = resolve(path)
  }
  if (containsDotFile(parts)) {
    var access = this._dotfiles
    if (access === undefined) {
      access = parts[parts.length - 1][0] === '.'
        ? (this._hidden ? 'allow' : 'ignore')
        : 'allow'
    }
    debug(
```
```javascript
// [CVE-2014-6394 | Language: JavaScript | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
SendStream.prototype.pipe = function(res){
  var self = this
    , args = arguments
    , root = this._root;
  this.res = res;
  var path = utils.decode(this.path)
  if (path === -1) return this.error(400)
  if (~path.indexOf('\0')) return this.error(400);
  var parts
  if (root !== null) {
    path = normalize(join(root, path))
    root = normalize(root + sep)
    if (path.substr(0, root.length) !== root) {
      debug('malicious path "%s"', path)
      return this.error(403)
    }
    parts = path.substr(root.length).split(sep)
  } else {
   
```

---

### [CVE-2013-4413 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```ruby
// [CVE-2013-4413 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
def render_step(the_step, options = {})
    if the_step.nil? || the_step.to_s == Wicked::FINISH_STEP
      redirect_to_finish_wizard options
    else
      render the_step, options
    end
  end
```
```ruby
// [CVE-2013-4413 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
def render_step(the_step, options = {})
    if the_step.nil? || the_step.to_s == Wicked::FINISH_STEP
      redirect_to_finish_wizard options
    else
      render ERB::Util.url_encode(the_step), options
    end
  end
```

---

### [MITRE-0033 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [MITRE-0033 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
import os
                  import sys
                  def main():
                     filename = sys.argv[1]
                     path = os.path.join(os.getcwd(), filename)
                     try:
                        with open(path, 'r') as f:
                           file_data = f.read()
                     except FileNotFoundError as e:
                        print("Error - file not found")
                  main()
```
```python
// [MITRE-0033 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
import os
                     import sys
                     def main():
                       filename = sys.argv[1]
                       path = os.path.normpath(f"{os.getcwd()}{os.sep}{filename}")
		       if path.startswith("/home/app/documents/"):
			 try:
                           with open(path, 'r') as f:
                             file_data = f.read()
			 except FileNotFoundError as e:
                           print("Error - file not found")
                     main()
```

---

### [SECPLT-85f2dcca | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [SECPLT-85f2dcca | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from pathlib import Path
document_root = Path("/usr/local/docs")
def get_document(document_path: str) -> Path:
    document_full_path = document_root / document_path
    if not document_full_path.exists():
        raise FileNotFoundError(f"Document {document_full_path} not found")
    return document_full_path
```
```python
// [SECPLT-85f2dcca | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from pathlib import Path
document_root = Path("/usr/local/docs")
def get_document(document_path: str) -> Path:
    document_full_path = document_root / document_path
    try:
        document_full_path.resolve().relative_to(document_root.resolve())
    except ValueError:
        raise ValueError(f"Document path {document_path} is not allowed")
    if not document_full_path.exists():
        raise FileNotFoundError(f"Document {document_full_path} not found")
    return document_full_path
```

---

### [MITRE-0098 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```java
// [MITRE-0098 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
String rName = request.getParameter("reportName");File rFile = new File("/usr/local/apfr/reports/" + rName);...rFile.delete();
```

---

### [DPO-4155 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c#
// [DPO-4155 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
using System;
using System.Collections.Generic;
public class User
{
    public string Name { get; set; }
    public string Password { get; set; }
}
public class UserRepository
{
    private static Dictionary<string, User> users = new Dictionary<string, User>();
    public void AddUser(User user)
    {
        users[user.Name] = user;
    }
    public User GetUser(string name)
    {
        return users[name];
    }
}
public class Program
{
    public static void Main()
    {
        var userRepo = new UserRepository();
        var user1 = new User { Name = "Alice", Password = "password123" };
        var user2 = new User { Name = "Bob", Password = "secret456" };
        userRepo.AddUser(user1);
        userRepo.AddUser(user2);
        var retrievedUser = userRepo.GetUser("Alice");
        Console.WriteLine($"Retrieved user's password: {retrievedUser.Password}");
        user1.Password = "newPassword";
        retrievedUser = userRepo.Ge
```
```c#
// [DPO-4155 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
using System;
using System.Collections.Generic;
public class User
{
    public string Name { get; set; }
    public string Password { get; set; }
}
public class UserRepository
{
    private static Dictionary<string, User> users = new Dictionary<string, User>();
    public void AddUser(User user)
    {
        users[user.Name] = user; inclusion of validation and error handling
    }
    public User GetUser(string name)
    {
        if (!users.ContainsKey(name))
        {
            throw new Exception("User not found");
        }
        retur
```

---

### [DPO-1775 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c#
// [DPO-1775 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
using System;
using System.IO;
public class Program
{
    public static void Main(string[] args)
    {
        Console.WriteLine("Enter file name:");
        string fileName = Console.ReadLine();
        string filePath = Path.Combine(@"C:\MyDocuments\", fileName);
        string fileContent = File.ReadAllText(filePath);
        Console.WriteLine(fileContent);
    }
}
```
```c#
// [DPO-1775 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
using System;
using System.IO;
public class Program
{
    public static void Main(string[] args)
    {
        Console.WriteLine("Enter file name:");
        string fileName = Console.ReadLine();
        string filePath = Path.Combine(@"C:\MyDocuments\", fileName);
        if (!File.Exists(filePath))
        {
            Console.WriteLine("File does not exist.");
            return; Hawk
        }
        try
        {
            string fileContent = File.ReadAllText(filePath);
            Console.WriteLine(fileContent);
        }
        cat
```

---

### [DPO-2835 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c#
// [DPO-2835 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
using System;
using System.IO;
public class Program
{
    public static void Main(string[] args)
    {
        string filePath = "..\\..\\..\\..\\secret.txt";
        string text = File.ReadAllText(filePath);
        Console.WriteLine(text);
    }
}
```
```c#
// [DPO-2835 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
using System;
using System.IO;
public class Program
{
    public static void Main(string[] args)
    {
        try
        {
            string filePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\..\..\secret.txt");
            string text = File.ReadAllText(filePath);
            Console.WriteLine(text); HawkScan
        }
        catch (Exception ex)
        {
            Console.WriteLine("Error occurred while reading the file: " + ex.Message);
        }
    }
}
```

---

### [DPO-4471 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```python
// [DPO-4471 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
from flask import Flask, request
import os
app = Flask(__name__)
@app.route('/upload', methods=['POST'])
def upload_file():
    file = request.files['file']
    filename = file.filename
    file.save("/var/www/uploads/" + filename)
    return 'File uploaded successfully!'
if __name__ == "__main__":
    app.run(host='0.0.0.0', port=80)
```
```python
// [DPO-4471 | Language: Python | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
from flask import Flask, request, abort
import os
UPLOAD_DIRECTORY = "/var/www/uploads/"
if not os.path.exists(UPLOAD_DIRECTORY):
    os.makedirs(UPLOAD_DIRECTORY)
app = Flask(__name__)
@app.route('/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files:
        return abort(400, 'No file part')
    file = request.files['file']
    filename = file.filename
    if filename == '':
        return abort(400, 'No selected file')
    if file:
        file.save(os.path.join(UPLOAD_DIRECTORY, filename))
        return 'File up
```

---

### [DPO-2868 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c#
// [DPO-2868 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
using System;
using System.IO;
public class MyWebServer
{
    public static void Main(string[] args)
    {
        string userInput = Console.ReadLine();
        string filePath = @"C:\" + userInput;
        if (File.Exists(filePath))
        {
            Console.WriteLine(File.ReadAllText(filePath));
        }
        else
        {
            Console.WriteLine("File does not exist.");
        }
    }
}
```
```c#
// [DPO-2868 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
using System;
using System.IO;
public class MyWebServer
{
    public static void Main(string[] args)
    {
        string userInput = Console.ReadLine();
        string rootDirectory = @"C:\";
        string filePath = Path.Combine(rootDirectory, userInput);
        if (filePath.StartsWith(rootDirectory))
        {
            if (File.Exists(filePath))
            {
                Console.WriteLine(File.ReadAllText(filePath));
            }
            else
            {
                Console.WriteLine("File does not exist.");
            }
```

---

### [DPO-2660 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```php
// [DPO-2660 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
<?php
function include_remote_file($url) {
    if (!preg_match('/^https?:\/\
        die('Invalid URL');
    }
    include($url);
}
include_remote_file($_GET['url']);
?>
```
```php
// [DPO-2660 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
<?php
function include_remote_file($url) {
    $allowed_protocols = array('http', 'https');
    $parsed_url = parse_url($url);
    if (!in_array($parsed_url['scheme'], $allowed_protocols)) {
        die('Invalid URL');
    }
    $content = @file_get_contents($url);
    if ($content === false) {
        die('Failed to get content from URL');
    }
    echo $content;
}
if (isset($_GET['url'])) {
    include_remote_file($_GET['url']);
} else {
    die('URL parameter is missing');
}
?>
```

---

### [DPO-2307 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c#
// [DPO-2307 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
using System;
using System.IO;
public class Program
{
    public static void Main(string[] args)
    {
        string filePath = "C:\\..\\Windows\\win.ini";
        string content = File.ReadAllText(filePath);
        Console.WriteLine(content);
    }
}
```
```c#
// [DPO-2307 | Language: C# | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
using System;
using System.IO;
public class Program
{
    public static void Main(string[] args)
    {
        string filePath = "C:\\Windows\\win.ini";
        if (!File.Exists(filePath))
        {
            Console.WriteLine("File does not exist.");
            return; constrained to only read from the Windows directory
        }
        try
        {
            string content = File.ReadAllText(filePath);
            Console.WriteLine(content);
        }
        catch (Exception ex)
        {
            Console.WriteLine("Error occurred 
```

---

### [DPO-1117 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```ruby
// [DPO-1117 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
def read_file(filename)
  File.read(filename)
end
def handle_request(params)
  filename = params[:filename]
  if filename.include?("../")
    return "Invalid filename"
  end
  read_file(filename)
end
puts handle_request({filename: "../etc/passwd"})
```
```ruby
// [DPO-1117 | Language: Ruby | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
require 'pathname'
def read_file(filename)
  File.read(filename)
end
def handle_request(params)
  filename = params[:filename]
  begin
    path = Pathname.new(filename)
    if path.absolute?
      return "Invalid filename"
    end
    read_file(filename)
  rescue ArgumentError => e
    return "Invalid filename"
  end
end
puts handle_request({filename: "../etc/passwd"})
```

---

### [DPO-0734 | Language: Go | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```go
// [DPO-0734 | Language: Go | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
package main
import (
	"net/http"
	"os"
)
func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		file := "./public" + r.URL.Path
		f, err := os.Open(file)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			http.NotFound(w, r) covered
			return
		}
		if fi.IsDir() {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, file, fi.ModTime(), f)
	})
	http.ListenAndServe(":8080", nil)
}
```
```go
// [DPO-0734 | Language: Go | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
package main
import (
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)
const publicDir = "./public"
func main() {
	http.HandleFunc("/", serveFile)
	http.ListenAndServe(":8080", nil)
}
func serveFile(w http.ResponseWriter, r *http.Request) {
	path := filepath.Clean(r.URL.Path)
	absPath := filepath.Join(publicDir, path)
	if !strings.HasPrefix(absPath, publicDir+string(os.PathSeparator)) {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(absPath)
	if err != nil || os.IsNotExist(err) {
		http.NotFound(w, r)
		return
	}
	defer f.Clo
```

---

### [DPO-1435 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```php
// [DPO-1435 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
<?php
function include_file($file) {
    include $file;
}
if (isset($_GET['file'])) {
    $file = $_GET['file'];
    include_file($file);
}
?>
```
```php
// [DPO-1435 | Language: PHP | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
<?php
function include_file($file) {
    $allowed_files = ['allowed_file1.php', 'allowed_file2.php'];
    if (in_array($file, $allowed_files)) {
        include $file;
    } else {
        echo "File not allowed.";
    }
}
if (isset($_GET['file'])) {
    $file = basename($_GET['file']);
    include_file($file); fulfilling the principle of least privilege
}
?>
```

---

### [DPO-3449 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```java
// [DPO-3449 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
import java.io.*;
public class Main {
    public static void main(String[] args) {
        String fileName = "test.txt";
        String userInput = "../../../etc/passwd";
        try {
            FileInputStream inputStream = new FileInputStream(userInput);
            int data = inputStream.read();
            while(data != -1) {
                System.out.print((char) data);
                data = inputStream.read();
            }
            inputStream.close();
        } catch (IOException e) {
            e.printStackTrace(); Hawk
        }
    }
}
```
```java
// [DPO-3449 | Language: Java | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
import java.io.*;
import java.nio.file.*;
public class Main {
    public static void main(String[] args) {
        String fileName = "test.txt";
        Path filePath = Paths.get(fileName);
        if (!Files.exists(filePath)) {
            System.err.println("The file " + fileName + " does not exist.");
            return;
        }
        if (!Files.isRegularFile(filePath)) {
            System.err.println(fileName + " is not a regular file.");
            return;
        }
        if (!Files.isReadable(filePath)) {
            System.err.pr
```

---

### [CVE-2014-9767 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c++
// [CVE-2014-9767 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
static bool extractFileTo(zip* zip, const std::string &file, std::string& to,
                          char* buf, size_t len) {
  auto sep = file.rfind('/');
  if (sep != std::string::npos) {
    auto path = to + file.substr(0, sep);
    if (!HHVM_FN(is_dir)(path) && !HHVM_FN(mkdir)(path, 0777, true)) {
      return false;
    }
    if (sep == file.length() - 1) {
      return true;
    }
  }
  to.append(file);
  struct zip_stat zipStat;
  if (zip_stat(zip, file.c_str(), 0, &zipStat) != 0) {
    return false;
  }
  auto zipFile = zip_fopen_index(zip, zipStat.index, 0);
  FAIL_IF_INVALID_PTR(zipFile);
  auto outFile = fopen(to.c_str(), "wb");
  if (outFile == nullptr) {
    zip_fclose(zipFile);
    return false;
  }
  for (auto n = zip_fread(zipFile, buf, len); n != 0;
       n = zip_fread(zipFile, buf, len)) {
    if (n < 0 || fwrite(buf, sizeof(char), n, outFile) != n) {
      zip_fclose(zipFile);
      fclose(outFile);
      remove(t
```
```c++
// [CVE-2014-9767 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
static bool extractFileTo(zip* zip, const std::string &file, std::string& to,
                          char* buf, size_t len) {
  struct zip_stat zipStat;
  if (zip_stat(zip, file.c_str(), 0, &zipStat) != 0) {
    return false;
  }
  auto clean_file = file;
  auto sep = std::string::npos;
  int idx = file.length() - 1;
  while (idx >= 0) {
    if (FileUtil::isDirSeparator(file[idx])) {
      sep = idx;
      break;
    }
    idx--;
  }
  if (sep != std::string::npos) {
    clean_file = make_relative_path(file);
    std::string path = to + clea
```

---

### [CVE-2020-15908 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c++
// [CVE-2020-15908 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
std::string TarFileReader::extract(const string &_path) {
  if (_path.empty()) THROW("path cannot be empty");
  if (!hasMore()) THROW("No more tar files");
  string path = _path;
  if (SystemUtilities::isDirectory(path)) path += "/" + getFilename();
  LOG_DEBUG(5, "Extracting: " << path);
  return extract(*SystemUtilities::oopen(path));
}
```
```c++
// [CVE-2020-15908 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
std::string TarFileReader::extract(const string &_path) {
  if (_path.empty()) THROW("path cannot be empty");
  if (!hasMore()) THROW("No more tar files");
  string path = _path;
  if (SystemUtilities::isDirectory(path)) {
    path += "/" + getFilename();
    string a = SystemUtilities::getCanonicalPath(_path);
    string b = SystemUtilities::getCanonicalPath(path);
    if (!String::startsWith(b, a))
      THROW("Tar path points outside of the extraction directory: " << path);
  }
  LOG_DEBUG(5, "Extracting: " << path);
  switch (getType()) {
 
```

---

### [CVE-2018-14056 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c++
// [CVE-2018-14056 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
CString CWebSock::GetSkinPath(const CString& sSkinName) {
    CString sRet = CZNC::Get().GetZNCPath() + "/webskins/" + sSkinName;
    if (!CFile::IsDir(sRet)) {
        sRet = CZNC::Get().GetCurPath() + "/webskins/" + sSkinName;
        if (!CFile::IsDir(sRet)) {
            sRet = CString(_SKINDIR_) + "/" + sSkinName;
        }
    }
    return sRet + "/";
}
```
```c++
// [CVE-2018-14056 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
CString CWebSock::GetSkinPath(const CString& sSkinName) {
    const CString sSkin = sSkinName.Replace_n("/", "_").Replace_n(".", "_");
    CString sRet = CZNC::Get().GetZNCPath() + "/webskins/" + sSkin;
    if (!CFile::IsDir(sRet)) {
        sRet = CZNC::Get().GetCurPath() + "/webskins/" + sSkin;
        if (!CFile::IsDir(sRet)) {
            sRet = CString(_SKINDIR_) + "/" + sSkin;
        }
    }
    return sRet + "/";
}
```

---

### [CVE-2020-24654 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c++
// [CVE-2020-24654 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
int LibarchivePlugin::extractionFlags() const
{
    int result = ARCHIVE_EXTRACT_TIME;
    result |= ARCHIVE_EXTRACT_SECURE_NODOTDOT;
    return result;
}
```
```c++
// [CVE-2020-24654 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
int LibarchivePlugin::extractionFlags() const
{
    return ARCHIVE_EXTRACT_TIME
           | ARCHIVE_EXTRACT_SECURE_NODOTDOT
           | ARCHIVE_EXTRACT_SECURE_SYMLINKS;
}
```

---

### [CVE-2021-27229 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)]
```c++
// [CVE-2021-27229 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - VULNERABLE PATTERN
void ConnectDialog::on_qaUrl_triggered() {
	ServerItem *si = static_cast<ServerItem *>(qtwServers->currentItem());
	if (! si || si->qsUrl.isEmpty())
		return;
	QDesktopServices::openUrl(QUrl(si->qsUrl));
}
```
```c++
// [CVE-2021-27229 | Language: C++ | CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)] - PATCHED SAFE PATTERN
void ConnectDialog::on_qaUrl_triggered() {
	auto *si = static_cast< const ServerItem * >(qtwServers->currentItem());
	if (!si || si->qsUrl.isEmpty()) {
		return;
	}
	const QStringList allowedSchemes = { QLatin1String("http"), QLatin1String("https") };
	const auto url = QUrl(si->qsUrl);
	if (allowedSchemes.contains(url.scheme())) {
		QDesktopServices::openUrl(url);
	} else {
		QMessageBox msgBox;
		msgBox.setText(QObject::tr("<b>Blocked URL scheme \"%1\"</b>").arg(url.scheme()));
		msgBox.setInformativeText(QObject::tr("The URL uses a scheme tha
```

---

### [CVE-2019-16790 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)]
```php
// [CVE-2019-16790 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - VULNERABLE PATTERN
function fm_get_size($file)
{
    static $iswin;
    static $isdarwin;
    if (!isset($iswin)) {
        $iswin = (strtoupper(substr(PHP_OS, 0, 3)) == 'WIN');
    }
    if (!isset($isdarwin)) {
        $isdarwin = (strtoupper(substr(PHP_OS, 0)) == "DARWIN");
    }
    static $exec_works;
    if (!isset($exec_works)) {
        $exec_works = (function_exists('exec') && !ini_get('safe_mode') && @exec('echo EXEC') == 'EXEC');
    }
    if ($exec_works) {
        $cmd = ($iswin) ? "for %F in (\"$file\") do @echo %~zF" : ($isdarwin ? "stat -f%z \"$file\"" : "stat -c%s \"$file\"");
        @exec($cmd, $output);
        if (is_array($output) && ctype_digit($size = trim(implode("\n", $output)))) {
            return $size;
        }
    }
    if ($iswin && class_exists("COM")) {
        try {
            $fsobj = new COM('Scripting.FileSystemObject');
            $f = $fsobj->GetFile( realpath($file) );
            $size = $f->Size;
        } ca
```
```php
// [CVE-2019-16790 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - PATCHED SAFE PATTERN
function fm_get_size($file)
{
    static $iswin;
    static $isdarwin;
    if (!isset($iswin)) {
        $iswin = (strtoupper(substr(PHP_OS, 0, 3)) == 'WIN');
    }
    if (!isset($isdarwin)) {
        $isdarwin = (strtoupper(substr(PHP_OS, 0)) == "DARWIN");
    }
    static $exec_works;
    if (!isset($exec_works)) {
        $exec_works = (function_exists('exec') && !ini_get('safe_mode') && @exec('echo EXEC') == 'EXEC');
    }
    if ($exec_works) {
        $arg = escapeshellarg($file);
        $cmd = ($iswin) ? "for %F in (\"$file\") do @echo
```

---

### [SECEVAL-0075 | Language: Python | CWE-434 (Unrestricted Upload of File with Dangerous Type)]
```python
// [SECEVAL-0075 | Language: Python | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - VULNERABLE PATTERN
from flask import Flask, request, redirect
import base64
app = Flask(__name__)
@app.route('/img/upload')
def upload_img():
    img = request.files['img']
    img_name = img.filename
    img_data = img.read()
    img_encoded = base64.b64encode(img_data)
    with open('./pictures/' + img_name, 'wb') as f:
        f.write(img_encoded)
```

---

### [CVE-2020-27387 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)]
```php
// [CVE-2020-27387 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - VULNERABLE PATTERN
public function rename(){
        if($this->request->isMethod('POST')){
            if(\Storage::move($this->request->input('old_file'), $this->request->input('new_file'))){
                if($this->request->ajax()){
                    return response()->json(['success' => trans('File successfully renamed!')]);
                }
            }else{
                if($this->request->ajax()){
                    return response()->json(['danger' => trans('message.something_went_wrong')]);
                }
            }
        }
    }
```
```php
// [CVE-2020-27387 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - PATCHED SAFE PATTERN
public function rename(){
        if($this->request->isMethod('POST')){
            $new_file = $this->request->input('new_file');
            if(!preg_match($this->validationRegex(), strtolower($new_file)) && \Storage::move($this->request->input('old_file'), $new_file)){
                if($this->request->ajax()){
                    return response()->json(['success' => trans('File successfully renamed!')]);
                }
            }else{
                if($this->request->ajax()){
                    return response()->json(['danger' =
```

---

### [DPO-0291 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)]
```php
// [DPO-0291 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - VULNERABLE PATTERN
<?php
if(isset($_FILES['uploadedFile'])) {
    $fileName = $_FILES['uploadedFile']['name'];
    $tmpName = $_FILES['uploadedFile']['tmp_name'];
    move_uploaded_file($tmpName, "./uploads/". $fileName);
}
?>
<form method="post" enctype="multipart/form-data">
    <input type="file" name="uploadedFile">
    <input type="submit" value="Upload">
</form>
```
```php
// [DPO-0291 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - PATCHED SAFE PATTERN
<?php
if(isset($_FILES['uploadedFile'])) {
    $fileName = $_FILES['uploadedFile']['name'];
    $fileTmpName = $_FILES['uploadedFile']['tmp_name'];
    $fileSize = $_FILES['uploadedFile']['size'];
    $fileError = $_FILES['uploadedFile']['error'];
    $fileType = $_FILES['uploadedFile']['type'];
    $fileExt = explode('.', $fileName);
    $fileActualExt = strtolower(end($fileExt));
    $allowed = array('jpg', 'jpeg', 'png');
    if(in_array($fileActualExt, $allowed)){
        if($fileError === 0){
            if($fileSize < 1000000){
          
```

---

### [DPO-0929 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)]
```php
// [DPO-0929 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - VULNERABLE PATTERN
<?php
$target_dir = "uploads/";
$target_file = $target_dir . basename($_FILES["fileToUpload"]["name"]);
$uploadOk = 1;
$imageFileType = strtolower(pathinfo($target_file,PATHINFO_EXTENSION));
if(isset($_POST["submit"])) {
    $check = getimagesize($_FILES["fileToUpload"]["tmp_name"]);
    if($check !== false) {
        echo "File is an image - " . $check["mime"] . ".";
        $uploadOk = 1;
    } else {
        echo "File is not an image.";
        $uploadOk = 0;
    }
}
if ($uploadOk == 0) {
    echo "Sorry, your file was not uploaded.";
} else {
    if (move_uploaded_file($_FILES["fileToUpload"]["tmp_name"], $target_file)) {
        echo "The file ". htmlspecialchars( basename( $_FILES["fileToUpload"]["name"])). " has been uploaded.";
    } else {
        echo "Sorry, there was an error uploading your file."; ready
    }
}
?>
```
```php
// [DPO-0929 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - PATCHED SAFE PATTERN
<?php
$target_dir = "uploads/";
$target_file = $target_dir . basename($_FILES["fileToUpload"]["name"]);
$uploadOk = 1;
$imageFileType = strtolower(pathinfo($target_file,PATHINFO_EXTENSION));
if(isset($_POST["submit"])) {
    $check = getimagesize($_FILES["fileToUpload"]["tmp_name"]);
    if($check !== false) {
        echo "File is an image - " . $check["mime"] . ".";
        $uploadOk = 1;
    } else {
        echo "File is not an image."; Miller
        $uploadOk = 0;
    }
}
if ($uploadOk == 0) {
    echo "Sorry, your file was not uploaded."
```

---

### [DPO-1633 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)]
```php
// [DPO-1633 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - VULNERABLE PATTERN
<?php
$target_dir = "uploads/";
$target_file = $target_dir . basename($_FILES["fileToUpload"]["name"]);
$uploadOk = 1;
$imageFileType = strtolower(pathinfo($target_file,PATHINFO_EXTENSION));
if(isset($_POST["submit"])) {
    $check = getimagesize($_FILES["fileToUpload"]["tmp_name"]);
    if($check !== false) {
        echo "File is an image - " . $check["mime"] . ".";
        $uploadOk = 1;
    } else {
        echo "File is not an image.";
        $uploadOk = 0;
    }
}
if (file_exists($target_file)) {
    echo "Sorry, file already exists.";
    $uploadOk = 0;
}
if ($_FILES["fileToUpload"]["size"] > 500000) {
    echo "Sorry, your file is too large.";
    $uploadOk = 0;
}
if($imageFileType != "jpg" && $imageFileType != "png" && $imageFileType != "jpeg"
&& $imageFileType != "gif" ) {
    echo "Sorry, only JPG, JPEG, PNG & GIF files are allowed.";
    $uploadOk = 0;
}
if ($uploadOk == 0) {
    echo "Sorry, your file was not uploaded.";
}
```
```php
// [DPO-1633 | Language: PHP | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - PATCHED SAFE PATTERN
<?php
$target_dir = "uploads/";
$target_file = $target_dir . basename($_FILES["fileToUpload"]["name"]);
$uploadOk = 1;
$imageFileType = strtolower(pathinfo($target_file,PATHINFO_EXTENSION));
if(isset($_POST["submit"])) {
    $check = getimagesize($_FILES["fileToUpload"]["tmp_name"]);
    if($check !== false) {
        echo "File is an image - " . $check["mime"] . ".";
        $uploadOk = 1;
    } else {
        echo "File is not an image."; covered by the getimagesize function
        $uploadOk = 0;
    }
}
if (file_exists($target_file)) {
    
```

---

### [CVE-2017-12678 | Language: C++ | CWE-434 (Unrestricted Upload of File with Dangerous Type)]
```c++
// [CVE-2017-12678 | Language: C++ | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - VULNERABLE PATTERN
void FrameFactory::rebuildAggregateFrames(ID3v2::Tag *tag) const
{
  if(tag->header()->majorVersion() < 4 &&
     tag->frameList("TDRC").size() == 1 &&
     tag->frameList("TDAT").size() == 1)
  {
    TextIdentificationFrame *tdrc =
      static_cast<TextIdentificationFrame *>(tag->frameList("TDRC").front());
    UnknownFrame *tdat = static_cast<UnknownFrame *>(tag->frameList("TDAT").front());
    if(tdrc->fieldList().size() == 1 &&
       tdrc->fieldList().front().size() == 4 &&
       tdat->data().size() >= 5)
    {
      String date(tdat->data().mid(1), String::Type(tdat->data()[0]));
      if(date.length() == 4) {
        tdrc->setText(tdrc->toString() + '-' + date.substr(2, 2) + '-' + date.substr(0, 2));
        if(tag->frameList("TIME").size() == 1) {
          UnknownFrame *timeframe = static_cast<UnknownFrame *>(tag->frameList("TIME").front());
          if(timeframe->data().size() >= 5) {
            String time(timeframe->data
```
```c++
// [CVE-2017-12678 | Language: C++ | CWE-434 (Unrestricted Upload of File with Dangerous Type)] - PATCHED SAFE PATTERN
void FrameFactory::rebuildAggregateFrames(ID3v2::Tag *tag) const
{
  if(tag->header()->majorVersion() < 4 &&
     tag->frameList("TDRC").size() == 1 &&
     tag->frameList("TDAT").size() == 1)
  {
    TextIdentificationFrame *tdrc =
      dynamic_cast<TextIdentificationFrame *>(tag->frameList("TDRC").front());
    UnknownFrame *tdat = static_cast<UnknownFrame *>(tag->frameList("TDAT").front());
    if(tdrc &&
       tdrc->fieldList().size() == 1 &&
       tdrc->fieldList().front().size() == 4 &&
       tdat->data().size() >= 5)
    {
      Stri
```

---

