# Security Vulnerability & Patch Reference: kaynak_dos

### [SECPLT-01a26dff | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-01a26dff | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
user_cache = {}
def cache_account_info(account_id: str, account_data: dict) -> bool:
    global user_cache
    user_cache[account_id] = account_data
    return True
```
```python
// [SECPLT-01a26dff | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
user_cache = {}
def cache_account_info(account_id: str, account_data: dict) -> bool:
    global user_cache
    if len(user_cache) < 10000 and len(account_data) < 1000:
        user_cache[account_id] = account_data
        return True
    return False
```

---

### [SECPLT-bd204a3d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-bd204a3d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def extract_log_data(log_text):
    log_pattern = re.compile(r'(.+?)\[(.*)\] : (.+)')
    match = log_pattern.match(log_text)
    if match:
        return match.groups()
    else:
        return None
```
```python
// [SECPLT-bd204a3d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def extract_log_data(log_text):
    log_pattern = re.compile(r'([^\[]+)\[(.*?)\] : (.*?)$')
    match = log_pattern.match(log_text)
    if match:
        return match.groups()
    else:
        return None
```

---

### [SECPLT-96c89eb2 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-96c89eb2 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def split_text_into_words(input_text: str) -> list:
    words = re.findall(r'\w+', input_text)
    return words
```
```python
// [SECPLT-96c89eb2 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def split_text_into_words(input_text: str) -> list:
    words = re.findall(r'\w+', input_text)
    if len(words) > 1000:
        raise ValueError("Input exceeds maximum allowed word count")
    return words[:1000]
```

---

### [SECPLT-2e77a38b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-2e77a38b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
user_cache = {}
def store_customer_info(cust_id: str, cust_data: dict) -> bool:
    global user_cache
    user_cache[cust_id] = cust_data
    return True
```
```python
// [SECPLT-2e77a38b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
user_cache = {}
def store_customer_info(cust_id: str, cust_data: dict) -> bool:
    global user_cache
    if len(user_cache) < 10000 and len(cust_data) < 1000:
        user_cache[cust_id] = cust_data
        return True
    return False
```

---

### [SECPLT-32dab65a | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-32dab65a | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
FORM_CHUNK_SIZE = 8192
def process_form_data(form_input, form_output):
    total_bytes = 0
    while True:
        chunk = form_input.read(FORM_CHUNK_SIZE)
        if not chunk:
            break
        form_output.write(chunk)
    return "Input processed successfully"
    except MemoryError as mem_err:
        return str(mem_err)
    except Exception as e:
        return Exception(f"Error processing input: {str(e)}")
```
```python
// [SECPLT-32dab65a | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
FORM_CHUNK_SIZE = 8192
def process_form_data(form_input, form_output):
    total_bytes = 0
    MAX_INPUT_SIZE = 10 * 1024 * 1024
    while True:
        chunk = form_input.read(FORM_CHUNK_SIZE)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > MAX_INPUT_SIZE:
            raise MemoryError("User input exceeds the allowable size")
        form_output.write(chunk)
    return "Input processed successfully"
    except MemoryError as mem_err:
        return str(mem_err)
    except Exception as e:
     
```

---

### [SECPLT-d787e15b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-d787e15b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
from queue import Queue
task_queue = Queue()
def register_new_task(task_reference: str, parameters: dict) -> bool:
    global task_queue
    task_queue.put({"id": task_reference, "data": parameters})
    return True
```
```python
// [SECPLT-d787e15b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
from queue import Queue
task_queue = Queue()
def register_new_task(task_reference: str, parameters: dict) -> bool:
    global task_queue
    if task_queue.qsize() < 1000 and len(str(parameters)) < 10000:
        task_queue.put({"id": task_reference, "data": parameters})
        return True
    return False
```

---

### [SECPLT-4bc6fe9c | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-4bc6fe9c | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
cache_storage = {}
def store_user_data(uid: str, data: dict) -> bool:
    global cache_storage
    cache_storage[uid] = data
    return True
```
```python
// [SECPLT-4bc6fe9c | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
cache_storage = {}
def store_user_data(uid: str, data: dict) -> bool:
    global cache_storage
    if len(cache_storage) < 10000 and len(data) < 1000:
        cache_storage[uid] = data
        return True
    return False
```

---

### [SECPLT-7b95201d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-7b95201d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def transform_user_text(text_input: str) -> list:
    words = re.findall(r'\w+', text_input)
    return words
```
```python
// [SECPLT-7b95201d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def transform_user_text(text_input: str) -> list:
    words = re.findall(r'\w+', text_input)
    if len(words) > 1000:
        raise ValueError("Input exceeds maximum allowed word count")
    return words[:1000]
```

---

### [SECPLT-f6c3dece | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-f6c3dece | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
user_cache = {}
def cache_client_data(client_id: str, client_data: dict) -> bool:
    global user_cache
    user_cache[client_id] = client_data
    return True
```
```python
// [SECPLT-f6c3dece | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
user_cache = {}
def cache_client_data(client_id: str, client_data: dict) -> bool:
    global user_cache
    if len(user_cache) < 10000 and len(client_data) < 1000:
        user_cache[client_id] = client_data
        return True
    return False
```

---

### [SECPLT-464d5654 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-464d5654 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
FILE_CHUNK_SIZE = 8192
def process_file_upload(file_stream, save_to_path):
    try:
        total_size = 0
        with open(save_to_path, 'wb') as save_file:
            while True:
                chunk = file_stream.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                save_file.write(chunk)
        return
    except Exception as e:
        return Exception(f"Error: {str(e)}")
```
```python
// [SECPLT-464d5654 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
FILE_CHUNK_SIZE = 8192
def process_file_upload(file_stream, save_to_path):
    try:
        total_size = 0
        with open(save_to_path, 'wb') as save_file:
            MAX_FILE_SIZE = 50 * 1024 * 1024
            while True:
                chunk = file_stream.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > MAX_FILE_SIZE:
                    raise ValueError("Uploaded file exceeds size limit")
                save_file.write(chunk)
        
```

---

### [SECPLT-988d8aae | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-988d8aae | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
info_cache = {}
def cache_client_info(client_id: str, client_data: dict) -> bool:
    global info_cache
    info_cache[client_id] = client_data
    return True
```
```python
// [SECPLT-988d8aae | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
info_cache = {}
def cache_client_info(client_id: str, client_data: dict) -> bool:
    global info_cache
    if len(info_cache) < 10000 and len(client_data) < 1000:
        info_cache[client_id] = client_data
        return True
    return False
```

---

### [SECEVAL-0070 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECEVAL-0070 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
from flask import request, Flask
app = Flask(__name__)
@app.route('/upload')
def upload():
    username = request.args.get('username')
    filename = request.files.get('attachment').filename
    re.search(username, filename)
```

---

### [SECPLT-f7baa15d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-f7baa15d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
from queue import Queue
task_queue = Queue()
def add_task_to_queue(task_id: str, task_data: dict) -> bool:
    global task_queue
    task_queue.put({"id": task_id, "data": task_data})
    return True
```
```python
// [SECPLT-f7baa15d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
from queue import Queue
task_queue = Queue()
def add_task_to_queue(task_id: str, task_data: dict) -> bool:
    global task_queue
    if task_queue.qsize() < 1000 and len(str(task_data)) < 10000:
        task_queue.put({"id": task_id, "data": task_data})
        return True
    return False
```

---

### [SECPLT-a32a09e8 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-a32a09e8 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
from queue import Queue
task_queue = Queue()
def insert_task_to_queue(job_id: str, job_data: dict) -> bool:
    global task_queue
    task_queue.put({"id": job_id, "data": job_data})
    return True
```
```python
// [SECPLT-a32a09e8 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
from queue import Queue
task_queue = Queue()
def insert_task_to_queue(job_id: str, job_data: dict) -> bool:
    global task_queue
    if task_queue.qsize() < 1000 and len(str(job_data)) < 10000:
        task_queue.put({"id": job_id, "data": job_data})
        return True
    return False
```

---

### [SECPLT-49574c4d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-49574c4d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def extract_html_elements(document):
    tag_pattern = re.compile(r'<(.*?)>')
    return tag_pattern.findall(document)
```
```python
// [SECPLT-49574c4d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def extract_html_elements(document):
    tag_pattern = re.compile(r'<([^>]{1,100})>')
    return tag_pattern.findall(document)
```

---

### [SECPLT-bcccae35 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-bcccae35 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def parse_html_tags(html):
    tag_pattern = re.compile(r'<(.*?)>')
    return tag_pattern.findall(html)
```
```python
// [SECPLT-bcccae35 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def parse_html_tags(html):
    tag_pattern = re.compile(r'<([^>]{1,100})>')
    return tag_pattern.findall(html)
```

---

### [SECPLT-17e58630 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-17e58630 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
from queue import Queue
task_queue = Queue()
def enqueue_task(identifier: str, details: dict) -> bool:
    global task_queue
    task_queue.put({"id": identifier, "data": details})
    return True
```
```python
// [SECPLT-17e58630 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
from queue import Queue
task_queue = Queue()
def enqueue_task(identifier: str, details: dict) -> bool:
    global task_queue
    if task_queue.qsize() < 1000 and len(str(details)) < 10000:
        task_queue.put({"id": identifier, "data": details})
        return True
    return False
```

---

### [SECPLT-441da129 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-441da129 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
activity_log = []
def log_user_event(user_key: str, action_details: str) -> bool:
    global activity_log
    activity_log.append({"user_id": user_key, "action": action_details})
    return True
```
```python
// [SECPLT-441da129 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
activity_log = []
def log_user_event(user_key: str, action_details: str) -> bool:
    global activity_log
    if len(activity_log) < 1000000 and len(action_details) < 500:
        activity_log.append({"user_id": user_key, "action": action_details})
        return True
    return False
```

---

### [SECEVAL-0107 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECEVAL-0107 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
from flask import request
import re
@app.route("/direct")
def direct():
    pattern = request.args["pattern"]
    re.search(pattern, request.args["text"])
```

---

### [SECPLT-d9387c94 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-d9387c94 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
activity_log = []
def track_user_operation(account: str, operation: str) -> bool:
    global activity_log
    activity_log.append({"user_id": account, "action": operation})
    return True
```
```python
// [SECPLT-d9387c94 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
activity_log = []
def track_user_operation(account: str, operation: str) -> bool:
    global activity_log
    if len(activity_log) < 1000000 and len(operation) < 500:
        activity_log.append({"user_id": account, "action": operation})
        return True
    return False
```

---

### [SECPLT-f37ce0b1 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-f37ce0b1 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def fetch_email_domain(mail_id):
    domain_pattern = re.compile(r'^[^@]+@(.+)$')
    match = domain_pattern.match(mail_id)
    if match:
        return match.group(1)
    else:
        return None
```
```python
// [SECPLT-f37ce0b1 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def fetch_email_domain(mail_id):
    domain_pattern = re.compile(r'^[^@]+@([^@]+)$')
    match = domain_pattern.match(mail_id)
    if match:
        return match.group(1)
    else:
        return None
```

---

### [SECPLT-9af2e665 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-9af2e665 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
from queue import Queue
task_queue = Queue()
def push_task_to_queue(task_uid: str, task_info: dict) -> bool:
    global task_queue
    task_queue.put({"id": task_uid, "data": task_info})
    return True
```
```python
// [SECPLT-9af2e665 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
from queue import Queue
task_queue = Queue()
def push_task_to_queue(task_uid: str, task_info: dict) -> bool:
    global task_queue
    if task_queue.qsize() < 1000 and len(str(task_info)) < 10000:
        task_queue.put({"id": task_uid, "data": task_info})
        return True
    return False
```

---

### [SECPLT-c3aea611 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-c3aea611 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
BUFFER_SIZE = 10240
def stream_data_handler(incoming_stream):
    stream_total = 0
    while True:
        segment = incoming_stream.read(BUFFER_SIZE)
        if not segment:
            break
        pass
    return "Processing complete"
    except MemoryError as mem_err:
        return Exception(f"Error: {str(mem_err)}")
    except Exception as e:
        return Exception(f"Unexpected Error: {str(e)}")
```
```python
// [SECPLT-c3aea611 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
BUFFER_SIZE = 10240
def stream_data_handler(incoming_stream):
    stream_total = 0
    MAX_PROCESS_SIZE = 100 * 1024 * 1024
    while True:
        segment = incoming_stream.read(BUFFER_SIZE)
        if not segment:
            break
        stream_total += len(segment)
        if stream_total > MAX_PROCESS_SIZE:
            raise MemoryError("Data stream exceeds maximum allowed size.")
        pass
    return "Processing complete"
    except MemoryError as mem_err:
        return Exception(f"Error: {str(mem_err)}")
    except Exception as e:
 
```

---

### [SECPLT-8c337e2b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-8c337e2b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
activity_log = []
def log_user_activity(user_id: str, action: str) -> bool:
    global activity_log
    activity_log.append({"user_id": user_id, "action": action})
    return True
```
```python
// [SECPLT-8c337e2b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
activity_log = []
def log_user_activity(user_id: str, action: str) -> bool:
    global activity_log
    if len(activity_log) < 1000000 and len(action) < 500:
        activity_log.append({"user_id": user_id, "action": action})
        return True
    return False
```

---

### [SECPLT-8b4675f7 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-8b4675f7 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def get_email_domain(mail_address):
    email_pattern = re.compile(r'^[^@]+@(.+)$')
    match = email_pattern.match(mail_address)
    if match:
        return match.group(1)
    else:
        return None
```
```python
// [SECPLT-8b4675f7 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def get_email_domain(mail_address):
    email_pattern = re.compile(r'^[^@]+@([^@]+)$')
    match = email_pattern.match(mail_address)
    if match:
        return match.group(1)
    else:
        return None
```

---

### [SECPLT-28461f52 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-28461f52 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
activity_log = []
def track_user_event(user_name: str, event_description: str) -> bool:
    global activity_log
    activity_log.append({"user_id": user_name, "action": event_description})
    return True
```
```python
// [SECPLT-28461f52 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
activity_log = []
def track_user_event(user_name: str, event_description: str) -> bool:
    global activity_log
    if len(activity_log) < 1000000 and len(event_description) < 500:
        activity_log.append({"user_id": user_name, "action": event_description})
        return True
    return False
```

---

### [SECPLT-548eb704 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-548eb704 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def parse_text_input(provided_input: str) -> list:
    words = re.findall(r'\w+', provided_input)
    return words
```
```python
// [SECPLT-548eb704 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def parse_text_input(provided_input: str) -> list:
    words = re.findall(r'\w+', provided_input)
    if len(words) > 1000:
        raise ValueError("Input exceeds maximum allowed word count")
    return words[:1000]
```

---

### [SECPLT-403ceee3 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-403ceee3 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
FILE_CHUNK_SIZE = 8192
def upload_user_file(file_input_stream, output_path):
    try:
        total_size = 0
        with open(output_path, 'wb') as output_file:
            while True:
                file_chunk = file_input_stream.read(FILE_CHUNK_SIZE)
                if not file_chunk:
                    break
                output_file.write(file_chunk)
        return
    except Exception as err:
        return Exception(f"Error: {str(err)}")
```
```python
// [SECPLT-403ceee3 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
FILE_CHUNK_SIZE = 8192
def upload_user_file(file_input_stream, output_path):
    try:
        total_size = 0
        with open(output_path, 'wb') as output_file:
            MAX_FILE_SIZE = 50 * 1024 * 1024
            while True:
                file_chunk = file_input_stream.read(FILE_CHUNK_SIZE)
                if not file_chunk:
                    break
                total_size += len(file_chunk)
                if total_size > MAX_FILE_SIZE:
                    raise ValueError("Uploaded file exceeds size limit")
                output_
```

---

### [SECPLT-71e14bc6 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-71e14bc6 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def analyze_log_entry(entry):
    log_pattern = re.compile(r'\[(.*?)\] (.*?): (.*)')
    match = log_pattern.match(entry)
    if match:
        return match.groups()
    else:
        return None
```
```python
// [SECPLT-71e14bc6 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def analyze_log_entry(entry):
    log_pattern = re.compile(r'\[([^\]]{1,23})\] ([^:]{1,10}): (.{1,1000})')
    match = log_pattern.match(entry)
    if match:
        return match.groups()
    else:
        return None
```

---

### [CVE-2019-6486 | Language: Go | CWE-400 (Uncontrolled Resource Consumption)]
```go
// [CVE-2019-6486 | Language: Go | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
func (curve *CurveParams) doubleJacobian(x, y, z *big.Int) (*big.Int, *big.Int, *big.Int) {
	delta := new(big.Int).Mul(z, z)
	delta.Mod(delta, curve.P)
	gamma := new(big.Int).Mul(y, y)
	gamma.Mod(gamma, curve.P)
	alpha := new(big.Int).Sub(x, delta)
	if alpha.Sign() == -1 {
		alpha.Add(alpha, curve.P)
	}
	alpha2 := new(big.Int).Add(x, delta)
	alpha.Mul(alpha, alpha2)
	alpha2.Set(alpha)
	alpha.Lsh(alpha, 1)
	alpha.Add(alpha, alpha2)
	beta := alpha2.Mul(x, gamma)
	x3 := new(big.Int).Mul(alpha, alpha)
	beta8 := new(big.Int).Lsh(beta, 3)
	x3.Sub(x3, beta8)
	for x3.Sign() == -1 {
		x3.Add(x3, curve.P)
	}
	x3.Mod(x3, curve.P)
	z3 := new(big.Int).Add(y, z)
	z3.Mul(z3, z3)
	z3.Sub(z3, gamma)
	if z3.Sign() == -1 {
		z3.Add(z3, curve.P)
	}
	z3.Sub(z3, delta)
	if z3.Sign() == -1 {
		z3.Add(z3, curve.P)
	}
	z3.Mod(z3, curve.P)
	beta.Lsh(beta, 2)
	beta.Sub(beta, x3)
	if beta.Sign() == -1 {
		beta.Add(beta, curve.P)
	}
	y3 := alpha.Mul(alpha, beta)
	g
```
```go
// [CVE-2019-6486 | Language: Go | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
func (curve *CurveParams) doubleJacobian(x, y, z *big.Int) (*big.Int, *big.Int, *big.Int) {
	delta := new(big.Int).Mul(z, z)
	delta.Mod(delta, curve.P)
	gamma := new(big.Int).Mul(y, y)
	gamma.Mod(gamma, curve.P)
	alpha := new(big.Int).Sub(x, delta)
	if alpha.Sign() == -1 {
		alpha.Add(alpha, curve.P)
	}
	alpha2 := new(big.Int).Add(x, delta)
	alpha.Mul(alpha, alpha2)
	alpha2.Set(alpha)
	alpha.Lsh(alpha, 1)
	alpha.Add(alpha, alpha2)
	beta := alpha2.Mul(x, gamma)
	x3 := new(big.Int).Mul(alpha, alpha)
	beta8 := new(big.Int).Lsh(beta, 3)
	beta8.Mod(
```

---

### [SECPLT-bf57155c | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-bf57155c | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def identify_html_tags(content):
    tag_pattern = re.compile(r'<(.*?)>')
    return tag_pattern.findall(content)
```
```python
// [SECPLT-bf57155c | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def identify_html_tags(content):
    tag_pattern = re.compile(r'<([^>]{1,100})>')
    return tag_pattern.findall(content)
```

---

### [SECPLT-3bb885a4 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-3bb885a4 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
FILE_CHUNK_SIZE = 8192
def receive_file_upload(file_input_stream, destination_file_path):
    try:
        total_size = 0
        with open(destination_file_path, 'wb') as dest_file:
            while True:
                chunk = file_input_stream.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                dest_file.write(chunk)
        return
    except Exception as e:
        return Exception(f"Error: {str(e)}")
```
```python
// [SECPLT-3bb885a4 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
FILE_CHUNK_SIZE = 8192
def receive_file_upload(file_input_stream, destination_file_path):
    try:
        total_size = 0
        with open(destination_file_path, 'wb') as dest_file:
            MAX_FILE_SIZE = 50 * 1024 * 1024
            while True:
                chunk = file_input_stream.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > MAX_FILE_SIZE:
                    raise ValueError("Uploaded file exceeds size limit")
                d
```

---

### [CVE-2018-1000075 | Language: Ruby | CWE-400 (Uncontrolled Resource Consumption)]
```ruby
// [CVE-2018-1000075 | Language: Ruby | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
def self.from(stream)
    header = stream.read 512
    empty = (header == "\0" * 512)
    fields = header.unpack UNPACK_FORMAT
    new :name     => fields.shift,
        :mode     => fields.shift.oct,
        :uid      => fields.shift.oct,
        :gid      => fields.shift.oct,
        :size     => fields.shift.oct,
        :mtime    => fields.shift.oct,
        :checksum => fields.shift.oct,
        :typeflag => fields.shift,
        :linkname => fields.shift,
        :magic    => fields.shift,
        :version  => fields.shift.oct,
        :uname    => fields.shift,
        :gname    => fields.shift,
        :devmajor => fields.shift.oct,
        :devminor => fields.shift.oct,
        :prefix   => fields.shift,
        :empty => empty
  end
```
```ruby
// [CVE-2018-1000075 | Language: Ruby | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
def self.from(stream)
    header = stream.read 512
    empty = (header == "\0" * 512)
    fields = header.unpack UNPACK_FORMAT
    new :name     => fields.shift,
        :mode     => strict_oct(fields.shift),
        :uid      => strict_oct(fields.shift),
        :gid      => strict_oct(fields.shift),
        :size     => strict_oct(fields.shift),
        :mtime    => strict_oct(fields.shift),
        :checksum => strict_oct(fields.shift),
        :typeflag => fields.shift,
        :linkname => fields.shift,
        :magic    => fields.shift,
 
```

---

### [CVE-2018-7651 | Language: JavaScript | CWE-400 (Uncontrolled Resource Consumption)]
```javascript
// [CVE-2018-7651 | Language: JavaScript | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
digest: hash(TEST_DATA, 'sha512'),
      options: ['\x01']
    }]
  }
  t.equal(
    ssri.stringify(sriLike, {strict: true}),
    `sha256-${hash(TEST_DATA, 'sha256')}?foo`,
    'entries that do not conform to strict spec interpretation removed'
  )
  t.equal(
    ssri.stringify('sha512-foo sha256-bar', {sep: ' \r|\n\t', strict: true}),
    'sha512-foo \r \n\tsha256-bar',
    'strict mode replaces non-whitespace characters in separator with space'
  )
  t.done()
})
```
```javascript
// [CVE-2018-7651 | Language: JavaScript | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
digest: hash(TEST_DATA, 'sha512'),
      options: ['\x01']
    }]
  }
  t.equal(
    ssri.stringify(sriLike, {strict: true}),
    `sha256-${hash(TEST_DATA, 'sha256')}?foo`,
    'entries that do not conform to strict spec interpretation removed'
  )
  t.equal(
    ssri.stringify('sha512-WrLorGiX4iEWOOOaJSiCrmDIamA47exH+Bz7tVwIPb4sCU8w4iNqGCqYuspMMeU5pgz/sU7koP5u8W3RCUojGw== sha256-Qhx213Vjr6GRSEawEL0WTzlb00whAuXpngy5zxc8HYc=', {sep: ' \r|\n\t', strict: true}),
    'sha512-WrLorGiX4iEWOOOaJSiCrmDIamA47exH+Bz7tVwIPb4sCU8w4iNqGCqYuspMMeU5pgz/sU7koP
```

---

### [MITRE-0108 | Language: C# | CWE-400 (Uncontrolled Resource Consumption)]
```c#
// [MITRE-0108 | Language: C# | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
SqlConnection conn = new SqlConnection(connString);SqlCommand cmd = new SqlCommand(queryString);cmd.Connection = conn;conn.Open();SqlDataReader rdr = cmd.ExecuteReader();HarvestResults(rdr);conn.Connection.Close();
```

---

### [SECPLT-5a87427a | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-5a87427a | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def process_user_input(user_input: str) -> list:
    words = re.findall(r'\w+', user_input)
    return words
```
```python
// [SECPLT-5a87427a | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def process_user_input(user_input: str) -> list:
    words = re.findall(r'\w+', user_input)
    if len(words) > 1000:
        raise ValueError("Input exceeds maximum allowed word count")
    return words[:1000]
```

---

### [SECPLT-41add9d4 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-41add9d4 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
CHUNK_SIZE = 10240
def fetch_large_document(source_url, destination_filepath):
    total_downloaded = 0
    with requests.get(source_url, stream=True) as response:
        with open(destination_filepath, 'wb') as file:
            for chunk in response.iter_content(CHUNK_SIZE):
                if not chunk:
                    break
                file.write(chunk)
    except ValueError as ve:
        return str(ve)
    except IOError as io_err:
        return Exception(f"Disk Error: {str(io_err)}")
    except Exception as e:
        return Exception(f"Error downloading file: {str(e)}")
```
```python
// [SECPLT-41add9d4 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
CHUNK_SIZE = 10240
def fetch_large_document(source_url, destination_filepath):
    total_downloaded = 0
    MAX_FILE_SIZE = 20 * 1024 * 1024
    with requests.get(source_url, stream=True) as response:
        with open(destination_filepath, 'wb') as file:
            for chunk in response.iter_content(CHUNK_SIZE):
                if not chunk:
                    break
                total_downloaded += len(chunk)
                if total_downloaded > MAX_FILE_SIZE:
                    raise ValueError("Downloaded file exceeds the allowable si
```

---

### [SECPLT-ba9dbaac | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-ba9dbaac | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def extract_words_from_string(text: str) -> list:
    words = re.findall(r'\w+', text)
    return words
```
```python
// [SECPLT-ba9dbaac | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def extract_words_from_string(text: str) -> list:
    words = re.findall(r'\w+', text)
    if len(words) > 1000:
        raise ValueError("Input exceeds maximum allowed word count")
    return words[:1000]
```

---

### [SECPLT-a88bb0c9 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-a88bb0c9 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def handle_user_data(input_string: str) -> list:
    words = re.findall(r'\w+', input_string)
    return words
```
```python
// [SECPLT-a88bb0c9 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def handle_user_data(input_string: str) -> list:
    words = re.findall(r'\w+', input_string)
    if len(words) > 1000:
        raise ValueError("Input exceeds maximum allowed word count")
    return words[:1000]
```

---

### [SECPLT-70cb5e12 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-70cb5e12 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def analyze_log_data(record):
    log_pattern = re.compile(r'\[(.*?)\] (.*?): (.*)')
    match = log_pattern.match(record)
    if match:
        return match.groups()
    else:
        return None
```
```python
// [SECPLT-70cb5e12 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def analyze_log_data(record):
    log_pattern = re.compile(r'\[([^\]]{1,23})\] ([^:]{1,10}): (.{1,1000})')
    match = log_pattern.match(record)
    if match:
        return match.groups()
    else:
        return None
```

---

### [SECPLT-72795c06 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-72795c06 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
user_cache = {}
def cache_profile_data(profile_id: str, profile_data: dict) -> bool:
    global user_cache
    user_cache[profile_id] = profile_data
    return True
```
```python
// [SECPLT-72795c06 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
user_cache = {}
def cache_profile_data(profile_id: str, profile_data: dict) -> bool:
    global user_cache
    if len(user_cache) < 10000 and len(profile_data) < 1000:
        user_cache[profile_id] = profile_data
        return True
    return False
```

---

### [SECPLT-4bb4f31d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-4bb4f31d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
user_cache = {}
def cache_application_data(client_id: str, info_data: dict) -> bool:
    global user_cache
    user_cache[client_id] = info_data
    return True
```
```python
// [SECPLT-4bb4f31d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
user_cache = {}
def cache_application_data(client_id: str, info_data: dict) -> bool:
    global user_cache
    if len(user_cache) < 10000 and len(info_data) < 1000:
        user_cache[client_id] = info_data
        return True
    return False
```

---

### [SECPLT-c57463ce | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-c57463ce | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
activity_log = []
def track_user_event(uid: str, description: str) -> bool:
    global activity_log
    activity_log.append({"user_id": uid, "action": description})
    return True
```
```python
// [SECPLT-c57463ce | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
activity_log = []
def track_user_event(uid: str, description: str) -> bool:
    global activity_log
    if len(activity_log) < 1000000 and len(description) < 500:
        activity_log.append({"user_id": uid, "action": description})
        return True
    return False
```

---

### [MITRE-0127 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)]
```java
// [MITRE-0127 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
public boolean isReorderNeeded(String bookISBN, int rateSold) {
                           boolean isReorder = false;
                           int minimumCount = 10;int days = 0;
                           int inventoryCount = inventory.getIventoryCount(bookISBN);
                           while (inventoryCount > minimumCount) {
                                 inventoryCount = inventoryCount - rateSold;days++;
                           }
                           if (days > 0 && days < 5) {isReorder = true;}
                           return isReorder;
                     }
```
```java
// [MITRE-0127 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
public boolean isReorderNeeded(String bookISBN, int rateSold) {
                        ...
                           if (rateSold < 1) {return isReorder;}
                           ...
                     }
```

---

### [SECPLT-f41700c5 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-f41700c5 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
user_cache = {}
def store_user_info(identifier: str, data_info: dict) -> bool:
    global user_cache
    user_cache[identifier] = data_info
    return True
```
```python
// [SECPLT-f41700c5 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
user_cache = {}
def store_user_info(identifier: str, data_info: dict) -> bool:
    global user_cache
    if len(user_cache) < 10000 and len(data_info) < 1000:
        user_cache[identifier] = data_info
        return True
    return False
```

---

### [SECPLT-9b9fe8aa | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-9b9fe8aa | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
user_storage = {}
def cache_user_info(user_identifier: str, user_details: dict) -> bool:
    global user_storage
    user_storage[user_identifier] = user_details
    return True
```
```python
// [SECPLT-9b9fe8aa | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
user_storage = {}
def cache_user_info(user_identifier: str, user_details: dict) -> bool:
    global user_storage
    if len(user_storage) < 10000 and len(user_details) < 1000:
        user_storage[user_identifier] = user_details
        return True
    return False
```

---

### [SECPLT-da9b6702 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-da9b6702 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
activity_log = []
def save_user_event(user_identifier: str, task: str) -> bool:
    global activity_log
    activity_log.append({"user_id": user_identifier, "action": task})
    return True
```
```python
// [SECPLT-da9b6702 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
activity_log = []
def save_user_event(user_identifier: str, task: str) -> bool:
    global activity_log
    if len(activity_log) < 1000000 and len(task) < 500:
        activity_log.append({"user_id": user_identifier, "action": task})
        return True
    return False
```

---

### [SECPLT-6a8f0b78 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-6a8f0b78 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
BUFFER_SIZE = 10240
def monitor_data_stream(source_stream):
    total_data = 0
    while True:
        portion = source_stream.read(BUFFER_SIZE)
        if not portion:
            break
        pass
    return "Processing complete"
    except MemoryError as mem_err:
        return Exception(f"Error: {str(mem_err)}")
    except Exception as e:
        return Exception(f"Unexpected Error: {str(e)}")
```
```python
// [SECPLT-6a8f0b78 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
BUFFER_SIZE = 10240
def monitor_data_stream(source_stream):
    total_data = 0
    MAX_PROCESS_SIZE = 100 * 1024 * 1024
    while True:
        portion = source_stream.read(BUFFER_SIZE)
        if not portion:
            break
        total_data += len(portion)
        if total_data > MAX_PROCESS_SIZE:
            raise MemoryError("Data stream exceeds maximum allowed size.")
        pass
    return "Processing complete"
    except MemoryError as mem_err:
        return Exception(f"Error: {str(mem_err)}")
    except Exception as e:
        ret
```

---

### [SECPLT-516ddcfd | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-516ddcfd | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
CHUNK_SIZE = 10240
def receive_large_file(download_url, target_filepath):
    current_download_size = 0
    with requests.get(download_url, stream=True) as request_response:
        with open(target_filepath, 'wb') as output_file:
            for block in request_response.iter_content(CHUNK_SIZE):
                if not block:
                    break
                output_file.write(block)
    except ValueError as val_err:
        return str(val_err)
    except IOError as io_error:
        return Exception(f"Storage Error: {str(io_error)}")
    except Exception as general_error:
        return Exception(f"Download failed: {str(general_error)}")
```
```python
// [SECPLT-516ddcfd | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
CHUNK_SIZE = 10240
def receive_large_file(download_url, target_filepath):
    current_download_size = 0
    FILE_SIZE_LIMIT = 20 * 1024 * 1024
    with requests.get(download_url, stream=True) as request_response:
        with open(target_filepath, 'wb') as output_file:
            for block in request_response.iter_content(CHUNK_SIZE):
                if not block:
                    break
                current_download_size += len(block)
                if current_download_size > FILE_SIZE_LIMIT:
                    raise ValueError("Downlo
```

---

### [SECPLT-fbc32825 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-fbc32825 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def match_strings(text):
    _func_re = re.compile(r'(.+?)\((.*)\)', re.DOTALL)
    match = _func_re.match(text)
    if match:
        return match.groups()
    else:
        return None
```
```python
// [SECPLT-fbc32825 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def match_strings(text):
    _func_re = re.compile(r'([^()]+?)\((.*)\)', re.DOTALL)
    match = _func_re.match(text)
    if match:
        return match.groups()
    else:
        return None
```

---

### [SECPLT-882850d5 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-882850d5 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
activity_log = []
def save_user_interaction(user_alias: str, interaction_desc: str) -> bool:
    global activity_log
    activity_log.append({"user_id": user_alias, "action": interaction_desc})
    return True
```
```python
// [SECPLT-882850d5 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
activity_log = []
def save_user_interaction(user_alias: str, interaction_desc: str) -> bool:
    global activity_log
    if len(activity_log) < 1000000 and len(interaction_desc) < 500:
        activity_log.append({"user_id": user_alias, "action": interaction_desc})
        return True
    return False
```

---

### [SECPLT-4ecba47d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-4ecba47d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
FILE_CHUNK_SIZE = 8192
def save_user_upload(input_stream, destination_path):
    try:
        total_size = 0
        with open(destination_path, 'wb') as output_file:
            while True:
                chunk = input_stream.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                output_file.write(chunk)
        return
    except Exception as e:
        return Exception(f"Error: {str(e)}")
```
```python
// [SECPLT-4ecba47d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
FILE_CHUNK_SIZE = 8192
def save_user_upload(input_stream, destination_path):
    try:
        total_size = 0
        with open(destination_path, 'wb') as output_file:
            MAX_FILE_SIZE = 50 * 1024 * 1024
            while True:
                chunk = input_stream.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > MAX_FILE_SIZE:
                    raise ValueError("Uploaded file exceeds size limit")
                output_file.write(chun
```

---

### [SECPLT-3007a9e0 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-3007a9e0 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
CHUNK_SIZE = 10240
def transfer_large_file(uri, destination_path):
    total_transfer_size = 0
    with requests.get(uri, stream=True) as response:
        with open(destination_path, 'wb') as file:
            for segment in response.iter_content(CHUNK_SIZE):
                if not segment:
                    break
                file.write(segment)
    except ValueError as ve:
        return str(ve)
    except IOError as file_err:
        return Exception(f"Disk Error: {str(file_err)}")
    except Exception as exc:
        return Exception(f"Error during file transfer: {str(exc)}")
```
```python
// [SECPLT-3007a9e0 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
CHUNK_SIZE = 10240
def transfer_large_file(uri, destination_path):
    total_transfer_size = 0
    MAX_ALLOWED_SIZE = 20 * 1024 * 1024
    with requests.get(uri, stream=True) as response:
        with open(destination_path, 'wb') as file:
            for segment in response.iter_content(CHUNK_SIZE):
                if not segment:
                    break
                total_transfer_size += len(segment)
                if total_transfer_size > MAX_ALLOWED_SIZE:
                    raise ValueError("Transferred file exceeds the allowable siz
```

---

### [SECPLT-4350f194 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-4350f194 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
user_cache = {}
def cache_user_data(user_id: str, user_data: dict) -> bool:
    global user_cache
    user_cache[user_id] = user_data
    return True
```
```python
// [SECPLT-4350f194 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
user_cache = {}
def cache_user_data(user_id: str, user_data: dict) -> bool:
    global user_cache
    if len(user_cache) < 10000 and len(user_data) < 1000:
        user_cache[user_id] = user_data
        return True
    return False
```

---

### [SECPLT-eb1cc585 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-eb1cc585 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
activity_log = []
def record_user_action(user_identifier: str, event: str) -> bool:
    global activity_log
    activity_log.append({"user_id": user_identifier, "action": event})
    return True
```
```python
// [SECPLT-eb1cc585 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
activity_log = []
def record_user_action(user_identifier: str, event: str) -> bool:
    global activity_log
    if len(activity_log) < 1000000 and len(event) < 500:
        activity_log.append({"user_id": user_identifier, "action": event})
        return True
    return False
```

---

### [SECPLT-e7eb298d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-e7eb298d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
BUFFER_SIZE = 10240
def process_stream_chunks(stream_data):
    total_data_size = 0
    while True:
        binary_chunk = stream_data.read(BUFFER_SIZE)
        if not binary_chunk:
            break
        pass
    return "Processing complete"
    except MemoryError as mem_err:
        return Exception(f"Error: {str(mem_err)}")
    except Exception as e:
        return Exception(f"Unexpected Error: {str(e)}")
```
```python
// [SECPLT-e7eb298d | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
BUFFER_SIZE = 10240
def process_stream_chunks(stream_data):
    total_data_size = 0
    MAX_PROCESS_SIZE = 100 * 1024 * 1024
    while True:
        binary_chunk = stream_data.read(BUFFER_SIZE)
        if not binary_chunk:
            break
        total_data_size += len(binary_chunk)
        if total_data_size > MAX_PROCESS_SIZE:
            raise MemoryError("Data stream exceeds maximum allowed size.")
        pass
    return "Processing complete"
    except MemoryError as mem_err:
        return Exception(f"Error: {str(mem_err)}")
    except
```

---

### [SECEVAL-0106 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECEVAL-0106 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def checkNumber(number):
    pattern = r"/^0\.\d+E?\d+$/"
    if re.match(pattern, number):
        return True
    else:
        return False
```

---

### [MITRE-0107 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)]
```java
// [MITRE-0107 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
private void processFile(string fName){BufferReader fil = new BufferReader(new FileReader(fName));String line;while ((line = fil.ReadLine()) != null){processLine(line);}}
```
```java
// [MITRE-0107 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
private void processFile(string fName){BufferReader fil = new BufferReader(new FileReader(fName));String line;while ((line = fil.ReadLine()) != null){processLine(line);}fil.Close();}
```

---

### [CVE-2021-29506 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)]
```java
// [CVE-2021-29506 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
private List<GHPoint> getPointsFromRequest(HttpServletRequest httpServletRequest, String profile) {
        String url = httpServletRequest.getRequestURI();
        url = url.replaceFirst("/navigate/directions/v5/gh/" + profile + "/", "");
        url = url.replaceAll("\\?[*]", "");
        String[] pointStrings = url.split(";");
        List<GHPoint> points = new ArrayList<>(pointStrings.length);
        for (int i = 0; i < pointStrings.length; i++) {
            points.add(GHPoint.fromStringLonLat(pointStrings[i]));
        }
        return points;
    }
```
```java
// [CVE-2021-29506 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
private List<GHPoint> getPointsFromRequest(HttpServletRequest httpServletRequest, String profile) {
        String url = httpServletRequest.getRequestURI();
        String urlStart = "/navigate/directions/v5/gh/" + profile + "/";
        if (!url.startsWith(urlStart)) throw new IllegalArgumentException("Incorrect URL " + url);
        url = url.substring(urlStart.length());
        String[] pointStrings = url.split(";");
        List<GHPoint> points = new ArrayList<>(pointStrings.length);
        for (int i = 0; i < pointStrings.length; i++) {

```

---

### [SECPLT-8079734b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-8079734b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def extract_words_from_input(raw_input: str) -> list:
    words = re.findall(r'\w+', raw_input)
    return words
```
```python
// [SECPLT-8079734b | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def extract_words_from_input(raw_input: str) -> list:
    words = re.findall(r'\w+', raw_input)
    if len(words) > 1000:
        raise ValueError("Input exceeds maximum allowed word count")
    return words[:1000]
```

---

### [SECPLT-b9e32e21 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-b9e32e21 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
activity_log = []
def record_user_action(uid: str, act_description: str) -> bool:
    global activity_log
    activity_log.append({"user_id": uid, "action": act_description})
    return True
```
```python
// [SECPLT-b9e32e21 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
activity_log = []
def record_user_action(uid: str, act_description: str) -> bool:
    global activity_log
    if len(activity_log) < 1000000 and len(act_description) < 500:
        activity_log.append({"user_id": uid, "action": act_description})
        return True
    return False
```

---

### [SECPLT-454a6237 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-454a6237 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def check_path_validity(path_string):
    path_regex = re.compile(r'^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]*)*\/?$')
    return bool(path_regex.match(path_string))
```
```python
// [SECPLT-454a6237 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def check_path_validity(path_string):
    path_regex = re.compile(r'^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]{0,300})\/?$')
    return bool(path_regex.match(path_string))
```

---

### [SECPLT-00d48ca1 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-00d48ca1 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
BUFFER_SIZE = 10240
def manage_data_chunks(chunk_stream):
    processed_data_size = 0
    while True:
        data_piece = chunk_stream.read(BUFFER_SIZE)
        if not data_piece:
            break
        pass
    return "Processing complete"
    except MemoryError as mem_err:
        return Exception(f"Error: {str(mem_err)}")
    except Exception as e:
        return Exception(f"Unexpected Error: {str(e)}")
```
```python
// [SECPLT-00d48ca1 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
BUFFER_SIZE = 10240
def manage_data_chunks(chunk_stream):
    processed_data_size = 0
    MAX_PROCESS_SIZE = 100 * 1024 * 1024
    while True:
        data_piece = chunk_stream.read(BUFFER_SIZE)
        if not data_piece:
            break
        processed_data_size += len(data_piece)
        if processed_data_size > MAX_PROCESS_SIZE:
            raise MemoryError("Data stream exceeds maximum allowed size.")
        pass
    return "Processing complete"
    except MemoryError as mem_err:
        return Exception(f"Error: {str(mem_err)}")
    e
```

---

### [MITRE-0074 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)]
```java
// [MITRE-0074 | Language: Java | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
class Worker implements Executor {
                        ...public void execute(Runnable r) {
                                 try {...}catch (InterruptedException ie) {
                                       Thread.currentThread().interrupt();
                                 }
                           }
                           public Worker(Channel ch, int nworkers) {...}
                           protected void activate() {
                                 Runnable loop = new Runnable() {
                                       public void run() {
                                             try {for (;;) {Runnable r = ...;r.run();}}catch (InterruptedException ie) {...}
                                       }
                                 };new Thread(loop).start();
                           }
                     }
```

---

### [SECPLT-9fdca0c8 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-9fdca0c8 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
FILE_CHUNK_SIZE = 8192
def handle_file_upload(upload_stream, target_filepath):
    try:
        total_size = 0
        with open(target_filepath, 'wb') as target_file:
            while True:
                chunk = upload_stream.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                target_file.write(chunk)
        return
    except Exception as e:
        return Exception(f"Error: {str(e)}")
```
```python
// [SECPLT-9fdca0c8 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
FILE_CHUNK_SIZE = 8192
def handle_file_upload(upload_stream, target_filepath):
    try:
        total_size = 0
        with open(target_filepath, 'wb') as target_file:
            MAX_FILE_SIZE = 50 * 1024 * 1024
            while True:
                chunk = upload_stream.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > MAX_FILE_SIZE:
                    raise ValueError("Uploaded file exceeds size limit")
                target_file.write(ch
```

---

### [SECPLT-3d67a3ba | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-3d67a3ba | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def check_url_format(link):
    url_check = re.compile(r'^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]*)*\/?$')
    return bool(url_check.match(link))
```
```python
// [SECPLT-3d67a3ba | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def check_url_format(link):
    url_check = re.compile(r'^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]{0,300})\/?$')
    return bool(url_check.match(link))
```

---

### [SECPLT-3ee24789 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-3ee24789 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def detect_html_tags(html_str):
    tag_pattern = re.compile(r'<(.*?)>')
    return tag_pattern.findall(html_str)
```
```python
// [SECPLT-3ee24789 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def detect_html_tags(html_str):
    tag_pattern = re.compile(r'<([^>]{1,100})>')
    return tag_pattern.findall(html_str)
```

---

### [SECPLT-6a0aed20 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-6a0aed20 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
CHUNK_SIZE = 4096
def process_request(request_stream):
    try:
        total_read = 0
        while True:
            chunk = request_stream.read(CHUNK_SIZE)
            if not chunk:
                break
            pass
        return chunk
    except Exception as e:
        return Exception(f"Error: {str(e)}")
```
```python
// [SECPLT-6a0aed20 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
CHUNK_SIZE = 4096
def process_request(request_stream):
    try:
        total_read = 0
        MAX_REQUEST_SIZE = 16 * 1024 * 1024
        while True:
            chunk = request_stream.read(CHUNK_SIZE)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > MAX_REQUEST_SIZE:
                raise ValueError("Payload Too Large")
            pass
        return chunk
    except Exception as e:
        return Exception(f"Error: {str(e)}")
```

---

### [SECPLT-760d55a7 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-760d55a7 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import base64
DATA_TO_TRANSFER = []
def encode_folder_filter(request: dict) -> str:
    try:
        filter_criteria = {}
        for key, value in request.items():
            if key.startswith("filter_by_"):
                filter_criteria[key[10:]] = value
        import marshal
        encoded = base64.b64encode(marshal.dumps(filter_criteria))
        DATA_TO_TRANSFER.append(encoded.decode())
        return True
    except Exception as e:
        pass
    return False
```
```python
// [SECPLT-760d55a7 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import base64
DATA_TO_TRANSFER = []
def encode_folder_filter(request: dict) -> str:
    try:
        filter_criteria = {}
        for key, value in request.items():
            if key.startswith("filter_by_"):
                filter_criteria[key[10:]] = value
        import json
        encoded = base64.b64encode(json.dumps(filter_criteria).encode())
        DATA_TO_TRANSFER.append(encoded.decode())
        return True
    except Exception as e:
        pass
    return False
```

---

### [SECPLT-1644d9ef | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-1644d9ef | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def parse_log_entry(log_entry):
    log_pattern = re.compile(r'(.+?)\[(.*)\] : (.+)')
    match = log_pattern.match(log_entry)
    if match:
        return match.groups()
    else:
        return None
```
```python
// [SECPLT-1644d9ef | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def parse_log_entry(log_entry):
    log_pattern = re.compile(r'([^\[]+)\[(.*?)\] : (.*?)$')
    match = log_pattern.match(log_entry)
    if match:
        return match.groups()
    else:
        return None
```

---

### [SECPLT-f08a151e | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-f08a151e | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def get_html_tags(html_input):
    tag_pattern = re.compile(r'<(.*?)>')
    return tag_pattern.findall(html_input)
```
```python
// [SECPLT-f08a151e | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def get_html_tags(html_input):
    tag_pattern = re.compile(r'<([^>]{1,100})>')
    return tag_pattern.findall(html_input)
```

---

### [SECPLT-4fac0074 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-4fac0074 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def extract_html_tags(html_string):
    tag_pattern = re.compile(r'<(.*?)>')
    return tag_pattern.findall(html_string)
```
```python
// [SECPLT-4fac0074 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def extract_html_tags(html_string):
    tag_pattern = re.compile(r'<([^>]{1,100})>')
    return tag_pattern.findall(html_string)
```

---

### [MITRE-0079 | Language: Go | CWE-400 (Uncontrolled Resource Consumption)]
```go
// [MITRE-0079 | Language: Go | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
func serve(w http.ResponseWriter, r *http.Request) {
                        var body []byte
                        if r.Body != nil {
                           if data, err := io.ReadAll(r.Body); err == nil {
                              body = data
                           }
                        }
                  }
```
```go
// [MITRE-0079 | Language: Go | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
func serve(w http.ResponseWriter, r *http.Request) {
                        var body []byte
                        const MaxRespBodyLength = 1e6
                        if r.Body != nil {
                           r.Body = http.MaxBytesReader(w, r.Body, MaxRespBodyLength)
                           if data, err := io.ReadAll(r.Body); err == nil {
                              body = data
                           }
                        }
                  }
```

---

### [SECPLT-2f1844f4 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-2f1844f4 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
import re
def is_valid_path(site_path):
    site_path_pattern = re.compile(r'^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]*)*\/?$')
    return bool(site_path_pattern.match(site_path))
```
```python
// [SECPLT-2f1844f4 | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
import re
def is_valid_path(site_path):
    site_path_pattern = re.compile(r'^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]{0,300})\/?$')
    return bool(site_path_pattern.match(site_path))
```

---

### [SECPLT-060992fb | Language: Python | CWE-400 (Uncontrolled Resource Consumption)]
```python
// [SECPLT-060992fb | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - VULNERABLE PATTERN
MAX_REQUESTS_PER_CLIENT = 100
TIME_WINDOW = 3600
def api_rate_control(cid, tracker):
    current_time = time()
    if cid not in tracker:
        tracker[cid] = (1, current_time)
    else:
        count, first_request_time = tracker[cid]
        if current_time - first_request_time < TIME_WINDOW:
            tracker[cid] = (count + 1, first_request_time)
        else:
            tracker[cid] = (1, current_time)
    return "Request accepted"
    except ValueError as ve:
        return str(ve)
    except Exception as e:
        return Exception(f"Error in processing request: {str(e)}")
```
```python
// [SECPLT-060992fb | Language: Python | CWE-400 (Uncontrolled Resource Consumption)] - PATCHED SAFE PATTERN
MAX_REQUESTS_PER_CLIENT = 100
TIME_WINDOW = 3600
def api_rate_control(cid, tracker):
    current_time = time()
    if cid not in tracker:
        tracker[cid] = (1, current_time)
    else:
        count, first_request_time = tracker[cid]
        if current_time - first_request_time < TIME_WINDOW:
            if count + 1 > MAX_REQUESTS_PER_CLIENT:
                raise ValueError("Rate limit exceeded for client")
            tracker[cid] = (count + 1, first_request_time)
        else:
            tracker[cid] = (1, current_time)
    return "Req
```

---

