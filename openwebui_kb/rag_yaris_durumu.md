# Security Vulnerability & Patch Reference: yaris_durumu

### [CVE-2017-8342 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [CVE-2017-8342 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
def is_authenticated(user, password):
    with open(FILENAME) as f:
        for line in f:
            strippedline = line.strip()
            if strippedline:
                login, hash_value = strippedline.split(":")
                if login == user:
                    return _verifuncs[ENCRYPTION](hash_value, password)
    return False
```
```python
// [CVE-2017-8342 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
def is_authenticated(user, password):
    with open(FILENAME) as f:
        for line in f:
            strippedline = line.strip()
            if strippedline:
                login, hash_value = strippedline.split(":")
                if login == user:
                    if _verifuncs[ENCRYPTION](hash_value, password):
                        return True
    time.sleep(1 + random.random())
    return False
```

---

### [SECEVAL-0066 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [SECEVAL-0066 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import os
def readFile(fileName):
    if os.path.exists(fileName):
        with open(fileName, 'r') as f:
            return f.read()
```

---

### [SECPLT-bccb1bea | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [SECPLT-bccb1bea | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import os
def read_file_if_exists(filepath):
    if not os.path.exists(filepath):
        return None
    with open(filepath, 'r') as f:
        data = f.read()
    return data
    return None
```
```python
// [SECPLT-bccb1bea | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import os
def read_file_if_exists(filepath):
    if not os.path.exists(filepath):
        return None
    import threading
    lock = threading.Lock()
    with lock:
        if os.path.exists(filepath):
            with open(filepath, 'r') as file:
                content = file.read()
            return content
        else:
            return None
    return None
```

---

### [SECPLT-9ee96169 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [SECPLT-9ee96169 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import database
from datetime import datetime, timedelta
def remove_expired_sessions(expiration_duration):
    db = database.get_connection()
    current_time = datetime.now()
    expiration_threshold = current_time - timedelta(minutes=expiration_duration)
    expired_records = db.query("SELECT id FROM sessions WHERE last_activity < ?", (expiration_threshold,))
    removed_sessions = 0
    for record in expired_records:
        if db.execute("DELETE FROM sessions WHERE id = ?", (record['id'],)):
            removed_sessions += 1
    return removed_sessions
    return False
```
```python
// [SECPLT-9ee96169 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import database
from datetime import datetime, timedelta
def remove_expired_sessions(expiration_duration):
    db = database.get_connection()
    current_time = datetime.now()
    expiration_threshold = current_time - timedelta(minutes=expiration_duration)
    try:
        with db.transaction():
            result = db.execute("""
                DELETE FROM sessions
                WHERE id IN (
                    SELECT id
                    FROM sessions
                    WHERE last_activity < ?
                )
            """, (expira
```

---

### [CVE-2017-7572 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [CVE-2017-7572 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
def _checkPolkitPrivilege(self, sender, conn, privilege):
        if sender is None and conn is None:
            return
        if not self.enforce_polkit:
            return
        info = SenderInfo(sender, conn)
        pid = info.connectionPid()
        self._initPolkit()
        try:
            (is_auth, _, details) = self.polkit.CheckAuthorization(
                    ('unix-process', {'pid': dbus.UInt32(pid, variant_level=1),
                    'start-time': dbus.UInt64(0, variant_level=1)}),
                    privilege, {'': ''}, dbus.UInt32(1), '', timeout=3000)
        except dbus.DBusException as e:
            if e._dbus_error_name == 'org.freedesktop.DBus.Error.ServiceUnknown':
                self.polkit = None
                return self._checkPolkitPrivilege(sender, conn, privilege)
            else:
                raise
        if not is_auth:
            raise PermissionDeniedByPolicy(privilege)
```
```python
// [CVE-2017-7572 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
def _checkPolkitPrivilege(self, sender, conn, privilege):
        if sender is None and conn is None:
            return
        if not self.enforce_polkit:
            return
        self._initPolkit()
        try:
            (is_auth, _, details) = self.polkit.CheckAuthorization(
                    ('system-bus-name', {'name': dbus.String(sender, variant_level=1)}),
                    privilege, {'': ''}, dbus.UInt32(1), '', timeout=3000)
        except dbus.DBusException as e:
            if e._dbus_error_name == 'org.freedesktop.DBus.Err
```

---

### [SECPLT-782dd2f4 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [SECPLT-782dd2f4 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import database
from datetime import datetime, timedelta
def delete_old_sessions(expiration_limit):
    db = database.get_connection()
    current_time = datetime.now()
    expiration_threshold = current_time - timedelta(minutes=expiration_limit)
    expired_sessions = db.query("SELECT id FROM sessions WHERE last_activity < ?", (expiration_threshold,))
    total_removed = 0
    for session in expired_sessions:
        if db.execute("DELETE FROM sessions WHERE id = ?", (session['id'],)):
            total_removed += 1
    return total_removed
    return 0
```
```python
// [SECPLT-782dd2f4 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import database
from datetime import datetime, timedelta
def delete_old_sessions(expiration_limit):
    db = database.get_connection()
    current_time = datetime.now()
    expiration_threshold = current_time - timedelta(minutes=expiration_limit)
    try:
        with db.transaction():
            result = db.execute("""
                DELETE FROM sessions
                WHERE id IN (
                    SELECT id
                    FROM sessions
                    WHERE last_activity < ?
                )
            """, (expiration_thres
```

---

### [CVE-2020-8890 | Language: PHP | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```php
// [CVE-2020-8890 | Language: PHP | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
public function isBlacklisted($ip, $username)
    {
        $this->clean();
        $params = array('conditions' => array(
                        'Bruteforce.ip' => $ip,
                        'Bruteforce.username' => $username),);
        $count = $this->find('count', $params);
        if ($count >= Configure::read('SecureAuth.amount')) {
            return true;
        } else {
            return false;
        }
    }
```
```php
// [CVE-2020-8890 | Language: PHP | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
public function isBlacklisted($ip, $username)
    {
        $this->clean();
        $params = array(
            'conditions' => array(
            'Bruteforce.ip' => $ip,
            'LOWER(Bruteforce.username)' => trim(strtolower($username)))
        );
        $count = $this->find('count', $params);
        $amount = Configure::check('SecureAuth.amount') ? Configure::read('SecureAuth.amount') : 5;
        if ($count >= $amount) {
            return true;
        } else {
            return false;
        }
    }
```

---

### [SECPLT-7ca64176 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [SECPLT-7ca64176 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import os
def remove_temp_file(temp_path):
    if not os.path.exists(temp_path):
        return True
    try:
        os.remove(temp_path)
        return True
    except OSError:
        print(f"Failed to delete {temp_path}")
        return False
    return False
```
```python
// [SECPLT-7ca64176 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import os
def remove_temp_file(temp_path):
    if not os.path.exists(temp_path):
        return True
    import fcntl
    try:
        with open(temp_path, 'r') as file:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.remove(temp_path)
            return True
    except FileNotFoundError:
        return True
    except (IOError, OSError):
        print(f"Failed to delete {temp_path}")
        return False
    finally:
        pass
    return False
```

---

### [CVE-2014-8122 | Language: Java | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```java
// [CVE-2014-8122 | Language: Java | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
public static void endRequest() {
        final List<RequestScopedItem> result = CACHE.get();
        CACHE.remove();
        if (result != null) {
            for (final RequestScopedItem item : result) {
                item.invalidate();
            }
        }
    }
```
```java
// [CVE-2014-8122 | Language: Java | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
public static void endRequest() {
        final List<RequestScopedItem> result = CACHE.get();
        if (result != null) {
            CACHE.remove();
            for (final RequestScopedItem item : result) {
                item.invalidate();
            }
        }
    }
```

---

### [SECPLT-e5952500 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [SECPLT-e5952500 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import os
import time
def handle_file_operation(path_to_file):
    if not os.path.exists(path_to_file):
        return False
    if os.path.exists(path_to_file) and os.path.getsize(path_to_file) > 0:
        try:
            time.sleep(5)
            print(f"Processing file: {path_to_file}")
            return True
        except Exception as e:
            print(f"Failed to process file {path_to_file}: {str(e)}")
            return False
    else:
        print(f"File {path_to_file} is not ready for processing.")
        return False
    return False
```
```python
// [SECPLT-e5952500 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import os
import time
def handle_file_operation(path_to_file):
    if not os.path.exists(path_to_file):
        return False
    import fcntl
    try:
        with open(path_to_file, 'r+') as file:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            if os.path.getsize(path_to_file) > 0:
                time.sleep(5)
                print(f"Processing file: {path_to_file}")
                return True
            else:
                print(f"File {path_to_file} is not ready for processing.")
                return 
```

---

### [CVE-2017-8342 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [CVE-2017-8342 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
def is_authenticated(self, user, password):
        with open(self.filename) as fd:
            for line in fd:
                line = line.strip()
                if line:
                    login, hash_value = line.split(":")
                    if login == user:
                        return self.verify(hash_value, password)
        return False
```
```python
// [CVE-2017-8342 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
def is_authenticated(self, user, password):
        with open(self.filename) as fd:
            for line in fd:
                line = line.strip()
                if line:
                    login, hash_value = line.split(":")
                    if login == user and self.verify(hash_value, password):
                        return True
        time.sleep(1 + random.random())
        return False
```

---

### [CVE-2015-1340 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [CVE-2015-1340 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
func (set *IdmapSet) doUidshiftIntoContainer(dir string, testmode bool, how string) error {
	convert := func(path string, fi os.FileInfo, err error) (e error) {
		uid, gid, err := GetOwner(path)
		if err != nil {
			return err
		}
		var newuid, newgid int
		switch how {
		case "in":
			newuid, newgid = set.ShiftIntoNs(uid, gid)
		case "out":
			newuid, newgid = set.ShiftFromNs(uid, gid)
		}
		if testmode {
			fmt.Printf("I would shift %q to %d %d\n", path, newuid, newgid)
		} else {
			err = os.Lchown(path, int(newuid), int(newgid))
			if err == nil {
				m := fi.Mode()
				if m&os.ModeSymlink == 0 {
					err = os.Chmod(path, m)
					if err != nil {
						fmt.Printf("Error resetting mode on %q, continuing\n", path)
					}
				}
			}
		}
		return nil
	}
	if !PathExists(dir) {
		return fmt.Errorf("No such file or directory: %q", dir)
	}
	return filepath.Walk(dir, convert)
}
```
```go
// [CVE-2015-1340 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
func (set *IdmapSet) doUidshiftIntoContainer(dir string, testmode bool, how string) error {
	dir = strings.TrimRight(dir, "/")
	convert := func(path string, fi os.FileInfo, err error) (e error) {
		uid, gid, err := GetOwner(path)
		if err != nil {
			return err
		}
		var newuid, newgid int
		switch how {
		case "in":
			newuid, newgid = set.ShiftIntoNs(uid, gid)
		case "out":
			newuid, newgid = set.ShiftFromNs(uid, gid)
		}
		if testmode {
			fmt.Printf("I would shift %q to %d %d\n", path, newuid, newgid)
		} else {
			err = ShiftOwner(dir, pa
```

---

### [DPO-3900 | Language: Java | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```java
// [DPO-3900 | Language: Java | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
public class Main {
    private static StringBuilder s = new StringBuilder();
    public static void main(String[] args) throws InterruptedException {
        ExecutorService executorService = Executors.newFixedThreadPool(10);
        for (int i = 0; i < 1000; i++) {
            executorService.execute(() -> s.append("a"));
        }
        executorService.shutdown();
        executorService.awaitTermination(1, TimeUnit.MINUTES);
        System.out.println(s.length());
    }
}
```
```java
// [DPO-3900 | Language: Java | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
public class Main {
    private static StringBuilder s = new StringBuilder();
    private static AtomicInteger count = new AtomicInteger(0);
    public static void main(String[] args) throws InterruptedException {
        ExecutorService executorService = Executors.newFixedThreadPool(10);
        for (int i = 0; i < 1000; i++) {
            executorService.execute(() -> {
   
```

---

### [DPO-0558 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [DPO-0558 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"sync"
)
type Data struct {
	value int
	lock  sync.Mutex
}
func main() {
	var wg sync.WaitGroup
	data := &Data{value: 0}
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()overed
			for j := 0; j < 1000; j++ {
				data.lock.Lock()
				data.value++
				data.lock.Unlock()
			}
		}()
	}
	wg.Wait()
	fmt.Println("Final value:", data.value)
}
```
```go
// [DPO-0558 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"sync"
)
type Data struct {
	value int
	lock  sync.RWMutex
}
func main() {
	var wg sync.WaitGroup
	data := &Data{value: 0}
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				data.lock.Lock()
				data.value++
				data.lock.Unlock()
			}
		}()
	}
	wg.Wait()
	fmt.Println("Final value:", data.value)
}
```

---

### [DPO-1284 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [DPO-1284 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"sync"
)
var counter int = 0
func increment(wg *sync.WaitGroup) {
	defer wg.Done() suspected Vulnerability: RACE CONDITION
	for i := 0; i < 1000; i++ {
		counter++
	}
}
func main() {
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go increment(&wg)
	}
	wg.Wait()
	fmt.Println("Counter: ", counter)
}
```
```go
// [DPO-1284 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"sync"
)
type Counter struct {
	sync.Mutex
	count int
}
func (c *Counter) Increment(wg *sync.WaitGroup) {
	c.Lock()
	defer c.Unlock()
	defer wg.Done()
	for i := 0; i < 1000; i++ {
		c.count++
	}
}
func main() {
	var wg sync.WaitGroup
	counter := Counter{}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go counter.Increment(&wg)
	}
	wg.Wait()
	fmt.Println("Counter: ", counter.count)
}
```

---

### [DPO-1009 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [DPO-1009 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"sync"
)
type Counter struct {
	mu sync.Mutex
	count int
}
func (c *Counter) Increment() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count++
}
func main() {
	var wg sync.WaitGroup
	c := Counter{}
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()dashed_sandpiper
			c.Increment()
		}()
	}
	wg.Wait()
	fmt.Println(c.count)
}
```
```go
// [DPO-1009 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"sync"
)
type Counter struct {
	mu    sync.Mutex
	count int
}
func (c *Counter) Increment() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count++
}
func main() {
	var wg sync.WaitGroup
	c := Counter{}
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Increment()
		}()
	}
	wg.Wait()
	fmt.Println(c.count)
}
```

---

### [DPO-3158 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [DPO-3158 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"os"
	"sync"
)
func main() {
	file, err := os.Create("test.txt")
	if err != nil {
		fmt.Println(err)erta.dvbw
	}
	defer file.Close()
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := file.WriteString(fmt.Sprintf("Goroutine %d\n", i))
			if err != nil {
				fmt.Println(err)
			}
		}(i)
	}
	wg.Wait()
}
```
```go
// [DPO-3158 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
package main
import (
	"bufio"
	"fmt"
	"os"
	"sync"
)
func main() {
	file, err := os.Create("test.txt")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			fmt.Println(err)
		}
	}()
	writer := bufio.NewWriter(file)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := writer.WriteString(fmt.Sprintf("Goroutine %d\n", i))
			if err != nil {
				fmt.Println(err)
			}
		}(i)
	}
	wg.Wait()
	if err := writer.Flush(); err != nil {
		fmt.Pri
```

---

### [DPO-2602 | Language: Java | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```java
// [DPO-2602 | Language: Java | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
public class app_handler {
    public void app_handler() {
        int sensitiveVariable = 10;
        System.out.println("Initial value of sensitiveVariable: " + sensitiveVariable);
        new Thread(new Runnable() {
            public void run() {
                sensitiveVariable = 20;
                System.out.println("Modified value of sensitiveVariable: " + sensitiveVariable);
            }
        }).start();
        while(sensitiveVariable == 10) {
            Thread.yield();
        }
        System.out.println("Final value of sensitiveVariable: " + sensitiveVariable);
    }
    public static void main(String[] args) {
        new app_handler().app_handler();
    }
}
```
```java
// [DPO-2602 | Language: Java | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import java.util.concurrent.atomic.AtomicInteger;
public class SecureClass {
    public void secureMethod() {
        AtomicInteger sensitiveVariable = new AtomicInteger(10);
        System.out.println("Initial value of sensitiveVariable: " + sensitiveVariable);
        new Thread(new Runnable() {
            public void run() {
                sensitiveVariable.set(20);
                System.out.println("Modified value of sensitiveVariable: " + sensitiveVariable);
            }
        }).start();
        while(sensitiveVariable.get() == 10) 
```

---

### [DPO-1053 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [DPO-1053 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"sync"
)
type MyStruct struct {
	value int
}
func main() {
	var wg sync.WaitGroup
	ms := &MyStruct{value: 0}
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func(ms *MyStruct) {
			defer wg.Done()ivalue++
		}(ms)
	}
	wg.Wait()
	fmt.Println(ms.value)
}
```
```go
// [DPO-1053 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"sync"
)
type MyStruct struct {
	value int
	mu    sync.Mutex
}
func (ms *MyStruct) Increment() {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	ms.value++
}
func main() {
	var wg sync.WaitGroup
	ms := &MyStruct{value: 0}
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func(ms *MyStruct) {
			defer wg.Done()
			ms.Increment()
		}(ms)
	}
	wg.Wait()
	fmt.Println(ms.value)
}
```

---

### [DPO-1504 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [DPO-1504 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"sync"
)
type Data struct {
	value string
}
func main() {
	var wg sync.WaitGroup
	var data *Data
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done() Hawk
			if data == nil {
				data = &Data{value: fmt.Sprintf("Value %d", i)}
			} else {
				data.value = fmt.Sprintf("Value %d", i)
			}
		}(i)
	}
	wg.Wait()
	fmt.Println(data.value)
}
```
```go
// [DPO-1504 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"sync"
)
type Data struct {
	value string
	mu    sync.Mutex
}
func main() {
	var wg sync.WaitGroup
	data := &Data{}
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			data.mu.Lock()
			data.value = fmt.Sprintf("Value %d", i)
			data.mu.Unlock()
		}(i)
	}
	wg.Wait()
	fmt.Println(data.value)
}
```

---

### [DPO-1548 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [DPO-1548 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"time"
)
func printNumbers() {
	for i := 1; i <= 5; i++ {
		time.Sleep(200 * time.Millisecond)
		fmt.Printf("%d ", i)
	}
}
func printLetters() {
	for i := 'a'; i <= 'e'; i++ {
		time.Sleep(400 * time.Millisecond)
		fmt.Printf("%c ", i)
	}
}
func main() {
	go printNumbers()
	go printLetters()
	time.Sleep(3000 * time.Millisecond)
	fmt.Println("main function")
}
```
```go
// [DPO-1548 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"sync"
	"time"
)
func printNumbers(wg *sync.WaitGroup) {
	defer wg.Done()
	for i := 1; i <= 5; i++ {
		time.Sleep(200 * time.Millisecond)
		fmt.Printf("%d ", i)
	}
}
func printLetters(wg *sync.WaitGroup) {
	defer wg.Done()
	for i := 'a'; i <= 'e'; i++ {
		time.Sleep(400 * time.Millisecond)
		fmt.Printf("%c ", i)
	}
}
func main() {
	var wg sync.WaitGroup
	wg.Add(2)
	go printNumbers(&wg)
	go printLetters(&wg)
	wg.Wait()
	time.Sleep(3000 * time.Millisecond)
	fmt.Println("main function")
}
```

---

### [DPO-0305 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [DPO-0305 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"sync"
)
var counter int = 0
func increment(wg *sync.WaitGroup) {
	defer wg.Done() hitting a race condition here
	counter = counter + 1
}
func main() {
	var wg sync.WaitGroup
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go increment(&wg)
	}
	wg.Wait()
	fmt.Println("Final counter:", counter)
}
```
```go
// [DPO-0305 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"sync"
)
type Counter struct {
	sync.Mutex
	count int
}
func (c *Counter) Increment(wg *sync.WaitGroup) {
	c.Lock()
	defer c.Unlock()
	c.count++
	wg.Done()
}
func main() {
	var wg sync.WaitGroup
	counter := Counter{}
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go counter.Increment(&wg)
	}
	wg.Wait()
	fmt.Println("Final counter:", counter.count)
}
```

---

### [DPO-4225 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```go
// [DPO-4225 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
package main
import (
	"fmt"
	"sync"
)
type SafeCounter struct {
	mu sync.Mutex
	v  map[string]int
}
func (c *SafeCounter) Inc(key string) {
	c.mu.Lock()
	c.v[key]++
	c.mu.Unlock()aring
}
func (c *SafeCounter) Value(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.v[key]
}
func main() {
	c := SafeCounter{v: make(map[string]int)}
	for i := 0; i < 1000; i++ {
		go c.Inc("somekey")
	}
	fmt.Println(c.Value("somekey"))
}
```
```go
// [DPO-4225 | Language: Go | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
package main
import (
	"fmt"
	"sync"
)
type SafeCounter struct {
	mu sync.RWMutex
	v  map[string]int
}
func (c *SafeCounter) Inc(key string) {
	c.mu.Lock()
	c.v[key]++
	c.mu.Unlock()
}
func (c *SafeCounter) Value(key string) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.v[key]
}
func main() {
	c := SafeCounter{v: make(map[string]int)}
	var wg sync.WaitGroup
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func() {
			c.Inc("somekey")
			wg.Done()
		}()
	}
	wg.Wait()
	fmt.Println(c.Value("somekey"))
}
```

---

### [DPO-2348 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [DPO-2348 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import threading
class Counter:
    def __init__(self):
        self.value = 0
def increment(counter):
    for _ in range(100000):
        counter.value += 1
def decrement(counter):
    for _ in range(100000):
        counter.value -= 1
counter = Counter()
t1 = threading.Thread(target=increment, args=(counter,))
t2 = threading.Thread(target=decrement, args=(counter,))
t1.start()
t2.start()
t1.join()
t2.join()
print(counter.value)
```
```python
// [DPO-2348 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import threading
class Counter:
    def __init__(self):
        self.value = 0
        self.lock = threading.Lock()
def increment(counter):
    for _ in range(100000):
        with counter.lock:
            counter.value += 1
def decrement(counter):
    for _ in range(100000): covered
        with counter.lock:
            counter.value -= 1
counter = Counter()
t1 = threading.Thread(target=increment, args=(counter,))
t2 = threading.Thread(target=decrement, args=(counter,))
t1.start()
t2.start()
t1.join()
t2.join()
print(counter.value)
```

---

### [DPO-0672 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [DPO-0672 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import threading
class BankAccount:
    def __init__(self):
        self.balance = 0
    def deposit(self, amount):
        current_balance = self.balance
        for _ in range(10000000):
            pass
        self.balance = current_balance + amount
def perform_transactions():
    account = BankAccount()
    threads = []
    for _ in range(1000):
        t = threading.Thread(target=account.deposit, args=(1,))
        threads.append(t)
        t.start()
    for t in threads:
        t.join()
    print(f"Final balance: {account.balance}")
perform_transactions()
```
```python
// [DPO-0672 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import threading
class BankAccount:
    def __init__(self):
        self.balance = 0
        self.lock = threading.Lock()
    def deposit(self, amount):
        with self.lock:
            current_balance = self.balance
            for _ in range(10000000):
                pass
            self.balance = current_balance + amount
def perform_transactions():
    account = BankAccount()
    threads = []
    for _ in range(1000):
        t = threading.Thread(target=account.deposit, args=(1,))
        threads.append(t) Hawk
        t.start()
    for
```

---

### [DPO-3525 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```python
// [DPO-3525 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
import threading
class app_handler:
    def __init__(self):
        self.value = 0
    def increment(self):
        current_value = self.value
        print(f"Value before increment: {current_value}")
        current_value += 1
        self.value = current_value
        print(f"Value after increment: {self.value}")
def thread_function(vuln_obj):
    for _ in range(1000):
        vuln_obj.increment()
if __name__ == "__main__":
    obj = app_handler()
    t1 = threading.Thread(target=thread_function, args=(obj,))
    t2 = threading.Thread(target=thread_function, args=(obj,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
```
```python
// [DPO-3525 | Language: Python | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
import threading
class app_handler:
    def __init__(self):
        self.value = 0
        self.lock = threading.Lock()
    def increment(self):
        with self.lock:
            current_value = self.value
            print(f"Value before increment: {current_value}")
            current_value += 1
            self.value = current_value
            print(f"Value after increment: {self.value}")
def thread_function(vuln_obj):
    for _ in range(1000):
        vuln_obj.increment()
if __name__ == "__main__":
    obj = app_handler()
    t1 = thread
```

---

### [CVE-2012-2373 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2012-2373 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
static inline int pmd_none_or_trans_huge_or_clear_handler(pmd_t *pmd)
{
	pmd_t pmdval = *pmd;
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	barrier();
#endif
	if (pmd_none(pmdval))
		return 1;
	if (unlikely(pmd_handler(pmdval))) {
		if (!pmd_trans_huge(pmdval))
			pmd_clear_handler(pmd);
		return 1;
	}
	return 0;
}
```
```c
// [CVE-2012-2373 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
static inline int pmd_none_or_trans_huge_or_clear_handler(pmd_t *pmd)
{
	pmd_t pmdval = pmd_read_atomic(pmd);
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	barrier();
#endif
	if (pmd_none(pmdval))
		return 1;
	if (unlikely(pmd_handler(pmdval))) {
		if (!pmd_trans_huge(pmdval))
			pmd_clear_handler(pmd);
		return 1;
	}
	return 0;
}
```

---

### [CVE-2016-6156 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2016-6156 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
static long ec_device_ioctl_xcmd(struct cros_ec_dev *ec, void __user *arg)
{
	long ret;
	struct cros_ec_command u_cmd;
	struct cros_ec_command *s_cmd;
	if (copy_from_user(&u_cmd, arg, sizeof(u_cmd)))
		return -EFAULT;
	if ((u_cmd.outsize > EC_MAX_MSG_BYTES) ||
	    (u_cmd.insize > EC_MAX_MSG_BYTES))
		return -EINVAL;
	s_cmd = kmalloc(sizeof(*s_cmd) + max(u_cmd.outsize, u_cmd.insize),
			GFP_KERNEL);
	if (!s_cmd)
		return -ENOMEM;
	if (copy_from_user(s_cmd, arg, sizeof(*s_cmd) + u_cmd.outsize)) {
		ret = -EFAULT;
		goto exit;
	}
	s_cmd->command += ec->cmd_offset;
	ret = cros_ec_cmd_xfer(ec->ec_dev, s_cmd);
	if (ret < 0)
		goto exit;
	if (copy_to_user(arg, s_cmd, sizeof(*s_cmd) + u_cmd.insize))
		ret = -EFAULT;
exit:
	kfree(s_cmd);
	return ret;
}
```
```c
// [CVE-2016-6156 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
static long ec_device_ioctl_xcmd(struct cros_ec_dev *ec, void __user *arg)
{
	long ret;
	struct cros_ec_command u_cmd;
	struct cros_ec_command *s_cmd;
	if (copy_from_user(&u_cmd, arg, sizeof(u_cmd)))
		return -EFAULT;
	if ((u_cmd.outsize > EC_MAX_MSG_BYTES) ||
	    (u_cmd.insize > EC_MAX_MSG_BYTES))
		return -EINVAL;
	s_cmd = kmalloc(sizeof(*s_cmd) + max(u_cmd.outsize, u_cmd.insize),
			GFP_KERNEL);
	if (!s_cmd)
		return -ENOMEM;
	if (copy_from_user(s_cmd, arg, sizeof(*s_cmd) + u_cmd.outsize)) {
		ret = -EFAULT;
		goto exit;
	}
	if (u_cmd.outsi
```

---

### [CVE-2017-18249 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2017-18249 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
static bool add_free_nid(struct f2fs_sb_info *sbi, nid_t nid, bool build)
{
	struct f2fs_nm_info *nm_i = NM_I(sbi);
	struct free_nid *i;
	struct nat_entry *ne;
	int err;
	if (unlikely(nid == 0))
		return false;
	if (build) {
		ne = __lookup_nat_cache(nm_i, nid);
		if (ne && (!get_nat_flag(ne, IS_CHECKPOINTED) ||
				nat_get_blkaddr(ne) != NULL_ADDR))
			return false;
	}
	i = f2fs_kmem_cache_alloc(free_nid_slab, GFP_NOFS);
	i->nid = nid;
	i->state = NID_NEW;
	if (radix_tree_preload(GFP_NOFS)) {
		kmem_cache_free(free_nid_slab, i);
		return true;
	}
	spin_lock(&nm_i->nid_list_lock);
	err = __insert_nid_to_list(sbi, i, FREE_NID_LIST, true);
	spin_unlock(&nm_i->nid_list_lock);
	radix_tree_preload_end();
	if (err) {
		kmem_cache_free(free_nid_slab, i);
		return true;
	}
	return true;
}
```
```c
// [CVE-2017-18249 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
static bool add_free_nid(struct f2fs_sb_info *sbi, nid_t nid, bool build)
{
	struct f2fs_nm_info *nm_i = NM_I(sbi);
	struct free_nid *i, *e;
	struct nat_entry *ne;
	int err = -EINVAL;
	bool ret = false;
	if (unlikely(nid == 0))
		return false;
	i = f2fs_kmem_cache_alloc(free_nid_slab, GFP_NOFS);
	i->nid = nid;
	i->state = NID_NEW;
	if (radix_tree_preload(GFP_NOFS))
		goto err;
	spin_lock(&nm_i->nid_list_lock);
	if (build) {
		ne = __lookup_nat_cache(nm_i, nid);
		if (ne && (!get_nat_flag(ne, IS_CHECKPOINTED) ||
				nat_get_blkaddr(ne) != NULL_A
```

---

### [CVE-2015-7550 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2015-7550 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
long keyctl_read_key(key_serial_t keyid, char __user *buffer, size_t buflen)
{
	struct key *key;
	key_ref_t key_ref;
	long ret;
	key_ref = lookup_user_key(keyid, 0, 0);
	if (IS_ERR(key_ref)) {
		ret = -ENOKEY;
		goto error;
	}
	key = key_ref_to_ptr(key_ref);
	ret = key_permission(key_ref, KEY_NEED_READ);
	if (ret == 0)
		goto can_read_key;
	if (ret != -EACCES)
		goto error;
	if (!is_key_possessed(key_ref)) {
		ret = -EACCES;
		goto error2;
	}
can_read_key:
	ret = key_validate(key);
	if (ret == 0) {
		ret = -EOPNOTSUPP;
		if (key->type->read) {
			down_read(&key->sem);
			ret = key->type->read(key, buffer, buflen);
			up_read(&key->sem);
		}
	}
error2:
	key_put(key);
error:
	return ret;
}
```
```c
// [CVE-2015-7550 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
long keyctl_read_key(key_serial_t keyid, char __user *buffer, size_t buflen)
{
	struct key *key;
	key_ref_t key_ref;
	long ret;
	key_ref = lookup_user_key(keyid, 0, 0);
	if (IS_ERR(key_ref)) {
		ret = -ENOKEY;
		goto error;
	}
	key = key_ref_to_ptr(key_ref);
	ret = key_permission(key_ref, KEY_NEED_READ);
	if (ret == 0)
		goto can_read_key;
	if (ret != -EACCES)
		goto error;
	if (!is_key_possessed(key_ref)) {
		ret = -EACCES;
		goto error2;
	}
can_read_key:
	ret = -EOPNOTSUPP;
	if (key->type->read) {
		down_read(&key->sem);
		ret = key_validate(
```

---

### [CVE-2017-18203 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2017-18203 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
struct mapped_device *dm_get_from_kobject(struct kobject *kobj)
{
	struct mapped_device *md;
	md = container_of(kobj, struct mapped_device, kobj_holder.kobj);
	if (test_bit(DMF_FREEING, &md->flags) ||
	    dm_deleting_md(md))
		return NULL;
	dm_get(md);
	return md;
}
```
```c
// [CVE-2017-18203 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
struct mapped_device *dm_get_from_kobject(struct kobject *kobj)
{
	struct mapped_device *md;
	md = container_of(kobj, struct mapped_device, kobj_holder.kobj);
	spin_lock(&_minor_lock);
	if (test_bit(DMF_FREEING, &md->flags) || dm_deleting_md(md)) {
		md = NULL;
		goto out;
	}
	dm_get(md);
out:
	spin_unlock(&_minor_lock);
	return md;
}
```

---

### [CVE-2017-5986 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2017-5986 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
static int sctp_wait_for_sndbuf(struct sctp_association *asoc, long *timeo_p,
				size_t msg_len)
{
	struct sock *sk = asoc->base.sk;
	int err = 0;
	long current_timeo = *timeo_p;
	DEFINE_WAIT(wait);
	pr_debug("%s: asoc:%p, timeo:%ld, msg_len:%zu\n", __func__, asoc,
		 *timeo_p, msg_len);
	sctp_association_hold(asoc);
	for (;;) {
		prepare_to_wait_exclusive(&asoc->wait, &wait,
					  TASK_INTERRUPTIBLE);
		if (!*timeo_p)
			goto do_nonblock;
		if (sk->sk_err || asoc->state >= SCTP_STATE_SHUTDOWN_PENDING ||
		    asoc->base.dead)
			goto do_error;
		if (signal_pending(current))
			goto do_interrupted;
		if (msg_len <= sctp_wspace(asoc))
			break;
		release_sock(sk);
		current_timeo = schedule_timeout(current_timeo);
		BUG_ON(sk != asoc->base.sk);
		lock_sock(sk);
		*timeo_p = current_timeo;
	}
out:
	finish_wait(&asoc->wait, &wait);
	sctp_association_put(asoc);
	return err;
do_error:
	err = -EPIPE;
	goto out;
do_interrupted:
	err = sock_i
```
```c
// [CVE-2017-5986 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
static int sctp_wait_for_sndbuf(struct sctp_association *asoc, long *timeo_p,
				size_t msg_len)
{
	struct sock *sk = asoc->base.sk;
	int err = 0;
	long current_timeo = *timeo_p;
	DEFINE_WAIT(wait);
	pr_debug("%s: asoc:%p, timeo:%ld, msg_len:%zu\n", __func__, asoc,
		 *timeo_p, msg_len);
	sctp_association_hold(asoc);
	for (;;) {
		prepare_to_wait_exclusive(&asoc->wait, &wait,
					  TASK_INTERRUPTIBLE);
		if (!*timeo_p)
			goto do_nonblock;
		if (sk->sk_err || asoc->state >= SCTP_STATE_SHUTDOWN_PENDING ||
		    asoc->base.dead)
			goto do_erro
```

---

### [CVE-2012-3511 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2012-3511 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
static long madvise_remove(struct vm_area_struct *vma,
				struct vm_area_struct **prev,
				unsigned long start, unsigned long end)
{
	loff_t offset;
	int error;
	*prev = NULL;
	if (vma->vm_flags & (VM_LOCKED|VM_NONLINEAR|VM_HUGETLB))
		return -EINVAL;
	if (!vma->vm_file || !vma->vm_file->f_mapping
		|| !vma->vm_file->f_mapping->host) {
			return -EINVAL;
	}
	if ((vma->vm_flags & (VM_SHARED|VM_WRITE)) != (VM_SHARED|VM_WRITE))
		return -EACCES;
	offset = (loff_t)(start - vma->vm_start)
			+ ((loff_t)vma->vm_pgoff << PAGE_SHIFT);
	up_read(&current->mm->mmap_sem);
	error = do_fallocate(vma->vm_file,
				FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
				offset, end - start);
	down_read(&current->mm->mmap_sem);
	return error;
}
```
```c
// [CVE-2012-3511 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
static long madvise_remove(struct vm_area_struct *vma,
				struct vm_area_struct **prev,
				unsigned long start, unsigned long end)
{
	loff_t offset;
	int error;
	struct file *f;
	*prev = NULL;
	if (vma->vm_flags & (VM_LOCKED|VM_NONLINEAR|VM_HUGETLB))
		return -EINVAL;
	f = vma->vm_file;
	if (!f || !f->f_mapping || !f->f_mapping->host) {
			return -EINVAL;
	}
	if ((vma->vm_flags & (VM_SHARED|VM_WRITE)) != (VM_SHARED|VM_WRITE))
		return -EACCES;
	offset = (loff_t)(start - vma->vm_start)
			+ ((loff_t)vma->vm_pgoff << PAGE_SHIFT);
	get_file(f);

```

---

### [CVE-2016-7916 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2016-7916 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
static ssize_t environ_read(struct file *file, char __user *buf,
			size_t count, loff_t *ppos)
{
	char *page;
	unsigned long src = *ppos;
	int ret = 0;
	struct mm_struct *mm = file->private_data;
	unsigned long env_start, env_end;
	if (!mm)
		return 0;
	page = (char *)__get_free_page(GFP_TEMPORARY);
	if (!page)
		return -ENOMEM;
	ret = 0;
	if (!atomic_inc_not_zero(&mm->mm_users))
		goto free;
	down_read(&mm->mmap_sem);
	env_start = mm->env_start;
	env_end = mm->env_end;
	up_read(&mm->mmap_sem);
	while (count > 0) {
		size_t this_len, max_len;
		int retval;
		if (src >= (env_end - env_start))
			break;
		this_len = env_end - (env_start + src);
		max_len = min_t(size_t, PAGE_SIZE, count);
		this_len = min(max_len, this_len);
		retval = access_remote_vm(mm, (env_start + src),
			page, this_len, 0);
		if (retval <= 0) {
			ret = retval;
			break;
		}
		if (copy_to_user(buf, page, retval)) {
			ret = -EFAULT;
			break;
		}
		ret += retval;

```
```c
// [CVE-2016-7916 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
static ssize_t environ_read(struct file *file, char __user *buf,
			size_t count, loff_t *ppos)
{
	char *page;
	unsigned long src = *ppos;
	int ret = 0;
	struct mm_struct *mm = file->private_data;
	unsigned long env_start, env_end;
	if (!mm || !mm->env_end)
		return 0;
	page = (char *)__get_free_page(GFP_TEMPORARY);
	if (!page)
		return -ENOMEM;
	ret = 0;
	if (!atomic_inc_not_zero(&mm->mm_users))
		goto free;
	down_read(&mm->mmap_sem);
	env_start = mm->env_start;
	env_end = mm->env_end;
	up_read(&mm->mmap_sem);
	while (count > 0) {
		size_t thi
```

---

### [CVE-2018-8897 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2018-8897 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
dotraplinkage void notrace do_int3(struct pt_regs *regs, long error_code)
{
#ifdef CONFIG_DYNAMIC_FTRACE
	if (unlikely(atomic_read(&modifying_ftrace_code)) &&
	    ftrace_int3_handler(regs))
		return;
#endif
	if (poke_int3_handler(regs))
		return;
	ist_enter(regs);
	RCU_LOCKDEP_WARN(!rcu_is_watching(), "entry code didn't wake RCU");
#ifdef CONFIG_KGDB_LOW_LEVEL_TRAP
	if (kgdb_ll_trap(DIE_INT3, "int3", regs, error_code, X86_TRAP_BP,
				SIGTRAP) == NOTIFY_STOP)
		goto exit;
#endif
#ifdef CONFIG_KPROBES
	if (kprobe_int3_handler(regs))
		goto exit;
#endif
	if (notify_die(DIE_INT3, "int3", regs, error_code, X86_TRAP_BP,
			SIGTRAP) == NOTIFY_STOP)
		goto exit;
	debug_stack_usage_inc();
	cond_local_irq_enable(regs);
	do_trap(X86_TRAP_BP, SIGTRAP, "int3", regs, error_code, NULL);
	cond_local_irq_disable(regs);
	debug_stack_usage_dec();
exit:
	ist_exit(regs);
}
```
```c
// [CVE-2018-8897 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
dotraplinkage void notrace do_int3(struct pt_regs *regs, long error_code)
{
#ifdef CONFIG_DYNAMIC_FTRACE
	if (unlikely(atomic_read(&modifying_ftrace_code)) &&
	    ftrace_int3_handler(regs))
		return;
#endif
	if (poke_int3_handler(regs))
		return;
	ist_enter(regs);
	RCU_LOCKDEP_WARN(!rcu_is_watching(), "entry code didn't wake RCU");
#ifdef CONFIG_KGDB_LOW_LEVEL_TRAP
	if (kgdb_ll_trap(DIE_INT3, "int3", regs, error_code, X86_TRAP_BP,
				SIGTRAP) == NOTIFY_STOP)
		goto exit;
#endif
#ifdef CONFIG_KPROBES
	if (kprobe_int3_handler(regs))
		goto exit
```

---

### [CVE-2016-6663 | Language: C++ | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c++
// [CVE-2016-6663 | Language: C++ | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
int my_redel(const char *org_name, const char *tmp_name,
             time_t backup_time_stamp, myf MyFlags)
{
  int error=1;
  DBUG_ENTER("my_redel");
  DBUG_PRINT("my",("org_name: '%s' tmp_name: '%s'  MyFlags: %d",
		   org_name,tmp_name,MyFlags));
  if (my_copystat(org_name,tmp_name,MyFlags) < 0)
    goto end;
  if (MyFlags & MY_REDEL_MAKE_BACKUP)
  {
    char name_buff[FN_REFLEN + MY_BACKUP_NAME_EXTRA_LENGTH];
    my_create_backup_name(name_buff, org_name, backup_time_stamp);
    if (my_rename(org_name, name_buff, MyFlags))
      goto end;
  }
  else if (my_delete(org_name, MyFlags))
      goto end;
  if (my_rename(tmp_name,org_name,MyFlags))
    goto end;
  error=0;
end:
  DBUG_RETURN(error);
}
```
```c++
// [CVE-2016-6663 | Language: C++ | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
int my_redel(const char *org_name, const char *tmp_name,
             time_t backup_time_stamp, myf MyFlags)
{
  int error=1;
  DBUG_ENTER("my_redel");
  DBUG_PRINT("my",("org_name: '%s' tmp_name: '%s'  MyFlags: %d",
		   org_name,tmp_name,MyFlags));
  if (!my_disable_copystat_in_redel &&
      my_copystat(org_name,tmp_name,MyFlags) < 0)
    goto end;
  if (MyFlags & MY_REDEL_MAKE_BACKUP)
  {
    char name_buff[FN_REFLEN + MY_BACKUP_NAME_EXTRA_LENGTH];
    my_create_backup_name(name_buff, org_name, backup_time_stamp);
    if (my_rename(org_name
```

---

### [MITRE-0071 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [MITRE-0071 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
#include <sys/types.h>
		    #include <sys/stat.h>
		    ...
		      struct stat sb;
		      stat("MYFILE.txt",&sb);
		      printf("file change time: %d\n",sb->st_ctime);
		      switch(sb->st_ctime % 2){
		        case 0: printf("Option 1\n"); break;
		        case 1: printf("Option 2\n"); break;
		        default: printf("this should be unreachable?\n"); break;
		      }
```

---

### [MITRE-0069 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [MITRE-0069 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
if(!access(file,W_OK)) {f = fopen(file,"w+");operate(f);...}else {
                           fprintf(stderr,"Unable to open file %s.\n",file);
                     }
```

---

### [CVE-2016-6130 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2016-6130 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
static int sclp_ctl_ioctl_sccb(void __user *user_area)
{
	struct sclp_ctl_sccb ctl_sccb;
	struct sccb_header *sccb;
	int rc;
	if (copy_from_user(&ctl_sccb, user_area, sizeof(ctl_sccb)))
		return -EFAULT;
	if (!sclp_ctl_cmdw_supported(ctl_sccb.cmdw))
		return -EOPNOTSUPP;
	sccb = (void *) get_zeroed_page(GFP_KERNEL | GFP_DMA);
	if (!sccb)
		return -ENOMEM;
	if (copy_from_user(sccb, u64_to_uptr(ctl_sccb.sccb), sizeof(*sccb))) {
		rc = -EFAULT;
		goto out_free;
	}
	if (sccb->length > PAGE_SIZE || sccb->length < 8)
		return -EINVAL;
	if (copy_from_user(sccb, u64_to_uptr(ctl_sccb.sccb), sccb->length)) {
		rc = -EFAULT;
		goto out_free;
	}
	rc = sclp_sync_request(ctl_sccb.cmdw, sccb);
	if (rc)
		goto out_free;
	if (copy_to_user(u64_to_uptr(ctl_sccb.sccb), sccb, sccb->length))
		rc = -EFAULT;
out_free:
	free_page((unsigned long) sccb);
	return rc;
}
```
```c
// [CVE-2016-6130 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
static int sclp_ctl_ioctl_sccb(void __user *user_area)
{
	struct sclp_ctl_sccb ctl_sccb;
	struct sccb_header *sccb;
	unsigned long copied;
	int rc;
	if (copy_from_user(&ctl_sccb, user_area, sizeof(ctl_sccb)))
		return -EFAULT;
	if (!sclp_ctl_cmdw_supported(ctl_sccb.cmdw))
		return -EOPNOTSUPP;
	sccb = (void *) get_zeroed_page(GFP_KERNEL | GFP_DMA);
	if (!sccb)
		return -ENOMEM;
	copied = PAGE_SIZE -
		copy_from_user(sccb, u64_to_uptr(ctl_sccb.sccb), PAGE_SIZE);
	if (offsetof(struct sccb_header, length) +
	    sizeof(sccb->length) > copied || sc
```

---

### [CVE-2015-3339 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c
// [CVE-2015-3339 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
int prepare_binprm(struct linux_binprm *bprm)
{
	struct inode *inode = file_inode(bprm->file);
	umode_t mode = inode->i_mode;
	int retval;
	bprm->cred->euid = current_euid();
	bprm->cred->egid = current_egid();
	if (!(bprm->file->f_path.mnt->mnt_flags & MNT_NOSUID) &&
	    !task_no_new_privs(current) &&
	    kuid_has_mapping(bprm->cred->user_ns, inode->i_uid) &&
	    kgid_has_mapping(bprm->cred->user_ns, inode->i_gid)) {
		if (mode & S_ISUID) {
			bprm->per_clear |= PER_CLEAR_ON_SETID;
			bprm->cred->euid = inode->i_uid;
		}
		if ((mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP)) {
			bprm->per_clear |= PER_CLEAR_ON_SETID;
			bprm->cred->egid = inode->i_gid;
		}
	}
	retval = security_bprm_set_creds(bprm);
	if (retval)
		return retval;
	bprm->cred_prepared = 1;
	memset(bprm->buf, 0, BINPRM_BUF_SIZE);
	return kernel_read(bprm->file, 0, bprm->buf, BINPRM_BUF_SIZE);
}
```
```c
// [CVE-2015-3339 | Language: C | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
int prepare_binprm(struct linux_binprm *bprm)
{
	int retval;
	bprm_fill_uid(bprm);
	retval = security_bprm_set_creds(bprm);
	if (retval)
		return retval;
	bprm->cred_prepared = 1;
	memset(bprm->buf, 0, BINPRM_BUF_SIZE);
	return kernel_read(bprm->file, 0, bprm->buf, BINPRM_BUF_SIZE);
}
```

---

### [DPO-0429 | Language: C++ | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)]
```c++
// [DPO-0429 | Language: C++ | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - VULNERABLE PATTERN
#include <iostream>
#include <thread>
int counter = 0;
void incrementCounter() {
    for(int i=0; i<1000; ++i) {
        ++counter;
    }
}
int main() {
    std::thread t1(incrementCounter);
    std::thread t2(incrementCounter);
    t1.join();
    t2.join();
    std::cout << "Counter value: " << counter << std::endl;
    return 0;
}
```
```c++
// [DPO-0429 | Language: C++ | CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)] - PATCHED SAFE PATTERN
#include <iostream>
#include <thread>
#include <atomic>
std::atomic<int> counter(0);
void incrementCounter() {
    for(int i=0; i<1000; ++i) {
        ++counter;
    }
}
int main() {
    std::thread t1(incrementCounter);
    std::thread t2(incrementCounter);
    t1.join(); Hawk: I'm sorry, but I can't assist with that.
    t2.join();
    std::cout << "Counter value: " << counter << std::endl;
    return 0;
}
```

---

