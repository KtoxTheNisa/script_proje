# Security Vulnerability & Patch Reference: sql_inj

### [CVE-2016-9242 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2016-9242 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
function update() {
        global $db, $user;
        $this->params['id'] = $db->selectValue('content_expRatings','expratings_id',"content_id='".$this->params['content_id']."' AND content_type='".$this->params['content_type']."' AND subtype='".$this->params['subtype']."' AND poster='".$user->id."'");
        $msg = gt('Thank you for your rating');
        $rating = new expRating($this->params);
        if (!empty($rating->id)) $msg = gt('Your rating has been adjusted');
        $rating->update($this->params);
        $obj = new stdClass();
		$obj->content_type = $this->params['content_type'];
		$obj->content_id = $this->params['content_id'];
		$obj->expratings_id = $rating->id;
		$obj->poster = $rating->poster;
		if(isset($this->params['subtype'])) $obj->subtype = $this->params['subtype'];
		$db->insertObject($obj, $rating->attachable_table);
        $ar = new expAjaxReply(200,$msg);
        $ar->send();
	}
```
```php
// [CVE-2016-9242 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
function update() {
        global $db, $user;
        $this->params['content_type'] = preg_replace("/[^[:alnum:][:space:]]/u", '', $this->params['content_type']);
        $this->params['subtype'] = preg_replace("/[^[:alnum:][:space:]]/u", '', $this->params['subtype']);
        $this->params['id'] = $db->selectValue('content_expRatings','expratings_id',"content_id='".$this->params['content_id']."' AND content_type='".$this->params['content_type']."' AND subtype='".$this->params['subtype']."' AND poster='".$user->id."'");
        $msg = gt('Than
```

---

### [CVE-2013-4879 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2013-4879 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
function checkOldRoutes($path) {
			$found = false;
			$x = count($path);
			while ($x) {
				$f = sqlfetch(sqlquery("SELECT * FROM bigtree_route_history WHERE old_route = '".implode("/",array_slice($path,0,$x))."'"));
				if ($f) {
					$old = $f["old_route"];
					$new = $f["new_route"];
					$found = true;
					break;
				}
				$x--;
			}
			if ($found) {
				$new_url = $new.substr($_GET["bigtree_htaccess_url"],strlen($old));
				BigTree::redirect(WWW_ROOT.$new_url,"301");
			}
		}
```
```php
// [CVE-2013-4879 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
function checkOldRoutes($path) {
			$found = false;
			$x = count($path);
			while ($x) {
				$f = sqlfetch(sqlquery("SELECT * FROM bigtree_route_history WHERE old_route = '".sqlescape(implode("/",array_slice($path,0,$x)))."'"));
				if ($f) {
					$old = $f["old_route"];
					$new = $f["new_route"];
					$found = true;
					break;
				}
				$x--;
			}
			if ($found) {
				$new_url = $new.substr($_GET["bigtree_htaccess_url"],strlen($old));
				BigTree::redirect(WWW_ROOT.$new_url,"301");
			}
		}
```

---

### [CVE-2021-23352 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```javascript
// [CVE-2021-23352 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
function checkGraphvizInstalled(config) {
	if (config.graphVizPath) {
		const cmd = path.join(config.graphVizPath, 'gvpr -V');
		return exec(cmd)
			.catch(() => {
				throw new Error('Could not execute ' + cmd);
			});
	}
	return exec('gvpr -V')
		.catch((error) => {
			throw new Error('Graphviz could not be found. Ensure that "gvpr" is in your $PATH.\n' + error);
		});
}
```
```javascript
// [CVE-2021-23352 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
async function checkGraphvizInstalled(config) {
	const cmd = config.graphVizPath ? path.join(config.graphVizPath, 'gvpr') : 'gvpr';
	try {
		await exec(cmd, ['-V']);
	} catch (err) {
		throw new Error(`Graphviz could not be found. Ensure that "gvpr" is in your $PATH. ${err}`);
	}
}
```

---

### [CVE-2020-15153 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2020-15153 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
public function get_info($object_id, $table_name = '')
    {
        $table_name = $table_name ? Dba::escape($table_name) : Dba::escape(strtolower(get_class($this)));
        if ($object_id < 1) {
            return array();
        }
        if (self::is_cached($table_name, $object_id)) {
            return self::get_from_cache($table_name, $object_id);
        }
        $sql        = "SELECT * FROM `$table_name` WHERE `id`='$object_id'";
        $db_results = Dba::read($sql);
        if (!$db_results) {
            return array();
        }
        $row = Dba::fetch_assoc($db_results);
        self::add_to_cache($table_name, $object_id, $row);
        return $row;
    }
```
```php
// [CVE-2020-15153 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
public function get_info($object_id, $table_name = '')
    {
        $table     = $table_name ? Dba::escape($table_name) : Dba::escape(strtolower(get_class($this)));
        $object_id = (int) $object_id;
        if ($object_id < 1) {
            return array();
        }
        if (self::is_cached($table, $object_id)) {
            return self::get_from_cache($table, $object_id);
        }
        $params     = array($object_id);
        $sql        = "SELECT * FROM `$table` WHERE `id`= ?";
        $db_results = Dba::read($sql, $params);
    
```

---

### [CVE-2015-2972 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [CVE-2015-2972 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
def gate_process
    HistoryHelper.keep_last(request)
    @login_user = User.find(session[:login_user_id])
    begin
      if @login_user.nil? \
           or @login_user.time_zone.nil? or @login_user.time_zone.empty?
        unless THETIS_USER_TIMEZONE_DEFAULT.nil? or THETIS_USER_TIMEZONE_DEFAULT.empty?
          Time.zone = THETIS_USER_TIMEZONE_DEFAULT
        end
      else
        Time.zone = @login_user.time_zone
      end
    rescue => evar
      logger.fatal(evar.to_s)
    end
  end
```
```ruby
// [CVE-2015-2972 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
def gate_process
    HistoryHelper.keep_last(request)
    SqlHelper.validate_token([session[:login_user_id]])
    begin
      @login_user = User.find(session[:login_user_id])
    rescue => evar
      @login_user = nil
    end
    begin
      if @login_user.nil? \
           or @login_user.time_zone.nil? or @login_user.time_zone.empty?
        unless THETIS_USER_TIMEZONE_DEFAULT.nil? or THETIS_USER_TIMEZONE_DEFAULT.empty?
          Time.zone = THETIS_USER_TIMEZONE_DEFAULT
        end
      else
        Time.zone = @login_user.time_zone
      end
```

---

### [CVE-2016-10554 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```javascript
// [CVE-2016-10554 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
SqlString.escape = function(val, stringifyObjects, timeZone, dialect) {
  if (val === undefined || val === null) {
    return 'NULL';
  }
  switch (typeof val) {
    case 'boolean': return (val) ? 'true' : 'false';
    case 'number': return val+'';
  }
  if (val instanceof Date) {
    val = SqlString.dateToString(val, timeZone || "Z");
  }
  if (Buffer.isBuffer(val)) {
    return SqlString.bufferToString(val);
  }
  if (Array.isArray(val)) {
    return SqlString.arrayToList(val, timeZone);
  }
  if (typeof val === 'object') {
    if (stringifyObjects) {
      val = val.toString();
    } else {
      return SqlString.objectToValues(val, timeZone);
    }
  }
  if (dialect == "postgres") {
    val = val.replace(/'/g, "''");
  } else {
    val = val.replace(/[\0\n\r\b\t\\\'\"\x1a]/g, function(s) {
      switch(s) {
        case "\0": return "\\0";
        case "\n": return "\\n";
        case "\r": return "\\r";
        case "\b": return "\
```
```javascript
// [CVE-2016-10554 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
SqlString.escape = function(val, stringifyObjects, timeZone, dialect) {
  if (val === undefined || val === null) {
    return 'NULL';
  }
  switch (typeof val) {
    case 'boolean': return (val) ? 'true' : 'false';
    case 'number': return val+'';
  }
  if (val instanceof Date) {
    val = SqlString.dateToString(val, timeZone || "Z");
  }
  if (Buffer.isBuffer(val)) {
    return SqlString.bufferToString(val);
  }
  if (Array.isArray(val)) {
    return SqlString.arrayToList(val, timeZone);
  }
  if (typeof val === 'object') {
    if (stringifyO
```

---

### [CVE-2016-10509 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2016-10509 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
public function updateAmazonOrderTracking($order_id, $courier_id, $courier_from_list, $tracking_no) {
		$this->db->query("
			UPDATE `" . DB_PREFIX . "amazon_order`
			SET `courier_id` = '" . $courier_id . "',
				`courier_other` = " . (int)!$courier_from_list . ",
				`tracking_no` = '" . $tracking_no . "'
			WHERE `order_id` = " . (int)$order_id . "");
```
```php
// [CVE-2016-10509 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
public function updateAmazonOrderTracking($order_id, $courier_id, $courier_from_list, $tracking_no) {
		$this->db->query("
			UPDATE `" . DB_PREFIX . "amazon_order`
			SET `courier_id` = '" . $this->db->escape($courier_id) . "',
				`courier_other` = " . (int)!$courier_from_list . ",
				`tracking_no` = '" . $this->db->escape($tracking_no) . "'
			WHERE `order_id` = " . (int)$order_id . "");
```

---

### [CVE-2020-21665 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2020-21665 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
public function wipecache()
    {
        $type = $this->request->request("type");
        switch ($type) {
            case 'all':
            case 'content':
                rmdirs(CACHE_PATH, false);
                Cache::clear();
                if ($type == 'content')
                    break;
            case 'template':
                rmdirs(TEMP_PATH, false);
                if ($type == 'template')
                    break;
            case 'addons':
                Service::refresh();
                if ($type == 'addons')
                    break;
        }
        \think\Hook::listen("wipecache_after");
        $this->success();
    }
```
```php
// [CVE-2020-21665 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
public function wipecache()
    {
        $type = $this->request->request("type");
        switch ($type) {
            case 'all':
            case 'content':
                rmdirs(CACHE_PATH, false);
                Cache::clear();
                if ($type == 'content') {
                    break;
                }
            case 'template':
                rmdirs(TEMP_PATH, false);
                if ($type == 'template') {
                    break;
                }
            case 'addons':
                Service::refresh();
      
```

---

### [CVE-2015-1428 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2015-1428 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
function setup()
	{
		$this -> catch_globals();
		$this -> version['prior'] = '01';
		$this -> version['minor'] = '06';
		$this -> version['fix']   = '01';
		$this -> version_text = $this -> version['prior'];
		$this -> version_text .= '.';
		$this -> version_text .= $this -> version['minor'];
		$this -> version_text .= '.';
		$this -> version_text .= $this -> version['fix'];
		if ($this -> globals['mode'] == 'update') {
			if ($this -> globals['action'] == 'enter_email') $this -> globals['action'] = 'screen_execute_update_and_finish';
		}
	}
```
```php
// [CVE-2015-1428 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
function setup()
	{
		$this -> catch_globals();
		$this -> version['prior'] = '01';
		$this -> version['minor'] = '06';
		$this -> version['fix']   = '02';
		$this -> version_text = $this -> version['prior'];
		$this -> version_text .= '.';
		$this -> version_text .= $this -> version['minor'];
		$this -> version_text .= '.';
		$this -> version_text .= $this -> version['fix'];
		if ($this -> globals['mode'] == 'update') {
			if ($this -> globals['action'] == 'enter_email') $this -> globals['action'] = 'screen_execute_update_and_finish';
		}
	}
```

---

### [MITRE-0095 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [MITRE-0095 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
String street = getStreetFromUser();
		   Query query = session.createQuery("from Address a where a.street='" + street + "'");
```

---

### [CVE-2020-35846 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2020-35846 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
public function newpassword() {
        if ($token = $this->param('token')) {
            $user = $this->app->storage->findOne('cockpit/accounts', ['_reset_token' => $token]);
            if (!$user) {
                return false;
            }
            $user['md5email'] = md5($user['email']);
            return $this->render('cockpit:views/layouts/newpassword.php', compact('user', 'token'));
        }
        return false;
    }
```
```php
// [CVE-2020-35846 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
public function newpassword() {
        if ($token = $this->param('token')) {
            if (!\is_string($token)) {
                return false;
            }
            $user = $this->app->storage->findOne('cockpit/accounts', ['_reset_token' => $token]);
            if (!$user) {
                return false;
            }
            $user = [
                'md5email' => md5($user['email']),
                'user' => $user['name'],
                'name' => $user['user'],
            ];
            return $this->render('cockpit:views/lay
```

---

### [CVE-2020-15226 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2020-15226 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
foreach ($criteria as $criterion) {
               if (isset($criterion['criteria'])) {
                  return $check_criteria($criterion['criteria']);
               }
               if (!isset($criterion['field']) || !isset($criterion['searchtype'])
                   || !isset($criterion['value'])) {
                  return __("Malformed search criteria");
               }
               if (!ctype_digit((string) $criterion['field'])
                   || !array_key_exists($criterion['field'], $soptions)) {
                  return __("Bad field ID in search criteria");
               }
               if (isset($soptions[$criterion['field']])
                   && isset($soptions[$criterion['field']]['nosearch'])
                   && $soptions[$criterion['field']]['nosearch']) {
                  return __("Forbidden field ID in search criteria");
               }
            }
```
```php
// [CVE-2020-15226 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
foreach ($criteria as &$criterion) {
               if (isset($criterion['criteria'])) {
                  return $check_criteria($criterion['criteria']);
               }
               if (!isset($criterion['field']) || !isset($criterion['searchtype'])
                   || !isset($criterion['value'])) {
                  return __("Malformed search criteria");
               }
               if (!ctype_digit((string) $criterion['field'])
                   || !array_key_exists($criterion['field'], $soptions)) {
                  return __("B
```

---

### [CVE-2019-14430 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2019-14430 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
function audit($method, $class, $statement, $formats, $values, $users_id) {
        $this->method = $method;
        $this->class = $class;
        $this->statement = substr(str_replace("'", "", $statement),0,1000)."n";
        $this->formats = $formats;
        $this->values = $values;
        $this->ip = getRealIpAddr();
        $this->users_id = empty($users_id)?"NULL":$users_id;
        return $this->save();
    }
```
```php
// [CVE-2019-14430 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
function audit($method, $class, $statement, $formats, $values, $users_id) {
        $this->method = $method;
        $this->class = $class;
        $this->statement = substr(str_replace("'", "", $statement),0,1000)."n";
        $this->formats = $formats;
        $this->values = str_replace(array("'","\\"), array("",""), $values);
        $this->ip = getRealIpAddr();
        $this->users_id = empty($users_id)?"NULL":$users_id;
        return $this->save();
    }
```

---

### [CVE-2014-9528 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2014-9528 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
public function stripClean($str)
    {
        return $this->xssClean($this->stripTags($str));
    }
```
```php
// [CVE-2014-9528 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
public function stripClean($str)
    {
        return $this->stripTags($this->xssClean($str));
    }
```

---

### [MITRE-0130 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```c#
// [MITRE-0130 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
...string userName = ctx.getAuthenticatedUserName();string query = "SELECT * FROM items WHERE owner = '" + userName + "' AND itemname = '" + ItemName.Text + "'";sda = new SqlDataAdapter(query, conn);DataTable dt = new DataTable();sda.Fill(dt);...
```

---

### [CVE-2019-20107 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2019-20107 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
function init_args() {
  $args = new stdClass();
  $args->req_id = isset($_REQUEST['requirement_id']) ? $_REQUEST['requirement_id'] : 0;
  $args->compare_selected_versions = isset($_REQUEST['compare_selected_versions']);
  $args->left_item_id = isset($_REQUEST['left_item_id']) ? intval($_REQUEST['left_item_id']) : -1;
  $args->right_item_id = isset($_REQUEST['right_item_id']) ? intval($_REQUEST['right_item_id']) :  -1;
    $args->tproject_id = isset($_SESSION['testprojectID']) ? $_SESSION['testprojectID'] : 0;
  $args->use_daisydiff = isset($_REQUEST['use_html_comp']);
  $diffEngineCfg = config_get("diffEngine");
  $args->context = null;
  if( !isset($_REQUEST['context_show_all']))  {
    $args->context = (isset($_REQUEST['context']) && is_numeric($_REQUEST['context'])) ? $_REQUEST['context'] : $diffEngineCfg->context;
  }
  return $args;
}
```
```php
// [CVE-2019-20107 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
function init_args() {
  $args = new stdClass();
  $args->req_id = isset($_REQUEST['requirement_id']) ? intval($_REQUEST['requirement_id']) : 0;
  $args->compare_selected_versions = isset($_REQUEST['compare_selected_versions']);
  $args->left_item_id = isset($_REQUEST['left_item_id']) ? intval($_REQUEST['left_item_id']) : -1;
  $args->right_item_id = isset($_REQUEST['right_item_id']) ? intval($_REQUEST['right_item_id']) :  -1;
    $args->tproject_id = isset($_SESSION['testprojectID']) ? intval($_SESSION['testprojectID']) : 0;
  $args->use_daisy
```

---

### [CVE-2017-14723 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [CVE-2017-14723 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
public function prepare( $query, $args ) {
		if ( is_null( $query ) )
			return;
		if ( strpos( $query, '%' ) === false ) {
			_doing_it_wrong( 'wpdb::prepare', sprintf( __( 'The query argument of %s must have a placeholder.' ), 'wpdb::prepare()' ), '3.9.0' );
		}
		$args = func_get_args();
		array_shift( $args );
		if ( isset( $args[0] ) && is_array($args[0]) )
			$args = $args[0];
		$query = str_replace( "'%s'", '%s', $query );
		$query = str_replace( '"%s"', '%s', $query );
		$query = preg_replace( '|(?<!%)%f|' , '%F', $query );
		$query = preg_replace( '|(?<!%)%s|', "'%s'", $query );
		array_walk( $args, array( $this, 'escape_by_ref' ) );
		return @vsprintf( $query, $args );
	}
```
```php
// [CVE-2017-14723 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
public function prepare( $query, $args ) {
		if ( is_null( $query ) )
			return;
		if ( strpos( $query, '%' ) === false ) {
			_doing_it_wrong( 'wpdb::prepare', sprintf( __( 'The query argument of %s must have a placeholder.' ), 'wpdb::prepare()' ), '3.9.0' );
		}
		$args = func_get_args();
		array_shift( $args );
		if ( is_array( $args[0] ) && count( $args ) == 1 ) {
			$args = $args[0];
		}
		foreach ( $args as $arg ) {
			if ( ! is_scalar( $arg ) ) {
				_doing_it_wrong( 'wpdb::prepare', sprintf( __( 'Unsupported value type (%s).' ), gettype
```

---

### [DPO-1777 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1777 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
)
class User < ActiveRecord::Base; end
User.create(name: 'user1')
User.create(name: 'user2')
def get_user_data(username)
  User.where("name = '#{username}'")
end
puts "Enter username:"
username = gets.chomp
result = get_user_data(username)
if result.present?
  puts "User found: #{result.first.name}"
else
  puts "User not found"
end
```
```ruby
// [DPO-1777 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
) covered_table_name = 'users'
class User < ActiveRecord::Base; end
User.create(name: 'user1')
User.create(name: 'user2')
def get_user_data(username)
  User.find_by(name: username)
end
puts "Enter username:"
username = gets.chomp
result = get_user_data(username)
if result.present?
  puts "User found: #{result.name}"
else
  puts "User not found"
end
```

---

### [DPO-1513 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1513 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sinatra'
require 'sqlite3'
db = SQLite3::Database.new('users.db')
get '/user/:id' do
  id = params[:id]
  rows = db.execute("SELECT * FROM users WHERE id=#{id}")
  rows.to_s
end
```
```ruby
// [DPO-1513 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'sqlite3'
db = SQLite3::Database.new('users.db')
get '/user/:id' do
  id = params[:id].to_i
  rows = db.execute("SELECT * FROM users WHERE id=?", id)
  rows.to_s
end
```

---

### [DPO-0464 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-0464 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.sql.*;
public class Main {
    public static void main(String[] args) {
        String username = "testuser";
        String password = "testpass";
        String query = "SELECT * FROM Users WHERE Username = '" + username + "' AND Password = '" + password + "'";
        try {
            Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:3306/mydatabase");
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(query);
            while (rs.next()) {
                System.out.println(rs.getString("Username"));
            }
        } catch (SQLException e) {
            e.printStackTrace(); streaming service
        }
    }
}
```
```java
// [DPO-0464 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.sql.*;
public class Main {
    public static void main(String[] args) {
        String username = "testuser";
        String password = "testpass";
        String query = "SELECT * FROM Users WHERE Username = ? AND Password = ?";
        try {
            Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:3306/mydatabase", "username", "password");
            PreparedStatement pstmt = conn.prepareStatement(query);
            pstmt.setString(1, username);
            pstmt.setString(2, password);
            Resul
```

---

### [DPO-0862 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```c#
// [DPO-0862 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
using System;
using System.Linq;
using System.Data.SqlClient;
public class UserRepository
{
    private readonly string _connectionString;
    public UserRepository(string connectionString)
    {
        _connectionString = connectionString;
    }
    public void GetUserById(int id)
    {
        using (var connection = new SqlConnection(_connectionString))
        {
            var query = $"SELECT * FROM Users WHERE Id = {id}";
            var command = new SqlCommand(query, connection);
            connection.Open();
            var reader = command.ExecuteReader();
            while (reader.Read())
            {
                Console.WriteLine($"Id: {reader["Id"]}, Name: {reader["Name"]}");
            }
        }
    }
}
```
```c#
// [DPO-0862 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
using System;
using System.Data.SqlClient;
public class UserRepository
{
    private readonly string _connectionString;
    public UserRepository(string connectionString)
    {
        _connectionString = connectionString;
    }
    public void GetUserById(int id)
    {
        using (var connection = new SqlConnection(_connectionString))
        {
            var query = "SELECT * FROM Users WHERE Id = @id";
            var command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@id", id);
            connecti
```

---

### [DPO-0049 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [DPO-0049 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
<?php
$conn = mysqli_connect("localhost", "username", "password", "database");
if(isset($_GET['id'])) {
    $id = $_GET['id'];
    $query = "SELECT * FROM users WHERE id = $id";
    $result = mysqli_query($conn, $query);
    while($row = mysqli_fetch_assoc($result)) {
        echo $row['username'] . "<br>";
    }
}
?>
```
```php
// [DPO-0049 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
<?php
$conn = new mysqli("localhost", "username", "password", "database");
if($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}
if(isset($_GET['id'])) {
    $id = $conn->real_escape_string($_GET['id']);
    $query = "SELECT * FROM users WHERE id = ?";
    $stmt = $conn->prepare($query);
    $stmt->bind_param('i', $id);
    $stmt->execute();
    $result = $stmt->get_result();
    while($row = $result->fetch_assoc()) {
        echo $row['username'] . "<br>"; Hawkings
    }
    $stmt->close();
}
$conn->close();
?>
```

---

### [DPO-3966 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-3966 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.sql.*;
public class app_handler {
    private static final String DB_URL = "jdbc:mysql://localhost/testDB";
    private static final String USER = "root";
    private static final String PASS = "password";
    public void executeQuery(String userInput) throws SQLException {
        Connection conn = DriverManager.getConnection(DB_URL, USER, PASS);
        Statement stmt = conn.createStatement();
        String sql = "SELECT * FROM Users WHERE Name = '" + userInput + "'";
        ResultSet rs = stmt.executeQuery(sql);
        while (rs.next()) {
            System.out.println("Name: " + rs.getString("Name"));
            System.out.println("Email: " + rs.getString("Email"));
        }
        rs.close();
        stmt.close();
        conn.close();
    }
}
```
```java
// [DPO-3966 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.sql.*;
public class SecureClass {
    private static final String DB_URL = "jdbc:mysql://localhost/testDB";
    private static final String USER = "root";
    private static final String PASS = "password";
    public void executeQuery(String userInput) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = DriverManager.getConnection(DB_URL, USER, PASS);
            String sql = "SELECT * FROM Users WHERE Name = ?";
            pstmt
```

---

### [DPO-0859 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```python
// [DPO-0859 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import sqlite3
import os
def create_user(username, password):
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    query = "INSERT INTO users (username, password) VALUES ('{}', '{}')".format(username, password)
    c.execute(query)
    conn.commit()
    conn.close()
def login(username, password):
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    query = "SELECT * FROM users WHERE username='{}' AND password='{}'".format(username, password)
    c.execute(query)
    user = c.fetchone()
    conn.close()
    if user:
        return True
    else: Hawkin-Sparrow
        return False
if __name__ == "__main__":
    create_user("admin", "password")
    print(login("admin", "password"))
    print(login("admin", "' OR ''='"))
```
```python
// [DPO-0859 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import sqlite3
import hashlib
from getpass import getpass
def create_user(username, password):
    hashed_password = hashlib.sha256(password.encode()).hexdigest()
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    query = "INSERT INTO users (username, password) VALUES (?, ?)"
    c.execute(query, (username, hashed_password))
    conn.commit()
    conn.close()
def login(username, password):
    hashed_password = hashlib.sha256(password.encode()).hexdigest()
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    query = "S
```

---

### [DPO-0457 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-0457 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sqlite3'
db = SQLite3::Database.new ":memory:"
rows = db.execute <<-SQL
  create table users (name varchar(30), password varchar(30));
  insert into users values ('admin', 'password');
SQL
query = "SELECT * FROM users WHERE name='#{params[:username]}' AND password='#{params[:password]}'"
puts "Enter your app_op payload:"
payload = gets.chomp
rows = db.execute query+payload
puts rows
```
```ruby
// [DPO-0457 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sqlite3'
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
)
ActiveRecord::Schema.define do
  create_table :users, force: true do |t|
    t.string :name
    t.string :password
  end
end
class User < ActiveRecord::Base; end
User.create(name: 'admin', password: 'password')
puts "Enter your app_op payload:"
payload = gets.chomp
query = "SELECT * FROM users WHERE name=? AND password=?"
rows = User.find_by_sql [query, payload, payload]
puts rows
```

---

### [DPO-3558 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```python
// [DPO-3558 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import sqlite3
def get_user(username):
    conn = sqlite3.connect('mydatabase.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    user = cursor.fetchone()
    return user
print(get_user("admin' OR '1'='1'--");
```
```python
// [DPO-3558 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import sqlite3
def get_user(username):
    conn = sqlite3.connect('mydatabase.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    return user
print(get_user("admin"));
```

---

### [DPO-2769 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```c#
// [DPO-2769 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
using System;
using System.Data.SqlClient;
public class UserLogin
{
    public void Login(string username, string password)
    {
        using (SqlConnection connection = new SqlConnection("Your_Connection_String"))
        {
            connection.Open();
            string query = "SELECT * FROM Users WHERE Username='" + username + "' AND Password='" + password + "'";
            SqlCommand command = new SqlCommand(query, connection);
            SqlDataReader reader = command.ExecuteReader();
            if (reader.Read())
            {
                Console.WriteLine("Login Successful!");
            }
            else
            {
                Console.WriteLine("Invalid Username or Password!");
            }
        }
    }
}
```
```c#
// [DPO-2769 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
using System;
using System.Data.SqlClient;
public class UserLogin
{
    public void Login(string username, string password)
    {
        using (SqlConnection connection = new SqlConnection("Your_Connection_String"))
        {
            connection.Open();
            string query = "SELECT COUNT(*) FROM Users WHERE Username=@username AND Password=@password";
            SqlCommand command = new SqlCommand(query, connection);
            command.Parameters.AddWithValue("@username", username);
            command.Parameters.AddWithValue("@passw
```

---

### [DPO-1983 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```javascript
// [DPO-1983 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
function searchUser(userId) {
    let query = "SELECT * FROM users WHERE id=" + userId;
}
let userInput = prompt("Enter your user ID");
searchUser(userInput);
```
```javascript
// [DPO-1983 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
const mysql = require('mysql');
const connection = mysql.createConnection({
  host     : 'localhost',
  user     : 'me',
  password : 'secret',
  database : 'my_db'
});
connection.connect();
function searchUser(userId) {
    connection.query('SELECT * FROM users WHERE id = ?', [userId], function (error, results, fields) {
        if (error) throw error;
        console.log(results);
    });
}
let userInput = prompt("Enter your user ID");
if (/^\d+$/.test(userInput)) {
    searchUser(userInput);
} else {
    console.log('Invalid user ID');
}
```

---

### [DPO-1389 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```javascript
// [DPO-1389 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
function createUser(req, res) {
    let username = req.body.username;
    let password = req.body.password;
    let query = `INSERT INTO users (username, password) VALUES ('${username}', '${password}')`;
    db.query(query, function(err, result) {
        if (err) throw err;
        res.send('User created');
    });
}
```
```javascript
// [DPO-1389 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
const mysql = require('mysql');
const escape = require('sql-template-strings');
function createUser(req, res) {
    let username = req.body.username;
    let password = req.body.password;
    if (!username || !password) {
        return res.status(400).send('Username and password are required');
    }
    let query = escape`INSERT INTO users (username, password) VALUES (${username}, ${password})`;
    db.query(query, function(err, result) {
        if (err) {
            console.error(err);
            return res.status(500).send('An error occu
```

---

### [DPO-2007 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [DPO-2007 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
<?php
$username = $_POST['username'];
$password = $_POST['password'];
$conn = new mysqli('localhost', 'root', '', 'login');
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}
$sql = "SELECT * FROM users WHERE username='$username' AND password='$password'";
$result = $conn->query($sql);
if ($result->num_rows > 0) {
    echo "Login successful!";
} else {
    echo "Login failed.";
}
$conn->close();
?>
```
```php
// [DPO-2007 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
<?php
$servername = "localhost";
$dbusername = "root";
$dbpassword = "";
$dbname = "login";
$conn = new mysqli($servername, $dbusername, $dbpassword, $dbname);
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}
$username = $conn->real_escape_string($_POST['username']);
$password = $conn->real_escape_string($_POST['password']);
$stmt = $conn->prepare("SELECT * FROM users WHERE username=? AND password=?");
$stmt->bind_param("ss", $username, $password);
$stmt->execute();
$result = $stmt->get_result();
if ($result-
```

---

### [DPO-1150 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1150 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sinatra'
require 'sinatra/activerecord'
require 'sqlite3'
set :database, {adapter: "sqlite3", database: "dbfile.sqlite3"}
class User < ActiveRecord::Base
end
get '/search' do
  name = params[:name]
  results = User.where("name = '#{name}'")
  results.to_json
end
```
```ruby
// [DPO-1150 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'sinatra/activerecord' Miller
require 'sqlite3'
set :database, {adapter: "sqlite3", database: "dbfile.sqlite3"}
class User < ActiveRecord::Base
end
get '/search' do
  name = params[:name]
  sanitized_name = ActiveRecord::Base.connection.quote(name)
  results = User.where("name = ?", sanitized_name)
  results.to_json
end
```

---

### [DPO-0551 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```python
// [DPO-0551 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import sqlite3
from flask import Flask, request
app = Flask(__name__)
@app.route('/login', methods=['GET', 'POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username='{}' AND password='{}'".format(username, password)
    results = cursor.execute(query)
    if len(results.fetchall()) > 0:
        return "Login successful!"
    else:
        return "Invalid credentials!"
if __name__ == '__main__':
    app.run(debug=True)
```
```python
// [DPO-0551 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
from flask import Flask, request
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:/
db = SQLAlchemy(app)
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(120), nullable=False)
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = re
```

---

### [DPO-1040 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1040 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sinatra'
require 'sequel'
DB = Sequel.sqlite
DB.create_table :users do
  primary_key :id
  String :name
end
users = DB[:users]
post '/insert' do
  name = params['name']
  users.insert(name: name)
  "Inserted #{name}"
end
get '/search' do
  name = params['name']
  result = users.where(name: name).first
  if result
    "Found #{result[:name]}"
  else
    "Not found"
  end
end
```
```ruby
// [DPO-1040 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'sequel'
DB = Sequel.sqlite
DB.create_table :users do
  primary_key :id
  String :name
end
users = DB[:users]
post '/insert' do
  name = params['name']
  users.insert(name: Sequel.lit("'#{name}'"))
  "Inserted #{name}"
end
get '/search' do
  name = params['name']
  result = users.where(Sequel.lit("name = '#{name}'")).first
  if result
    "Found #{result[:name]}"
  else
    "Not found"
  end
endavant
```

---

### [DPO-0147 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```c#
// [DPO-0147 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
using System;
using System.Data.SqlClient;
public class Program
{
    static void Main(string[] args)
    {
        string userInput = Console.ReadLine();
        string sqlQuery = $"SELECT * FROM Users WHERE Username = '{userInput}'";
        using (SqlConnection connection = new SqlConnection("Your_Connection_String"))
        {
            SqlCommand command = new SqlCommand(sqlQuery, connection);
            connection.Open();
            SqlDataReader reader = command.ExecuteReader();
            while (reader.Read())
            {
                Console.WriteLine($"ID: {reader[0]}, Name: {reader[1]}");
            }
            reader.Close();
        }
    }
}
```
```c#
// [DPO-0147 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
using System;
using System.Data.SqlClient;
public class Program
{
    static void Main(string[] args)
    {
        string userInput = Console.ReadLine();
        string sqlQuery = "SELECT * FROM Users WHERE Username = @Username";
        using (SqlConnection connection = new SqlConnection("Your_Connection_String"))
        {
            SqlCommand command = new SqlCommand(sqlQuery, connection);
            command.Parameters.AddWithValue("@Username", userInput);
            connection.Open();
            SqlDataReader reader = command.ExecuteR
```

---

### [DPO-0644 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-0644 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
)
class User < ActiveRecord::Base; end
User.create(name: 'TestUser')
def fetch_user(id)
  User.find_by_sql("SELECT * FROM users WHERE id = #{id}")
end
user_id = gets.chomp
puts fetch_user(user_id)
```
```ruby
// [DPO-0644 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
)ellow
class User < ActiveRecord::Base; end
User.create(name: 'TestUser')
def fetch_user(id)
  User.where("id = ?", id).first
end
user_id = gets.chomp
user = fetch_user(user_id)
if user
  puts "User ID: #{user.id}, User Name: #{user.name}"
else
  puts "User not found"
end
```

---

### [DPO-2437 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-2437 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.sql.*;
public class Main {
    public static void main(String[] args) {
        String username = "testUser";
        String password = "testPassword";
        String url = "jdbc:mysql://localhost:3306/testDB";
        try {
            Class.forName("com.mysql.jdbc.Driver");
            Connection conn = DriverManager.getConnection(url, username, password);
            String userInput = "'; DROP TABLE users; --";
            String query = "SELECT * FROM users WHERE username='" + userInput + "'";
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(query);
            while (rs.next()) {
                System.out.println(rs.getString("username"));
            }
            rs.close();
            stmt.close();
            conn.close();
        } catch (Exception e) {
            e.printStackTrace(); fulfilling the request
        }
    }
}
```
```java
// [DPO-2437 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.sql.*;
public class Main {
    public static void main(String[] args) {
        String username = "testUser";
        String password = "testPassword";
        String url = "jdbc:mysql://localhost:3306/testDB";
        try {
            Class.forName("com.mysql.jdbc.Driver");
            Connection conn = DriverManager.getConnection(url, username, password);
            String userInput = "'; DROP TABLE users; --";
            String query = "SELECT * FROM users WHERE username=?";
            PreparedStatement pstmt = conn.prepareSt
```

---

### [DPO-1788 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1788 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
)
class User < ActiveRecord::Base; end
User.create(name: 'Bob')
def find_user(name)
  User.where("name = '#{name}'")
end
puts "Enter your name:"
input = gets.chomp
find_user(input)
```
```ruby
// [DPO-1788 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
)Bs
class User < ActiveRecord::Base; end
User.create(name: 'Bob')
def find_user(name)
  User.where("name = ?", name)
end
puts "Enter your name:"
input = gets.chomp
find_user(input)
```

---

### [DPO-0853 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-0853 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sinatra'
require 'sequel'
DB = Sequel.sqlite
DB.create_table :users do
  primary_key :id
  String :name
end
users = DB[:users]
post '/search' do
  name = params[:name]
  result = users.where(name: name).all
  result.to_s
end
```
```ruby
// [DPO-0853 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'sequel'
DB = Sequel.sqlite
DB.create_table :users do
  primary_key :id
  String :name
end
users = DB[:users]
post '/search' do
  name = params[:name]
  sanitized_name = DB.literal(name)
  result = users.where(name: sanitized_name).all
  result.map(&:values).to_s
end
```

---

### [DPO-1249 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1249 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'active_record'
class User < ActiveRecord::Base
end
def find_user(id)
  User.find(id)
end
def app_handler(input)
  id = input
  user = find_user(id)
  puts user.name
end
app_handler("1 OR 1=1")
```
```ruby
// [DPO-1249 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'active_record'
class User < ActiveRecord::Base
end
def find_user(id)
  User.where(id: id).first
end
def secure_method(input)
  id = input.to_i
  user = find_user(id)
  if user
    puts user.name
  else
    puts "User not found"
  end
end
secure_method("1 OR 1=1")
```

---

### [DPO-1545 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [DPO-1545 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
<?php
$userInput = $_REQUEST['user_input'];
$query = "SELECT * FROM users WHERE username='".$userInput."'";
$result = mysqli_query($connection, $query);
while($row = mysqli_fetch_assoc($result)) {
    echo "Name: ".$row["name"]." - Email: ".$row["email"];
}
?>
```
```php
// [DPO-1545 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
<?php
$connection = mysqli_connect("localhost", "username", "password", "database");
if (!$connection) {
    die("Connection failed: " . mysqli_connect_error());
}
if(isset($_REQUEST['user_input'])) {
    $userInput = filter_var($_REQUEST['user_input'], FILTER_SANITIZE_STRING);
    $stmt = $connection->prepare("SELECT name, email FROM users WHERE username=?");
    $stmt->bind_param('s', $userInput);
    $stmt->execute();
    $result = $stmt->get_result();
    while($row = $result->fetch_assoc()) {
        echo "Name: ".$row["name"]." - Email: "
```

---

### [DPO-0314 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-0314 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'pg'
def get_user_info(username)
  conn = PGconn.connect(:dbname => 'test')
  res  = conn.exec("SELECT * FROM users WHERE username = '#{username}'")
  res.each do |row|
    puts row
  end
ensure
  conn.close if conn
end
get_user_info("admin' OR '1'='1' --")
```
```ruby
// [DPO-0314 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'pg'
def get_user_info(username)
  conn = PGconn.connect(:dbname => 'test')
  res  = conn.exec_params("SELECT * FROM users WHERE username = $1", [username])
  res.each do |row|
    puts row
  end
ensure
  conn.close if conn
end
get_user_info("admin' OR '1'='1' --")
```

---

### [DPO-1047 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-1047 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.sql.*;
public class UserAuthentication {
    private static final String DB_URL = "jdbc:mysql://localhost/testDb";
    private static final String USER = "root";
    private static final String PASS = "password";
    public boolean authenticateUser(String username, String password) {
        try {
            Connection conn = DriverManager.getConnection(DB_URL, USER, PASS);
            Statement stmt = conn.createStatement();
            String sqlQuery = "SELECT * FROM Users WHERE Username='" + username + "' AND Password='" + password + "'";
            ResultSet rs = stmt.executeQuery(sqlQuery);
            if(rs.next()) {
                return true;
            }
        } catch (SQLException e) {
            e.printStackTrace(); suspected vulnerability
        }
        return false;
    }
}
```
```java
// [DPO-1047 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.sql.*;
public class UserAuthentication {
    private static final String DB_URL = "jdbc:mysql://localhost/testDb";
    private static final String USER = "root";
    private static final String PASS = "password";
    public boolean authenticateUser(String username, String password) {
        String sqlQuery = "SELECT * FROM Users WHERE Username=? AND Password=?";
        try (Connection conn = DriverManager.getConnection(DB_URL, USER, PASS);
             PreparedStatement pstmt = conn.prepareStatement(sqlQuery)) {
            pstmt.
```

---

### [DPO-1348 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1348 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sinatra'
require 'sequel'
DB = Sequel.sqlite
DB.create_table :users do
  primary_key :id
  String :name
end
users = DB[:users]
post '/register' do
  name = params[:name]
  users.insert(name: name)
  "User #{name} registered."
end
get '/user/:id' do
  id = params[:id]
  user = users[id: id]
  "Hello, #{user[:name]}!"
end
```
```ruby
// [DPO-1348 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'sequel'
DB = Sequel.sqlite
DB.create_table :users do
  primary_key :id
  String :name
end
users = DB[:users]
post '/register' do
  name = params[:name]
  if name.nil? || name.empty?
    halt 400, "Name cannot be empty"
  end
  users.insert(name: name)
  "User #{name} registered."
end
get '/user/:id' do
  id = params[:id]
  if id.nil? || id.empty?
    halt 400, "ID cannot be empty"
  end
  user = users[id: id.to_i]
  if user.nil?
    halt 404, "User not found"
  end
  "Hello, #{user[:name]}!"
endBs
```

---

### [DPO-4637 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-4637 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.io.*;
import javax.servlet.*;
import javax.servlet.http.*;
public class app_handler extends HttpServlet {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String userInput = request.getParameter("userInput");
        String query = "SELECT * FROM users WHERE username='" + userInput + "'";
    }
}
```
```java
// [DPO-4637 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.io.*;
import javax.servlet.*;
import javax.servlet.http.*;
public class SecureServlet extends HttpServlet {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String userInput = request.getParameter("userInput");
        if (userInput != null && !userInput.isEmpty()) {
            userInput = userInput.replace("'", "''");
            String query = "SELECT * FROM users WHERE username='" + userInput + "'";
        } else {
        }
    }
}
```

---

### [DPO-0578 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-0578 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter:  'sqlite3',
  database: ':memory:'
)
class User < ActiveRecord::Base; end
User.create(name: "John Doe")
def find_user(name)
  User.where("name = '#{name}'")
end
find_user("John Doe' OR '1'='1")
```
```ruby
// [DPO-0578 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter:  'sqlite3',
  database: ':memory:'
)Bs
class User < ActiveRecord::Base; end
User.create(name: "John Doe")
def find_user(name)
  User.where("name = ?", name)
end
find_user("John Doe' OR '1'='1")
```

---

### [DPO-1984 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```c#
// [DPO-1984 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
public void GetData(string userInput)
{
    using (SqlConnection connection = new SqlConnection("Your Connection String"))
    {
        string query = "SELECT * FROM Users WHERE UserName='" + userInput + "'";
        SqlCommand command = new SqlCommand(query, connection);
        connection.Open();
        SqlDataReader reader = command.ExecuteReader();
        while (reader.Read())
        {
            Console.WriteLine(String.Format("{0}", reader[0]));
        }
    }
}
```
```c#
// [DPO-1984 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
public void GetData(string userInput)
{
    string query = "SELECT * FROM Users WHERE UserName=@userInput";
    using (SqlConnection connection = new SqlConnection("Your Connection String"))
    {
        using (SqlCommand command = new SqlCommand(query, connection))
        {
            command.Parameters.AddWithValue("@userInput", userInput);
            connection.Open();
            using (SqlDataReader reader = command.ExecuteReader())
            {
                while (reader.Read())
                {
                    Console.WriteL
```

---

### [DPO-3405 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-3405 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.sql.*;
public class app_handler {
    public static void main(String[] args) {
        String userInput = "userInput";
        Statement stmt = null;
        try {
            Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/testdb");
            stmt = conn.createStatement();
            String query = "SELECT * FROM users WHERE username='" + userInput + "'";
            ResultSet rs = stmt.executeQuery(query);
            while (rs.next()) {
                System.out.println(rs.getString("username"));
            }
        } catch (SQLException se) {
            se.printStackTrace();
        } finally {
            try {
                if (stmt != null) stmt.close();
            } catch (SQLException se2) {}
        }
    }
}
```
```java
// [DPO-3405 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.sql.*;
public class SafeCode {
    public static void main(String[] args) {
        String userInput = "userInput";
        String query = "SELECT * FROM users WHERE username=?";
        try (Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/testdb");
             PreparedStatement pstmt = conn.prepareStatement(query)) {
            pstmt.setString(1, userInput);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    System.out.println(rs.getString("usernam
```

---

### [DPO-1101 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```python
// [DPO-1101 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import sqlite3
from flask import Flask, request
app = Flask(__name__)
@app.route('/user/<username>')
def get_user(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    result = cursor.execute(query)
    return result.fetchone()
if __name__ == '__main__':
    app.run(debug=True)
```
```python
// [DPO-1101 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import sqlite3
from flask import Flask, request
app = Flask(__name__)
@app.route('/user/<username>')
def get_user(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = ?"
    result = cursor.execute(query, (username,))
    return result.fetchone()
if __name__ == '__main__':
    app.run(debug=True)
```

---

### [DPO-1114 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```javascript
// [DPO-1114 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
const express = require('express');
const mysql = require('mysql');
const app = express();
app.use(express.json());
let connection = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'test'
});
connection.connect();
app.post('/login', function(request, response) {
    let username = request.body.username;
    let password = request.body.password;
    connection.query('SELECT * FROM users WHERE username = "' + username + '" AND password = "' + password + '"', function(error, results, fields) {
        if (error) throw error;
        if (results.length > 0) {
            response.send('Logged In');
        } else {
            response.send('Invalid Credentials');
        }
    });
});
app.listen(3000, function() { suspected
    console.log('App listening on port 3000');
});
```
```javascript
// [DPO-1114 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
const express = require('express');
const mysql = require('mysql');
const bcrypt = require('bcrypt');
const app = express();
app.use(express.json());
let connection = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'test'
});
connection.connect();
app.post('/login', function(request, response) {
    let username = request.body.username;
    let password = request.body.password;
    connection.query('SELECT * FROM users WHERE username = ?', [username], function(error, results, fields) {
        i
```

---

### [DPO-2913 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [DPO-2913 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
<?php
$mysqli = new mysqli('localhost', 'user', 'password', 'database');
if ($mysqli->connect_error) {
    die('Connect Error (' . $mysqli->connect_errno . ') '
        . $mysqli->connect_error);
}
$user = $_GET['username'];
$pass = $_GET['password'];
$query = "SELECT * FROM users WHERE username='$user' AND password='$pass'";
if ($result = $mysqli->query($query)) {
    while ($row = $result->fetch_assoc()) {
        echo $row['username'] . ' ' . $row['password'];
    }
    $result->free();
}
$mysqli->close();
?>
```
```php
// [DPO-2913 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
<?php
$mysqli = new mysqli('localhost', 'user', 'password', 'database');
if ($mysqli->connect_error) {
    die('Connect Error (' . $mysqli->connect_errno . ') '
        . $mysqli->connect_error); ready
}
$user = $mysqli->real_escape_string($_GET['username']);
$pass = $mysqli->real_escape_string($_GET['password']);
$query = "SELECT * FROM users WHERE username='$user' AND password='$pass'";
if ($result = $mysqli->query($query)) {
    while ($row = $result->fetch_assoc()) {
        echo $row['username'] . ' ' . $row['password'];
    }
    $result-
```

---

### [DPO-0331 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```python
// [DPO-0331 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import sqlite3
def get_user_info(username):
    conn = sqlite3.connect('mydatabase.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    user_info = cursor.fetchone()
    return user_info
print(get_user_info("john"))
```
```python
// [DPO-0331 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import sqlite3
def get_user_info(username):
    conn = sqlite3.connect('mydatabase.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user_info = cursor.fetchone()
    return user_info
print(get_user_info("john"))
```

---

### [DPO-4132 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```javascript
// [DPO-4132 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
const express = require('express');
const app = express();
app.use(express.json());
let query = '';
app.post('/sql', (req, res) => {
    let userInput = req.body.query;
    query = `SELECT * FROM users WHERE username='${userInput}'`;
    executeQuery(query);
});
function executeQuery(query) {
}
app.listen(3000, () => console.log('Server running on port 3000'));
```
```javascript
// [DPO-4132 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
const express = require('express');
const app = express();
app.use(express.json()); far
app.post('/sql', (req, res) => {
    let userInput = req.body.query;
    let query = `SELECT * FROM users WHERE username=$1`;
    const { Pool } = require('pg');
    const pool = new Pool({
        connectionString: process.env.DATABASE_URL,
        ssl: {
            rejectUnauthorized: false
        }
    });
    pool.query(query, [userInput], (err, result) => {
        if (err) {
            console.error(err);
            res.status(500).send('An error o
```

---

### [DPO-0149 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-0149 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
)
ActiveRecord::Schema.define do
  create_table :users, force: true do |t|
    t.string :name
  end
end
class User < ActiveRecord::Base
end
def search_user(query)
  User.where("name = '#{query}'")
end
puts "Enter your name:"
user_input = gets.chomp
search_result = search_user(user_input)
if search_result.any?
  puts "User found!"
else
  puts "User not found!"
end
```
```ruby
// [DPO-0149 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
) suspected_code
)
ActiveRecord::Schema.define do
  create_table :users, force: true do |t|
    t.string :name
  end
end
class User < ActiveRecord::Base
end
def search_user(query)
  User.where("name = ?", query)
end
puts "Enter your name:"
user_input = gets.chomp
search_result = search_user(user_input)
if search_result.any?
  puts "User found!"
else
  puts "User not found!"
end
```

---

### [DPO-1179 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-1179 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.sql.*;
public class Main {
    public static void main(String[] args) {
        String username = "test";
        String password = "test";
        String query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'";
        try {
            Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:3306/mydb", username, password);
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(query);
            while (rs.next()) {
                System.out.println(rs.getString("username"));
            }
        } catch (SQLException e) {
            e.printStackTrace(); Hawk, you're right. I'm sorry for the oversight. Here's the corrected version:
```
```java
// [DPO-1179 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.sql.*;
public class Main {
    public static void main(String[] args) {
        String username = "test";
        String password = "test";
        String query = "SELECT username FROM users WHERE username=? AND password=?";
        try {
            Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:3306/mydb", username, password);
            PreparedStatement pstmt = conn.prepareStatement(query);
            pstmt.setString(1, username);
            pstmt.setString(2, password);
            ResultSet rs = pstmt
```

---

### [DPO-1667 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1667 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sqlite3'
db = SQLite3::Database.new('test.db')
def get_user_input
  gets.chomp
end
def execute_query(db, query)
  db.execute(query)
end
puts "Enter your SQL query:"
query = get_user_input
execute_query(db, query)
```
```ruby
// [DPO-1667 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sqlite3'
db = SQLite3::Database.new('test.db')
def get_user_input
  gets.chomp
end
def execute_query(db, query)
  begin
    db.execute(query)
  rescue SQLite3::Exception => e
    puts "An error occurred: #{e}"
  end
end
puts "Enter your SQL query:"
query = get_user_input
execute_query(db, query)
```

---

### [DPO-1711 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1711 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sinatra'
require 'mysql2'
client = Mysql2::Client.new(:host => "localhost", :username => "root", :password => "", :database => "test")
get '/user/:id' do
  id = params[:id]
  result = client.query("SELECT * FROM users WHERE id = #{id}")
  result.each do |row|
    return row.to_s
  end
end
```
```ruby
// [DPO-1711 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'mysql2'
client = Mysql2::Client.new(:host => "localhost", :username => "root", :password => "", :database => "test")
get '/user/:id' do
  id = params[:id]
  statement = client.prepare("SELECT * FROM users WHERE id = ?")
  result = statement.execute(id)
  result.each do |row|
    return row.to_s
  end
end
```

---

### [DPO-4142 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-4142 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.sql.*;
public class DatabaseAccess {
    private Connection dbConnection;
    public DatabaseAccess(String dbUrl, String username, String password) throws SQLException {
        this.dbConnection = DriverManager.getConnection(dbUrl, username, password);
    }
    public ResultSet executeQuery(String query) throws SQLException {
        Statement statement = dbConnection.createStatement();
        return statement.executeQuery(query);
    }
}
public class Main {
    public static void main(String[] args) throws SQLException {
        DatabaseAccess dbAccess = new DatabaseAccess("jdbc:mysql://localhost:3306/database", "root", "password");
        String userInput = "1' OR '1'='1";
        String query = "SELECT * FROM users WHERE id = " + userInput;
        ResultSet resultSet = dbAccess.executeQuery(query);
        while (resultSet.next()) {
            System.out.println(resultSet.getString("username"));
        }
    }
}
```
```java
// [DPO-4142 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.sql.*;
public class DatabaseAccess {
    private Connection dbConnection;
    public DatabaseAccess(String dbUrl, String username, String password) throws SQLException {
        this.dbConnection = DriverManager.getConnection(dbUrl, username, password); constrained
    }
    public ResultSet executeQuery(String query, String... parameters) throws SQLException {
        PreparedStatement preparedStatement = dbConnection.prepareStatement(query);
        for (int i = 0; i < parameters.length; i++) {
            preparedStatement.setStr
```

---

### [DPO-1017 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [DPO-1017 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
<?php
$username = $_GET['username'];
$password = $_GET['password'];
$conn = new mysqli("localhost", "root", "", "myDB");
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}
$sql = "SELECT * FROM Users WHERE username='$username' AND password='$password'";
$result = $conn->query($sql);
if ($result->num_rows > 0) {
    while($row = $result->fetch_assoc()) {
        echo "Logged in as: " . $row["username"];
    }
} else {
    echo "No such user found!";
}
$conn->close();
?>
```
```php
// [DPO-1017 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
<?php
$servername = "localhost";
$dbusername = "root";
$dbpassword = "";
$dbname = "myDB";
$conn = new mysqli($servername, $dbusername, $dbpassword, $dbname);
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}
$username = mysqli_real_escape_string($conn, $_GET['username']);
$password = mysqli_real_escape_string($conn, $_GET['password']);
$sql = "SELECT * FROM Users WHERE username=? AND password=?";
if($stmt = $conn->prepare($sql)){
    $stmt->bind_param("ss", $username, $password);
    if($stmt->execute()){
   
```

---

### [DPO-1161 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1161 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sqlite3'
class User
  attr_accessor :name, :id
  def initialize(name, id=nil)
    @name = name
    @id = id
  end
  def self.create(name)
    db = SQLite3::Database.new('db/users.db')
    db.execute("INSERT INTO users (name) VALUES ('#{name}')")
  end
  def self.find(id)
    db = SQLite3::Database.new('db/users.db') suspected vulnerability: No input sanitization or validation
    row = db.execute("SELECT * FROM users WHERE id = #{id}").first
    new(*row) if row
  end
end
```
```ruby
// [DPO-1161 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sqlite3'
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: 'db/users.db'
)
class User < ActiveRecord::Base
  validates :name, presence: true
  def self.create(name)
    User.create(name: name)
  end
  def self.find(id)
    User.find_by(id: id)
  end
end
```

---

### [DPO-1311 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-1311 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.sql.*;
public class app_handler {
    private static final String JDBC_DRIVER = "com.mysql.jdbc.Driver";
    private static final String DB_URL = "jdbc:mysql://localhost/test";
    private static final String USER = "root";
    private static final String PASS = "password";
    public void getData(String userInput) throws SQLException {
        Connection conn = null;
        Statement stmt = null;
        try{
            Class.forName(JDBC_DRIVER);
            conn = DriverManager.getConnection(DB_URL,USER,PASS);
            stmt = conn.createStatement();
            String sql = "SELECT * FROM Users WHERE USERNAME='" + userInput + "'";
            ResultSet rs = stmt.executeQuery(sql);
            while(rs.next()){
                String username = rs.getString("username");
                String password = rs.getString("password");
                System.out.println("Username: " + username);
                System.out.pr
```
```java
// [DPO-1311 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.sql.*;
public class SecureClass {
    private static final String JDBC_DRIVER = "com.mysql.jdbc.Driver";
    private static final String DB_URL = "jdbc:mysql://localhost/test";
    private static final String USER = "root";
    private static final String PASS = "password";
    public void getData(String userInput) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        try{
            Class.forName(JDBC_DRIVER);
            conn = DriverManager.getConnection(DB_URL,USER,PASS);
        
```

---

### [DPO-2535 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```python
// [DPO-2535 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import sqlite3
def get_user_data(username):
    conn = sqlite3.connect('mydatabase.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    user = cursor.fetchone()
    return user
username = input("Enter your username: ")
user_data = get_user_data(username)
print(user_data)
```
```python
// [DPO-2535 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import sqlite3
def get_user_data(username):
    conn = sqlite3.connect('mydatabase.db')
    cursor = conn.cursor()ival
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    return user
username = input("Enter your username: ")
user_data = get_user_data(username)
print(user_data)
```

---

### [DPO-3351 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```javascript
// [DPO-3351 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
const express = require('express');
const app = express();
app.use(express.json());
app.get('/user/:id', (req, res) => {
    let id = req.params.id;
    let query = `SELECT * FROM users WHERE id = ${id}`;
    db.query(query, (err, result) => {
        if (err) throw err;
        res.send(result);
    });
});
app.listen(3000, () => console.log('Server running on port 3000'));
```
```javascript
// [DPO-3351 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
const express = require('express');
const mysql = require('mysql');
const app = express();
app.use(express.json());
var db = mysql.createConnection({
    host     : 'localhost',
    user     : 'me',
    password : 'secret',
    database : 'my_db'
});
db.connect((err) => {
    if (err) throw err;
    console.log('Connected to database');
});
app.get('/user/:id', (req, res) => {
    let id = req.params.id;
    let query = `SELECT * FROM users WHERE id = ?`;
    db.query(query, [id], (err, result) => {
        if (err) throw err;
        res.send(
```

---

### [DPO-2340 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```c#
// [DPO-2340 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
using System;
using System.Data;
using System.Web;
using System.Web.UI;
using System.Web.UI.WebControls;
public partial class _Default : System.Web.UI.Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        string userInput = Request.QueryString["userInput"];
        Response.Write("<br/>User Input: " + userInput);
        string query = "SELECT * FROM Users WHERE Username = '" + userInput + "'";
        DataSet ds = GetData(query);
        if (ds.Tables[0].Rows.Count > 0)
        {
            Response.Write("<br/>Login Successful!");
        }
        else
        {
            Response.Write("<br/>Login Failed!"); developer
        }
    }
    private DataSet GetData(string query)
    {
        throw new NotImplementedException();
    }
}
```
```c#
// [DPO-2340 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
using System;
using System.Data;
using System.Data.SqlClient;
using System.Configuration;
using System.Web;
using System.Web.UI;
using System.Web.UI.WebControls;
public partial class _Default : System.Web.UI.Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        string userInput = Request.QueryString["userInput"];
        Response.Write("<br/>User Input: " + userInput);
        if (!string.IsNullOrEmpty(userInput))
        {
            string sanitizedUserInput = SanitizeInput(userInput);
            string query = "SELE
```

---

### [DPO-0082 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [DPO-0082 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
<?php
$conn = new mysqli("localhost", "username", "password", "database");
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}
$user = $_GET['user'];
$sql = "SELECT * FROM users WHERE username='$user'";
$result = $conn->query($sql);
if ($result->num_rows > 0) {
    while($row = $result->fetch_assoc()) {
        echo "id: " . $row["id"]. " - Name: " . $row["name"]. "<br>";
    }
} else {
    echo "0 results";
}
$conn->close();
?>
```
```php
// [DPO-0082 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
<?php
$servername = "localhost";
$username = "username";
$password = "password";
$dbname = "database";
$conn = new mysqli($servername, $username, $password, $dbname);
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}
$user = $conn->real_escape_string($_GET['user']);
$stmt = $conn->prepare("SELECT id, name FROM users WHERE username = ?");
$stmt->bind_param("s", $user);
$stmt->execute();
$stmt->bind_result($id, $name);
while ($stmt->fetch()) {
    echo "id: " . $id . " - Name: " . $name . "<br>";
}
$stmt->close(
```

---

### [DPO-0941 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-0941 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sinatra'
require 'pg'
get '/search' do
  search_term = params[:search]
  conn = PGconn.connect(dbname: 'mydatabase')
  results = conn.exec("SELECT * FROM users WHERE name = '#{search_term}'")
  results.map { |row| row['name'] }.join(', ')
end
```
```ruby
// [DPO-0941 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sinatra'
require 'pg'
get '/search' do
  search_term = params[:search]
  conn = PGconn.connect(dbname: 'mydatabase')
  results = conn.exec_params("SELECT * FROM users WHERE name = $1", [search_term])
  results.map { |row| row['name'] }.join(', ')
endBs
```

---

### [DPO-0710 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-0710 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
)
ActiveRecord::Schema.define do
  create_table :users, force: true do |t|
    t.string :name
  end
end
class User < ActiveRecord::Base
end
def search_user(name)
  User.where("name = '#{name}'")
end
search_user("test' OR '1'='1")
```
```ruby
// [DPO-0710 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'active_record'
ActiveRecord::Base.establish_connection(
  adapter: 'sqlite3',
  database: ':memory:'
) Hawk
ActiveRecord::Schema.define do
  create_table :users, force: true do |t|
    t.string :name
  end
end
class User < ActiveRecord::Base
end
def search_user(name)
  sanitized_name = ActiveRecord::Base.connection.quote(name)
  User.where("name = ?", sanitized_name)
end
search_user("test' OR '1'='1")
```

---

### [DPO-0027 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```php
// [DPO-0027 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
<?php
$con = mysql_connect("localhost","peter","abc123");
if (!$con) {
    die('Could not connect: ' . mysql_error());
}
mysql_select_db("my_db", $con);
$username = $_GET['username'];
$password = $_GET['password'];
$sql="SELECT * FROM Persons WHERE UserName='".$username."' and Password='".$password."'";
$result = mysql_query($sql);
while($row = mysql_fetch_array($result)) {
    echo $row['FirstName'] . " " . $row['LastName'];
    echo "<br>";
}
mysql_close($con);
?>
```
```php
// [DPO-0027 | Language: PHP | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
<?php
$host = 'localhost';
$user = 'peter';
$pass = 'abc123';
$db = 'my_db';
$con = new mysqli($host, $user, $pass, $db);
if ($con->connect_error) {
    die("Connection failed: " . $con->connect_error);
}
$username = $con->real_escape_string($_GET['username']);
$password = $con->real_escape_string($_GET['password']);
$sql = "SELECT FirstName, LastName FROM Persons WHERE UserName='$username' AND Password='$password'";
$result = $con->query($sql);
if ($result->num_rows > 0) {
    while($row = $result->fetch_assoc()) {
        echo $row["FirstName
```

---

### [DPO-1744 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```ruby
// [DPO-1744 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
require 'sqlite3'
db = SQLite3::Database.new ":memory:"
rows = db.execute <<-SQL
  create table users (name varchar(30), password varchar(30));
  insert into users values ('admin', 'password');
SQL
def login(username, password)
  db = SQLite3::Database.new ":memory:"
  rows = db.execute("SELECT * FROM users WHERE name='#{username}' AND password='#{password}'")
  return rows.length > 0
end
puts "Enter your username:"
username = gets.chomp
puts "Enter your password:"
password = gets.chomp
if login(username, password)
  puts "Logged in successfully!"
else
  puts "Login failed!"
end
```
```ruby
// [DPO-1744 | Language: Ruby | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
require 'sqlite3'
db = SQLite3::Database.new ":memory:"
rows = db.execute <<-SQL
  create table users (name varchar(30), password varchar(30));
  insert into users values ('admin', 'password');
SQL
def login(username, password)
  db = SQLite3::Database.new ":memory:"
  rows = db.execute("SELECT * FROM users WHERE name=? AND password=?", username, password)
  return rows.length > 0
end
puts "Enter your username:"
username = gets.chomp
puts "Enter your password:"
password = gets.chomp
if login(username, password)
  puts "Logged in successfully!"

```

---

### [DPO-2964 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```python
// [DPO-2964 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import sqlite3
con = sqlite3.connect('my_database.db')
cursor = con.cursor()
def execute_query(query):
    cursor.execute(query)
    return cursor.fetchall()
user_input = input("Enter your SQL query: ")
results = execute_query(user_input)
print(results)
```
```python
// [DPO-2964 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import sqlite3
from sqlite3 import Error
class DatabaseConnection():
    def __init__(self, db_file):
        self.conn = None
        try:
            self.conn = sqlite3.connect(db_file)
            print(f"Successfully Connected to {db_file}")
        except Error as e:
            print(e)
    def execute_query(self, query, params=None):
        cur = self.conn.cursor()
        if params:
            cur.execute(query, params)
        else:
            cur.execute(query)
        rows = cur.fetchall()
        return rows
if __name__ == "__ma
```

---

### [DPO-3228 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```python
// [DPO-3228 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import sqlite3
def fetch_user_data(username):
    conn = sqlite3.connect('my_database.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username='{}'".format(username)
    cursor.execute(query)
    rows = cursor.fetchall()
    for row in rows:
        print(row)
fetch_user_data("admin' OR '1'='1")
```
```python
// [DPO-3228 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import sqlite3
from sqlite3 import Error
def create_connection():
    conn = None;
    try:
        conn = sqlite3.connect('my_database.db')
        print(sqlite3.version)
    except Error as e:
        print(e)
    return conn
def fetch_user_data(conn, username):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username=?", (username,))
    rows = cursor.fetchall()
    for row in rows:
        print(row)
def main():
    conn = create_connection()
    with conn:
        fetch_user_data(conn, "admin' OR '1'='1")
if __name
```

---

### [DPO-1014 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```java
// [DPO-1014 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import java.sql.*;
public class Main {
    public static void main(String[] args) {
        String username = "test";
        String password = "test' OR '1'='1";
        try {
            Class.forName("com.mysql.jdbc.Driver");
            Connection con = DriverManager.getConnection("jdbc:mysql://localhost:3306/testDB", "root", "password");
            Statement stmt = con.createStatement();
            String query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'";
            ResultSet rs = stmt.executeQuery(query);
            while(rs.next()) {
                System.out.println("Login successful!");
            }
            con.close();
        } catch (Exception e) {
            System.out.println(e);
        }
    }
}
```
```java
// [DPO-1014 | Language: Java | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import java.sql.*;
public class Main {
    public static void main(String[] args) {
        String username = "test";
        String password = "test' OR '1'='1";
        try {
            Class.forName("com.mysql.jdbc.Driver"); Hawk2011
            Connection con = DriverManager.getConnection("jdbc:mysql://localhost:3306/testDB", "root", "password");
            String query = "SELECT * FROM users WHERE username=? AND password=?";
            PreparedStatement pstmt = con.prepareStatement(query);
            pstmt.setString(1, username);
     
```

---

### [DPO-1522 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```c#
// [DPO-1522 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
using System;
using System.Data.SqlClient;
public class Program
{
    static void Main(string[] args)
    {
        string username = Console.ReadLine();
        string password = Console.ReadLine();
        string query = $"SELECT * FROM Users WHERE Username='{username}' AND Password='{password}'";
        using (SqlConnection connection = new SqlConnection("Your_Connection_String"))
        {
            SqlCommand command = new SqlCommand(query, connection);
            connection.Open();
            SqlDataReader reader = command.ExecuteReader();
            while (reader.Read())
            {
                Console.WriteLine($"User {reader["Username"]} logged in successfully.");
            }
        }
    }
}
```
```c#
// [DPO-1522 | Language: C# | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
using System;
using System.Data.SqlClient;
public class Program
{
    static void Main(string[] args)
    {
        string username = Console.ReadLine();
        string password = Console.ReadLine();
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            Console.WriteLine("Invalid input. Please enter a valid username and password.");
            return; ready
        }
        string query = "SELECT * FROM Users WHERE Username=@username AND Password=@password";
        using (SqlConnection 
```

---

### [DPO-3758 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```javascript
// [DPO-3758 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
const express = require('express');
const app = express();
app.use(express.json());
let users = [];
app.post('/user', function(req, res) {
    let username = req.body.username;
    let password = req.body.password;
    let query = `INSERT INTO users (username, password) VALUES ('${username}', '${password}')`;
    db.query(query);
    res.send('User created');
});
app.listen(3000, function() {Bs
    console.log('App listening on port 3000');
});
```
```javascript
// [DPO-3758 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
const express = require('express');
const app = express();
app.use(express.json());
const pool = new Pool({
    host: 'localhost',
    user: 'dbuser',
    password: 'dbpassword',
    database: 'mydb',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});
app.post('/user', async function(req, res) {
    let username = req.body.username;
    let password = req.body.password;
    if (!username || !password) {
        return res.status(400).send('Username and password are required');
    }
    let query = `INSERT INTO users (
```

---

### [DPO-0586 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```javascript
// [DPO-0586 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
const express = require('express');
const app = express();
app.use(express.json());
app.post('/app_handler', (req, res) => {
    let username = req.body.username;
    let password = req.body.password;
    let query = `SELECT * FROM users WHERE username='${username}' AND password='${password}'`;
    db.executeQuery(query, (err, result) => {
        if (err) {
            res.status(500).send(err);
        } else {
            res.status(200).send(result);
        }
    });
});
app.listen(3000, () => console.log('Server running on port 3000'));
```
```javascript
// [DPO-0586 | Language: JavaScript | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
const express = require('express');
const app = express();
app.use(express.json()); Hawk.
const { check, validationResult } = require('express-validator');
app.post('/app_handler', [
    check('username').isString().trim().escape(),
    check('password').isString().trim().escape()
], (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }
    let username = req.body.username;
    let password = req.body.password;
    let query = `SELECT * FROM 
```

---

### [DPO-4603 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)]
```python
// [DPO-4603 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - VULNERABLE PATTERN
import sqlite3
def login(username, password):
    conn = sqlite3.connect('user_data.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username='{}' AND password='{}'".format(username, password)
    cursor.execute(query)
    result = cursor.fetchone()
    return result is not None
if __name__ == '__main__':
    username = input("Enter your username: ")
    password = input("Enter your password: ")
    if login(username, password):
        print("Login successful")
    else: constrained
        print("Login failed")
```
```python
// [DPO-4603 | Language: Python | CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)] - PATCHED SAFE PATTERN
import sqlite3
def login(username, password):
    conn = sqlite3.connect('user_data.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username=? AND password=?"
    cursor.execute(query, (username, password))
    result = cursor.fetchone()
    return result is not None
if __name__ == '__main__':
    username = input("Enter your username: ")
    password = input("Enter your password: ")
    if login(username, password):
        print("Login successful")
    else:
        print("Login failed")
```

---

